// Route tracing follows the "traceroute for AI inference" idea in HD Moore's Dragos post:
// https://www.dragos.com/blog/ai-supply-chain-security-canary-tokens
import type { Database } from "bun:sqlite";
import { randomUUID } from "node:crypto";
import {
  ANTHROPIC_PROBE_KINDS, OPENAI_PROBE_KINDS, PROBE_TIMEOUT_MS,
  selectTraceTargets, targetKey, type ProbeResult, type Target,
} from "./endpoints";
import { alertTitle, getDomain, mintImageLabel, redact, type AlertEvent } from "./lib";
import { diff, idShape, REMOVAL_STREAK, signature, traceStatus, type FetchRecord, type ProbeKind, type ProbeRecord, type RouteState, type Trace } from "./routes";
import { uaFamily } from "./shared";

export type TraceDeps = {
  d1: (sql: string, params: unknown[]) => Promise<unknown[]>;
  sleep: (ms: number) => Promise<void>;
  now: () => Date;
  waitMs?: number;
  concurrency?: number;
  imageUrlFor?: (label: string, t: string, s: number) => string;
};
export type TargetOutcome = {
  key: string; endpoint: string; model: string; route: string; status: "ok" | "no-data";
  signature: string[]; added: string[]; removed: string[]; baselined: boolean; firstSeen: Record<string, string>;
};
export type TraceResult = { runId: string; outcomes: TargetOutcome[]; skipped: { key: string; reason: string }[] };
export type StoredRouteState = { state: RouteState; firstSeen: Record<string, string>; lastTraced: string | null };

type StateRow = { baseline_json: string; pending_json: string; first_seen_json: string; last_seen: string | null; last_traced: string | null };
type TraceHit = {
  id: number; ts: string; label: string; query: string | null;
  asn: number | null; as_org: string | null; client: string | null;
};
type CollectedTarget = { target: Target; label: string; createdAt: string; probes: ProbeRecord[]; fetches: FetchRecord[]; passReplyId: string | null };
export const GENERATION_ATTEMPTS = 4, GENERATION_RETRY_MS = 5_000;

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** Reject malformed successful envelopes as well as explicit D1 failures. */
export function parseD1Response(value: unknown): unknown[] {
  if (!isObject(value) || value.success !== true) throw new Error("D1 query failed: response success was not true");
  if (!Array.isArray(value.result) || value.result.length !== 1 || !isObject(value.result[0])
    || value.result[0].success !== true || !Array.isArray(value.result[0].results)) {
    throw new Error("D1 query failed: invalid result envelope");
  }
  return value.result[0].results;
}

export function parseProbeQuery(query: string | null): { t: string | null; s: number | null } {
  const params = new URLSearchParams(query ?? "");
  const ts = params.getAll("t"), ss = params.getAll("s");
  const raw = ss.length === 1 ? ss[0] : "";
  const n = /^\d+$/.test(raw) ? Number(raw) : NaN;
  return { t: ts.length === 1 ? ts[0] : null, s: Number.isSafeInteger(n) && n > 0 ? n : null };
}

export function loadRouteState(db: Database, key: string): StoredRouteState | null {
  const row = db.query<StateRow, [string]>("SELECT baseline_json, pending_json, first_seen_json, last_seen, last_traced FROM route_state WHERE target_key = ?").get(key);
  if (!row) return null;
  try {
    const baseline: unknown = JSON.parse(row.baseline_json);
    const pending: unknown = JSON.parse(row.pending_json);
    const firstSeen: unknown = JSON.parse(row.first_seen_json);
    if (!Array.isArray(baseline) || !baseline.every((s) => typeof s === "string") || !isObject(pending)
      || !Object.values(pending).every((n) => typeof n === "number" && Number.isSafeInteger(n) && n >= 0)
      || !isObject(firstSeen) || !Object.values(firstSeen).every((s) => typeof s === "string" && Number.isFinite(Date.parse(s)))) {
      throw new Error("invalid state shape");
    }
    return { state: { baseline, pending: pending as Record<string, number>, lastSeen: row.last_seen },
      firstSeen: firstSeen as Record<string, string>, lastTraced: row.last_traced };
  } catch (e) {
    throw new Error(`route state ${key}: ${String(e)}`);
  }
}

export function saveRouteState(db: Database, key: string, state: RouteState, firstSeen: Record<string, string>, lastTraced: string): void {
  db.query(`INSERT INTO route_state (target_key, baseline_json, pending_json, first_seen_json, last_seen, last_traced)
    VALUES (?,?,?,?,?,?) ON CONFLICT(target_key) DO UPDATE SET baseline_json=excluded.baseline_json,
    pending_json=excluded.pending_json, first_seen_json=excluded.first_seen_json, last_seen=excluded.last_seen, last_traced=excluded.last_traced`)
    .run(key, JSON.stringify(state.baseline), JSON.stringify(state.pending), JSON.stringify(firstSeen), state.lastSeen, lastTraced);
}

async function withTimeout<T>(work: () => Promise<T>, ms: number, context: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error(`${context} timed out after ${ms}ms`)), ms); }),
      Promise.resolve().then(work),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

function validProbeResult(value: unknown): value is ProbeResult {
  return isObject(value) && (value.httpStatus === null || (typeof value.httpStatus === "number" && Number.isInteger(value.httpStatus) && value.httpStatus >= 100 && value.httpStatus <= 599))
    && [value.error, value.replyId, value.servedBy].every((v) => v === null || typeof v === "string")
    && [value.errorOrigin, value.placeholder].every((v) => v == null || typeof v === "string")
    && (value.ptok == null || (typeof value.ptok === "number" && Number.isSafeInteger(value.ptok) && value.ptok >= 0));
}

function parseHit(value: unknown): TraceHit | null {
  if (!isObject(value) || typeof value.label !== "string" || typeof value.ts !== "string" || !Number.isFinite(Date.parse(value.ts))
    || typeof value.id !== "number" || !Number.isSafeInteger(value.id)) return null;
  const fields = ["query", "as_org", "client"] as const;
  if (fields.some((key) => value[key] != null && typeof value[key] !== "string")
    || (value.asn != null && (typeof value.asn !== "number" || !Number.isSafeInteger(value.asn) || value.asn < 0))) return null;
  const text = (key: typeof fields[number]) => (value[key] ?? null) as string | null; // checked above
  return { id: value.id, label: value.label, ts: value.ts, asn: typeof value.asn === "number" ? value.asn : null,
    query: text("query"), as_org: text("as_org"), client: uaFamily(text("client")) };
}

const PROBE_QUERY: Record<ProbeKind, { t: string; s: number }> = {
  pass: { t: "pass", s: 1 }, deny: { t: "deny", s: 1 }, logprobs: { t: "pass", s: 3 },
  "undeclared-tool": { t: "pass", s: 4 }, "unknown-tool-type": { t: "pass", s: 5 },
  "bad-data-uri": { t: "none", s: 6 }, ptok: { t: "none", s: 7 },
};

function attributeHit(hit: TraceHit, probes: ProbeRecord[]): FetchRecord {
  const { t, s } = parseProbeQuery(hit.query);
  const probe = probes.find((p) => PROBE_QUERY[p.kind].t === t && PROBE_QUERY[p.kind].s === s);
  const params = new URLSearchParams(hit.query ?? "");
  const anchor = probe ? Date.parse(probe.sentAt) : !params.has("t") && !params.has("s") && probes.length
    ? Math.min(...probes.map((p) => Date.parse(p.sentAt))) : null;
  return { probe: probe?.kind ?? null, offsetMs: anchor === null ? null : Date.parse(hit.ts) - anchor,
    ts: hit.ts, query: hit.query, asn: hit.asn, asOrg: hit.as_org, client: hit.client };
}

/**
 * Probe every image-capable target and compare it with its stored baseline. A smoke run records its
 * trace but leaves the baseline alone, so it can never swallow an alert the next real run owes you.
 */
export async function runTrace(db: Database, targets: Target[], deps: TraceDeps, opts: { runId?: string; only?: string; smoke?: boolean }): Promise<TraceResult> {
  const waitMs = deps.waitMs ?? 90_000, concurrency = deps.concurrency ?? 4;
  if (!Number.isFinite(waitMs) || waitMs < 0 || waitMs > 2_147_478_647) throw new Error("trace waitMs must be a nonnegative bounded duration");
  if (!Number.isSafeInteger(concurrency) || concurrency < 1) throw new Error("trace concurrency must be a positive integer");
  const runId = opts.runId ?? `${deps.now().toISOString()}-${randomUUID()}`;
  const result: TraceResult = { runId, outcomes: [], skipped: [] };
  const latest = db.query<{ status: string }, [string, string, string]>(
    "SELECT status FROM tokens WHERE endpoint = ? AND model = ? AND route = ? ORDER BY started_at DESC, rowid DESC LIMIT 1");
  const selected = selectTraceTargets(targets).filter((target) => !opts.only || targetKey(target).toLowerCase().includes(opts.only.toLowerCase()));
  const collected: CollectedTarget[] = [];
  for (const target of selected) {
    if (latest.get(target.endpoint, target.model, target.route)?.status === "policy-blocked") {
      result.skipped.push({ key: targetKey(target), reason: "most recent token is policy-blocked" });
    } else collected.push({ target, label: mintImageLabel(), createdAt: "", probes: [], fetches: [], passReplyId: null });
  }
  if (!collected.length) return result;
  const domain = deps.imageUrlFor ? "" : getDomain();
  const buildImageUrl = deps.imageUrlFor ?? ((label: string, t: string, s: number) => `https://${label}.${domain}/p.png?w=64&t=${t}&s=${s}`);
  const queue = [...collected];
  async function worker(): Promise<void> {
    for (let entry: CollectedTarget | undefined; (entry = queue.shift()); ) {
      const { target, label, probes } = entry;
      entry.createdAt = deps.now().toISOString();
      const allowed = target.probeKinds ?? (target.endpoint === "anthropic-api" ? ANTHROPIC_PROBE_KINDS : OPENAI_PROBE_KINDS);
      for (const kind of OPENAI_PROBE_KINDS.filter((kind) => allowed.includes(kind))) {
        const { t, s } = PROBE_QUERY[kind];
        const imageUrl = buildImageUrl(label, t, s);
        const sentAt = deps.now().toISOString();
        let response: ProbeResult;
        try {
          const value: unknown = await withTimeout(() => target.probe!({ kind, imageUrl }), PROBE_TIMEOUT_MS, `probe ${kind}`);
          if (!validProbeResult(value)) throw new Error("invalid probe result shape");
          response = value;
        } catch (e) {
          response = { httpStatus: null, error: String(e), replyId: null, servedBy: null };
        }
        if (kind === "pass" && response.httpStatus !== null && response.httpStatus < 300) entry.passReplyId = response.replyId;
        probes.push({ kind, sentAt, httpStatus: response.httpStatus,
          error: response.error === null ? null : redact(response.error).slice(0, 300),
          idShape: idShape(response.replyId), servedBy: response.servedBy === null ? null : redact(response.servedBy),
          errorOrigin: response.errorOrigin ?? null, placeholder: response.placeholder ?? null, ptok: response.ptok ?? null });
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, collected.length) }, worker));
  await withTimeout(() => deps.sleep(waitMs), waitMs + 5_000, "trace fetch wait");
  await Promise.all(collected.map(async (entry) => {
    const { target, passReplyId } = entry;
    const pass = entry.probes.find((p) => p.kind === "pass");
    if (!target.generation || !passReplyId || !pass) return;
    for (let attempt = 0; attempt < GENERATION_ATTEMPTS; attempt++) {
      if (attempt) await deps.sleep(GENERATION_RETRY_MS);
      let info: Awaited<ReturnType<NonNullable<Target["generation"]>>> = null;
      try { info = await withTimeout(() => target.generation!(passReplyId), 20_000, "generation lookup"); } catch { info = null; }
      if (!info) continue;
      pass.upstreamIdShape = idShape(info.upstreamId === null ? null : redact(info.upstreamId));
      pass.providerResponses = typeof info.providerResponses === "number" && Number.isSafeInteger(info.providerResponses) && info.providerResponses >= 0 ? info.providerResponses : null;
      return;
    }
  }));
  const byLabel = new Map(collected.map((entry) => [entry.label, entry]));
  let malformed = 0;
  for (let start = 0; start < collected.length; start += 50) {
    const labels = collected.slice(start, start + 50).map((entry) => entry.label);
    let rows: unknown;
    try {
      rows = await withTimeout(() => deps.d1(`SELECT id, ts, label, query, asn, as_org, client FROM hits WHERE label IN (${labels.map(() => "?").join(",")}) ORDER BY id`, labels), 30_000, "D1 pull");
      if (!Array.isArray(rows)) throw new Error("expected an array of hit rows");
    } catch (e) {
      throw new Error(`trace ${runId}: D1 pull chunk ${Math.floor(start / 50) + 1} failed: ${redact(String(e)).slice(0, 300)}`);
    }
    for (const row of rows as unknown[]) {
      const hit = parseHit(row);
      if (!hit || !labels.includes(hit.label)) { malformed++; continue; }
      const entry = byLabel.get(hit.label)!;
      entry.fetches.push(attributeHit(hit, entry.probes));
    }
  }
  if (malformed) console.warn(`trace ${runId}: ignored ${malformed} malformed D1 hit row(s)`);
  const outcomes = db.transaction(() => collected.map((entry): TargetOutcome => {
    const { target, label, probes, fetches, createdAt } = entry;
    fetches.sort((a, b) => Date.parse(a.ts) - Date.parse(b.ts));
    const trace: Trace = { probes, fetches }, key = targetKey(target), nowIso = deps.now().toISOString();
    const elements = signature(trace), status = traceStatus(trace), prev = loadRouteState(db, key);
    const change = diff(prev?.state ?? null, elements, status, nowIso);
    const firstSeen = Object.fromEntries(change.next.baseline.map((element) => [element,
      prev && Object.hasOwn(prev.firstSeen, element) ? prev.firstSeen[element] : nowIso]));
    db.query(`INSERT OR REPLACE INTO route_traces (run_id, target_key, created_at, label, probes_json, fetches_json, signature_json, status)
      VALUES (?,?,?,?,?,?,?,?)`).run(runId, key, createdAt, label, JSON.stringify(probes), JSON.stringify(fetches), JSON.stringify(elements), status);
    if (!opts.smoke && (prev || status === "ok")) saveRouteState(db, key, change.next, firstSeen, nowIso);
    return { key, endpoint: target.endpoint, model: target.model, route: target.route, status, signature: elements,
      added: change.added, removed: change.removed, baselined: change.baselined, firstSeen };
  }))();
  result.outcomes = outcomes;
  for (const outcome of outcomes) console.log(`${outcome.key} ${outcome.status} signature=${outcome.signature.length} added=${JSON.stringify(outcome.added)} removed=${JSON.stringify(outcome.removed)}`);
  return result;
}

export function buildRouteAlert(outcomes: TargetOutcome[], runId: string, opts: { smoke: boolean }): AlertEvent | null {
  const changes = outcomes.map((outcome) => ({ outcome,
    added: outcome.added.filter((element) => element.startsWith("fetch:") || element.startsWith("backend:")).sort(),
  })).filter(({ added }) => added.length > 0);
  if (!changes.length) return null;
  // Names come from outside, so break anything a phone would turn into a link. The stored signature is unchanged.
  const lines = changes.slice(0, 10).map(({ outcome, added }) =>
    `${outcome.endpoint}/${outcome.model}: ${added.map((element) => `+${element.replace(/\.|:\/\//g, "_")}`).join(" ")}${outcome.route ? ` [${outcome.route}]` : ""}`);
  if (changes.length > 10) lines.push(`... and ${changes.length - 10} more`);
  return {
    title: alertTitle(`LLM route change: ${changes.length} target(s)`, { smoke: opts.smoke ? 1 : 0 }),
    message: lines.join("\n"), slot: "llm-canary-routes", priority: "MEDIUM",
    meta: { run_id: runId, targets: changes.length },
  };
}

/** Every probed target came back empty: the trace itself is broken, and quiet would look like "no change". */
export function buildNoDataAlert(outcomes: TargetOutcome[], runId: string): AlertEvent | null {
  if (!outcomes.length || outcomes.some((outcome) => outcome.status === "ok")) return null;
  return { title: "LLM route trace got no data", slot: "llm-canary-health", priority: "MEDIUM", meta: { run_id: runId, targets: outcomes.length },
    message: `None of the ${outcomes.length} traced target(s) returned anything to compare, so route changes are unwatched. Check the network, keys and provider status.` };
}

export type RouteMapEntry = { key: string; elements: string[]; lastData: string | null; lastTraced: string | null; pending: Record<string, number> };

export function formatRouteLine(entry: RouteMapEntry): string {
  const pending = Object.entries(entry.pending).filter(([, n]) => n > 0).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
    .map(([element, n]) => `${element}(${n}/${REMOVAL_STREAK})`);
  return `${entry.key}  [${[...entry.elements].sort().join(", ")}]  last data ${entry.lastData ?? "never"}  last traced ${entry.lastTraced ?? "never"}`
    + (pending.length ? `  pending removals: ${pending.join(", ")}` : "");
}

export function readRouteMap(db: Database): RouteMapEntry[] {
  const rows = db.query<{ target_key: string; created_at: string | null }, []>(`
    WITH keys AS (SELECT target_key FROM route_state UNION SELECT target_key FROM route_traces)
    SELECT keys.target_key, latest.created_at FROM keys
    LEFT JOIN route_traces latest ON latest.rowid = (
      SELECT rowid FROM route_traces WHERE target_key = keys.target_key ORDER BY created_at DESC, rowid DESC LIMIT 1)
    ORDER BY keys.target_key`).all();
  return rows.map((row) => {
    const stored = loadRouteState(db, row.target_key);
    return { key: row.target_key, elements: stored?.state.baseline ?? [], pending: stored?.state.pending ?? {},
      lastData: stored?.state.lastSeen ?? null, lastTraced: stored?.lastTraced ?? row.created_at };
  });
}
