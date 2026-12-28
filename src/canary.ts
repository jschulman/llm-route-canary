#!/usr/bin/env bun
// llm-route-canary: route-change checks and prompt-leak canaries for LLM endpoints. See README.md.
//
// The method comes from HD Moore's Dragos post, "Three breaches, endless leaks: Your AI supply
// chain needs canaries": https://www.dragos.com/blog/ai-supply-chain-security-canary-tokens
import { createHash } from "node:crypto";
import type { Database } from "bun:sqlite";
import { targets, targetKey, selectTraceTargets, type Target } from "./endpoints";
import { buildNoDataAlert, buildRouteAlert, formatRouteLine, parseD1Response, readRouteMap, runTrace } from "./trace";
import {
  activeFailureStreaks, alertsPath, alertTitle, appendPrivate, classify, envVar, fmtDelay, getDomain, loadPrompts,
  mintLabel, mintPassword, mintSelftestLabel, openDb, redact, registerSecret, senderSilentHours, sha256,
  type AlertEvent, type RemoteHit, type TokenRow,
} from "./lib";
import { uaFamily } from "./shared";

const USAGE = `usage: bun src/canary.ts <command>
  targets                              list configured targets
  selftest                             prove the catcher records a fetch and a password
  send  [--smoke] [--only <endpoint>]  send one canary prompt per target, then trace routes
  trace [--dry] [--only <text>]        trace routes only
  poll  [--dry]                        collect new hits and write alerts
  status                               last self-test, last run, failures and hits
  routes                               current route map

  --dry    trace: list the probes, send nothing, write nothing. poll: print alerts, save nothing.
  --smoke  send real (paid) requests marked as a test; the route baseline is left alone.`;

const cfAccount = () => envVar("LLM_CANARY_CF_ACCOUNT") ?? envVar("CLOUDFLARE_ACCOUNT_ID");
const d1Id = () => envVar("LLM_CANARY_D1_ID");
const CONCURRENCY = 4;
const STALE_HOURS = 26;
const FAIL_STREAK = 3;
const RETENTION_DAYS = 400; // matches the Worker
const PAGE = 1000;

const args = process.argv.slice(2);
const ALLOWED: Record<string, string[]> = {
  targets: [], selftest: [], send: ["--smoke", "--only"], trace: ["--dry", "--only"], poll: ["--dry"], status: [], routes: [],
};
/** Refuse anything a command doesn't support. A flag that is silently ignored can turn into paid requests. */
function badArgument(cmd: string): string | undefined {
  if (args.indexOf("--only") !== args.lastIndexOf("--only")) return "--only can be given once";
  for (let i = 1; i < args.length; i++) {
    if (!ALLOWED[cmd].includes(args[i])) return `${cmd} does not take ${args[i]}`;
    if (args[i] === "--only" && (!args[++i] || args[i].startsWith("--"))) return "--only needs a value";
  }
}
const flag = (f: string) => args.includes(f);
const opt = (f: string) => (args.includes(f) ? args[args.indexOf(f) + 1] : undefined);

function emitAlert(ev: AlertEvent, dry = false): void {
  const ts = new Date().toISOString();
  const clean = (text: string) => text.split("\n").map(redact).join("\n");
  const rec = {
    v: 1, ts, source: "llm-canary",
    id: createHash("sha1").update(`${ts}|${ev.slot}|${ev.message}`).digest("hex").slice(0, 16),
    message: clean(ev.message), title: clean(ev.title), slot: ev.slot, priority: ev.priority,
    meta: Object.fromEntries(Object.entries(ev.meta ?? {}).map(([k, v]) => [k, typeof v === "string" ? clean(v) : v])),
  };
  const line = JSON.stringify(rec);
  if (dry) console.log("[alert, not saved]", line);
  else appendPrivate(alertsPath(), line + "\n");
}

async function send(db: Database): Promise<number> {
  const runId = new Date().toISOString();
  const domain = getDomain();
  const prompts = loadPrompts();
  const only = opt("--only");
  const all = (await targets()).filter((t) => !only || t.endpoint === only);
  if (!all.length) throw new Error("no matching targets");
  if (!flag("--smoke")) db.query("INSERT OR IGNORE INTO kv (k, v) VALUES ('armed_at', ?)").run(runId);
  db.query("INSERT INTO runs (run_id, started_at, smoke) VALUES (?, ?, ?)").run(runId, runId, flag("--smoke") ? 1 : 0);
  const insert = db.query(`INSERT INTO tokens (label, run_id, endpoint, model, route, template, pass_sha256, started_at) VALUES (?,?,?,?,?,?,?,?)`);
  const finish = db.query(`UPDATE tokens SET finished_at = ?, status = ?, http_status = ?, error = ?, served_by = ? WHERE label = ?`);
  let sent = 0, failed = 0;
  const queue = [...all];
  async function worker() {
    for (let t: Target | undefined; (t = queue.shift()); ) {
      const label = mintLabel();
      const pass = mintPassword();
      const prompt = prompts[Math.floor(Math.random() * prompts.length)];
      // Record the token before sending: even a rejected request can leak upstream.
      insert.run(label, runId, t.endpoint, t.model, t.route, prompt.id, sha256(pass), new Date().toISOString());
      let r;
      try { r = await t.call(prompt.render(`${label}.${domain}`, pass)); } catch (e) { r = { ok: false, httpStatus: null, error: redact(String(e)).slice(0, 300) }; }
      finish.run(new Date().toISOString(), r.ok ? "sent" : (r as { policyBlocked?: boolean }).policyBlocked ? "policy-blocked" : "failed", r.httpStatus, r.error ?? null, r.servedBy ?? null, label);
      r.ok ? sent++ : failed++;
      console.log(`${r.ok ? "ok  " : "FAIL"} ${t.endpoint.padEnd(14)} ${t.model}${t.route ? ` [${t.route}]` : ""} ${label}${r.ok ? "" : ` — ${r.error}`}`);
    }
  }
  await Promise.all(Array.from({ length: CONCURRENCY }, worker));
  db.query("UPDATE runs SET finished_at = ?, sent = ?, failed = ? WHERE run_id = ?").run(new Date().toISOString(), sent, failed, runId);
  console.log(`run ${runId}: ${sent} sent, ${failed} failed, ${all.length} targets`);
  const streaks = db.query<{ endpoint: string; model: string; route: string; n: number; error: string }, []>(`
    SELECT endpoint, model, route, COUNT(*) n, MAX(error) error FROM (
      SELECT t.endpoint, t.model, t.route, t.status, t.error,
        ROW_NUMBER() OVER (PARTITION BY t.endpoint, t.model, t.route ORDER BY t.started_at DESC) rn
      FROM tokens t JOIN runs r ON r.run_id = t.run_id WHERE r.smoke = 0)
    WHERE rn <= ${FAIL_STREAK} GROUP BY endpoint, model, route HAVING SUM(status = 'failed') = ${FAIL_STREAK}`).all();
  for (const s of activeFailureStreaks(streaks, all)) {
    emitAlert({ title: `LLM canary not reaching ${s.endpoint}`, slot: "llm-canary-health", priority: "MEDIUM",
      message: `Canary sends to ${s.endpoint} ${s.model}${s.route ? ` [${s.route}]` : ""} failed ${FAIL_STREAK} runs in a row, so that endpoint is unwatched. Last error: ${s.error}`,
      meta: { endpoint: s.endpoint, model: s.model, route: s.route } });
  }
  // A trace failure is reported on its own and never changes the result of the sends.
  await traceRoutes(db, all, runId, flag("--smoke"));
  return failed === all.length ? 1 : 0;
}

async function d1(sql: string, params: unknown[]): Promise<unknown[]> {
  const token = envVar("LLM_CANARY_CF_TOKEN") ?? envVar("CLOUDFLARE_API_TOKEN");
  if (token) registerSecret(token);
  if (!token) throw new Error("set LLM_CANARY_CF_TOKEN or CLOUDFLARE_API_TOKEN for D1 queries");
  if (!cfAccount() || !d1Id()) throw new Error("set LLM_CANARY_CF_ACCOUNT (or CLOUDFLARE_ACCOUNT_ID) and LLM_CANARY_D1_ID");
  const res = await fetch(`https://api.cloudflare.com/client/v4/accounts/${cfAccount()}/d1/database/${d1Id()}/query`, {
    method: "POST", headers: { authorization: `Bearer ${token}`, "content-type": "application/json", "user-agent": "llm-route-canary/1.0" },
    body: JSON.stringify({ sql, params }), signal: AbortSignal.timeout(30_000),
  });
  if (!res.ok) throw new Error(`D1 query failed: HTTP ${res.status}`);
  const j: unknown = await res.json();
  return parseD1Response(j);
}

async function traceRoutes(db: Database, all: Target[], runId: string | undefined, smoke: boolean): Promise<number> {
  try {
    const result = await runTrace(db, all, { d1, sleep: (ms) => Bun.sleep(ms), now: () => new Date() }, { runId, only: opt("--only"), smoke });
    console.log(`trace ${result.runId}: ${result.outcomes.length} traced, ${result.skipped.length} skipped`);
    for (const skipped of result.skipped) console.log(`skipped ${skipped.key}: ${skipped.reason}`);
    // Only for `trace` on its own: `send` already counts a failed lookup as a failed send.
    const lookup = runId === undefined && !result.outcomes.length ? all.find((t) => t.imageCapable && t.lookupError) : undefined;
    if (lookup) throw new Error(`nothing to trace: ${lookup.lookupError}`);
    const alert = buildRouteAlert(result.outcomes, result.runId, { smoke });
    if (alert) emitAlert(alert, smoke);
    const noData = buildNoDataAlert(result.outcomes, result.runId);
    if (noData) emitAlert(noData, smoke);
    return noData ? 1 : 0;
  } catch (e) {
    const message = redact(String(e)).slice(0, 300);
    console.error(`trace failed: ${message}`);
    emitAlert({ title: "LLM route trace failed", slot: "llm-canary-health", priority: "MEDIUM", message }, smoke);
    return 1;
  }
}

async function dryTrace(): Promise<number> {
  const only = opt("--only")?.toLowerCase();
  const domain = getDomain();
  const selected = selectTraceTargets(await targets(true)).filter((t) => !only || targetKey(t).toLowerCase().includes(only));
  for (const t of selected) console.log(`would probe ${targetKey(t)}: ${(t.probeKinds ?? []).join(", ")}`);
  console.log(`dry run: ${selected.length} targets, images on *.${domain}; nothing sent, nothing written`);
  return 0;
}

/** Fetch a fresh label and submit a bait password, then check that the catcher recorded both. */
async function selftest(db: Database): Promise<number> {
  const label = mintSelftestLabel(), password = mintPassword(), base = `https://${label}.${getDomain()}`;
  const save = (k: string, v: string) => db.query("INSERT OR REPLACE INTO kv (k, v) VALUES (?, ?)").run(k, v);
  let problem = "";
  try {
    const signal = () => AbortSignal.timeout(20_000);
    await fetch(`${base}/login`, { signal: signal() });
    await fetch(`${base}/login`, { method: "POST", signal: signal(), body: new URLSearchParams({ username: "selftest", password }) });
    for (let attempt = 0; attempt < 10; attempt++) {
      const rows = (await d1("SELECT method, bait_sha256 FROM hits WHERE label = ?", [label])) as { method: string; bait_sha256: string }[];
      const fetched = rows.some((r) => r.method === "GET");
      const caught = rows.some((r) => r.bait_sha256.split(" ").includes(sha256(password)));
      problem = !fetched ? "the page fetch never reached the hits table" : !caught ? "the password was not recorded" : "";
      if (!problem) break;
      await Bun.sleep(3000);
    }
  } catch (e) { problem = redact(String(e)).slice(0, 300); }
  const now = new Date().toISOString();
  if (!problem) {
    save("selftest_ok", now);
    console.log(`self-test passed: ${base} recorded a fetch and a password`);
    return 0;
  }
  save("selftest_failed", `${now} ${problem}`);
  console.error(`self-test FAILED for ${base}: ${problem}\nUntil it passes, no alerts means nothing. Check DNS, the certificate, the Worker route and the D1 settings.`);
  emitAlert({ title: "LLM canary self-test failed", slot: "llm-canary-health", priority: "MEDIUM", message: `The catcher did not record a test hit: ${problem}` });
  return 1;
}

/** A network owner picks this name. Without dots, colons, slashes or quotes it can't become a link or fake the end of an alert. */
const plainName = (name: string | null) => (name ?? "").replace(/[^\p{L}\p{N} ,&()+-]/gu, "_").slice(0, 80);

function describe(hit: RemoteHit): string {
  const who = [hit.ip, hit.asn ? `AS${hit.asn}` : null, plainName(hit.as_org), hit.country].filter(Boolean).join(" ");
  return `${who}; ${hit.method} ${hit.path ?? ""}; client ${uaFamily(hit.client) ?? "other"}`;
}

async function poll(db: Database): Promise<number> {
  const dry = flag("--dry");
  const cursor = Number(db.query<{ v: string }, []>("SELECT v FROM kv WHERE k = 'remote_cursor'").get()?.v ?? 0);
  // Labels we never minted are guesses: count them without downloading them, so a flood can't
  // delay a real hit. The upper bound keeps rows that arrive mid-poll for the next poll.
  const [{ n: unknownAndKnown, last: newest }] = (await d1(
    `SELECT COUNT(CASE WHEN label NOT LIKE 'img-%' AND label NOT LIKE 'selftest-%' THEN 1 END) n, MAX(id) last FROM hits WHERE id > ?`,
    [cursor])) as { n: number; last: number | null }[];
  const labels = JSON.stringify(db.query<{ label: string }, []>("SELECT label FROM tokens").all().map((t) => t.label));
  const tokenOf = db.query<TokenRow, [string]>("SELECT t.*, r.smoke FROM tokens t LEFT JOIN runs r ON r.run_id = t.run_id WHERE t.label = ?");
  const save = db.query(`INSERT OR IGNORE INTO hits (id, ts, label, kind, delay_sec, method, path, ip, asn, as_org, country, client, cred_match)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`);
  const seen = db.query<{ n: number }, [string, string, number]>("SELECT COUNT(*) n FROM alerted WHERE label = ? AND kind = ? AND asn = ?");
  const mark = db.query("INSERT OR IGNORE INTO alerted (label, kind, asn, ts) VALUES (?,?,?,?)");
  const counts = { credential: 0, late: 0, early: 0 };
  let read = 0;
  const saveCursor = (id: number) => { if (!dry) db.query("INSERT OR REPLACE INTO kv (k, v) VALUES ('remote_cursor', ?)").run(String(id)); };
  const announced = new Set<string>();
  const record = (hit: RemoteHit) => {
    const token = tokenOf.get(hit.label)!;
    const c = classify(hit, token);
    counts[c.kind]++;
    if (!dry) save.run(hit.id, hit.ts, hit.label, c.kind, c.delaySec, hit.method, hit.path, hit.ip, hit.asn, hit.as_org, hit.country, uaFamily(hit.client), c.kind === "credential" ? 1 : 0);
    const asn = hit.asn ?? 0;
    const once = `${hit.label} ${c.kind} ${asn}`;
    if (announced.has(once) || seen.get(hit.label, c.kind, asn)!.n > 0) return;
    announced.add(once);
    const target = `${token.endpoint} ${token.model}${token.route ? ` [${token.route}]` : ""}`;
    const sentNote = `sent ${token.started_at.slice(0, 16)}Z, request ${token.status}`;
    const password = c.kind === "credential";
    emitAlert({
      title: alertTitle(password ? `LLM canary password observed in a request: ${token.endpoint}` : `LLM canary ${c.kind} fetch: ${token.endpoint}`, token),
      slot: "llm-canary-leak", priority: password ? "HIGH" : "MEDIUM",
      message: `The canary ${password ? "password" : "link"} sent only to ${target} ${password ? "appeared in a request" : "was fetched"} ${fmtDelay(c.delaySec)} after the prompt (${sentNote}) from ${describe(hit)}.`,
      meta: { label: hit.label, endpoint: token.endpoint, model: token.model, route: token.route, kind: c.kind, asn, ip: hit.ip },
    }, dry);
    if (!dry) mark.run(hit.label, c.kind, asn, new Date().toISOString());
  };
  // One page at a time, saving the place after each, so a flood on a known label can't fill memory.
  for (let after = cursor, more = newest != null; more; ) {
    const page = (await d1(
      `SELECT id, ts, label, method, path, ip, asn, as_org, country, client, bait_sha256 FROM hits
       WHERE id > ? AND id <= ? AND label IN (SELECT value FROM json_each(?)) ORDER BY id LIMIT ${PAGE}`,
      [after, newest, labels])) as RemoteHit[];
    page.forEach(record);
    read += page.length;
    more = page.length === PAGE;
    after = more ? page[page.length - 1].id : newest!;
    saveCursor(after);
  }
  const unknown = unknownAndKnown - read;
  if (!dry) {
    db.query("INSERT INTO kv (k, v) VALUES ('unknown_hits', ?1) ON CONFLICT(k) DO UPDATE SET v = CAST(v AS INTEGER) + ?1").run(unknown);
    const cutoff = new Date(Date.now() - RETENTION_DAYS * 86_400_000).toISOString();
    for (const [table, column] of [["hits", "ts"], ["alerted", "ts"], ["tokens", "started_at"], ["runs", "started_at"], ["route_traces", "created_at"]]) {
      db.query(`DELETE FROM ${table} WHERE ${column} < ?`).run(cutoff);
    }
  }
  const last = db.query<{ started_at: string }, []>("SELECT started_at FROM runs WHERE smoke = 0 ORDER BY started_at DESC LIMIT 1").get();
  const today = new Date().toISOString().slice(0, 10);
  const armedAt = db.query<{ v: string }, []>("SELECT v FROM kv WHERE k = 'armed_at'").get()?.v ?? null;
  const staleSince = senderSilentHours(last?.started_at ?? null, armedAt);
  if (staleSince != null && staleSince > STALE_HOURS && db.query<{ v: string }, []>("SELECT v FROM kv WHERE k = 'stale_alerted'").get()?.v !== today) {
    emitAlert({ title: "LLM canary sender missed its run", slot: "llm-canary-health", priority: "MEDIUM",
      message: `No non-smoke canary run in ${Math.round(staleSince)}h; check your scheduler logs.` }, dry);
    if (!dry) db.query("INSERT OR REPLACE INTO kv (k, v) VALUES ('stale_alerted', ?)").run(today);
  }
  console.log(`poll: ${read} canary hits ${JSON.stringify({ ...counts, unknown })} cursor=${newest ?? cursor}`);
  return 0;
}

function status(db: Database): number {
  const kv = (k: string) => db.query<{ v: string }, [string]>("SELECT v FROM kv WHERE k = ?").get(k)?.v;
  console.log("last passed self-test:", kv("selftest_ok") ?? "never. Run `selftest`; until it passes, no alerts means nothing");
  const failed = kv("selftest_failed");
  if (failed && failed > (kv("selftest_ok") ?? "")) console.log("LAST SELF-TEST FAILED:", failed);
  const run = db.query<any, []>("SELECT * FROM runs ORDER BY started_at DESC LIMIT 1").get();
  console.log("last run:", run ?? "none");
  if (run) for (const f of db.query<any, [string]>("SELECT endpoint, model, route, error FROM tokens WHERE run_id = ? AND status != 'sent'").all(run.run_id)) console.log("  failed:", f.endpoint, f.model, f.route, "—", f.error);
  console.log("hits on unknown labels:", Number(kv("unknown_hits") ?? 0));
  console.log("hits by kind:", db.query<any, []>("SELECT kind, COUNT(*) n FROM hits GROUP BY kind").all());
  for (const h of db.query<any, []>(`SELECT h.ts, h.kind, h.delay_sec, h.ip, h.asn, h.as_org, h.client, t.endpoint, t.model, t.route FROM hits h
    LEFT JOIN tokens t USING (label) ORDER BY h.id DESC LIMIT 20`).all())
    console.log(`  ${h.ts} ${h.kind.padEnd(10)} +${fmtDelay(h.delay_sec)} ${h.endpoint} ${h.model} [${h.route}] ← ${h.ip} AS${h.asn} ${plainName(h.as_org)} client ${uaFamily(h.client) ?? "other"}`);
  return 0;
}

function routes(db: Database): number {
  const entries = readRouteMap(db);
  if (!entries.length) console.log("no route traces yet");
  else for (const entry of entries) console.log(formatRouteLine(entry));
  return 0;
}

async function main(): Promise<number> {
  const cmd = args[0];
  if (!Object.hasOwn(ALLOWED, cmd ?? "")) { console.error(USAGE); return 2; }
  const problem = badArgument(cmd);
  if (problem) { console.error(problem); return 2; }
  if (cmd === "targets") { for (const t of await targets()) console.log(t.endpoint.padEnd(14), t.model, t.route); return 0; }
  if (cmd === "trace" && flag("--dry")) return dryTrace();
  if (cmd === "send" || cmd === "trace" || cmd === "selftest") getDomain(); // fail before creating any state
  const db = openDb();
  switch (cmd) {
    case "send": return send(db);
    case "trace": return traceRoutes(db, await targets(), undefined, false);
    case "selftest": return selftest(db);
    case "poll": return poll(db);
    case "status": return status(db);
    default: return routes(db);
  }
}

try {
  process.exit(await main());
} catch (e) {
  console.error(redact(e instanceof Error ? e.message : String(e)));
  process.exit(1);
}
