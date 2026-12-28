// Shared primitives: SQLite state, env lookup, redaction, token minting, prompts, hit classification.
import { Database } from "bun:sqlite";
import { createHash, randomBytes } from "node:crypto";
import { appendFileSync, chmodSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { PREFIXES } from "./shared";

/** The catcher's domain. Refuses placeholders: a canary on a domain nobody watches always looks quiet. */
export function getDomain(): string {
  const domain = (process.env.LLM_CANARY_DOMAIN ?? "").trim().toLowerCase();
  if (!domain || /(?:^|\.)example\.(?:com|net|org)$/.test(domain)) {
    throw new Error("set LLM_CANARY_DOMAIN to the domain your catcher Worker runs on (it is unset or still the example)");
  }
  return domain;
}
export const stateDir = (): string => process.env.LLM_CANARY_STATE ?? join(process.cwd(), ".llm-canary");
export const alertsPath = (): string => process.env.LLM_CANARY_ALERTS ?? join(stateDir(), "alerts.jsonl");
export type AlertEvent = { title: string; message: string; slot: string; priority: "HIGH" | "MEDIUM" | "INFO"; meta?: Record<string, unknown> };
/** Fetches after this many seconds are labelled late rather than early. */
export const WINDOW_SEC = Number(process.env.LLM_CANARY_WINDOW_SEC ?? 600);
export const MAX_OUTPUT_TOKENS = 200;

/** Read one named variable from process.env, then optional explicit env files. Never mutates process.env. */
export function envVar(name: string, files: readonly string[] = process.env.LLM_CANARY_ENV_FILE ? [process.env.LLM_CANARY_ENV_FILE] : []): string | undefined {
  if (process.env[name]) return process.env[name];
  for (const f of files) {
    if (!existsSync(f)) continue;
    for (const line of readFileSync(f, "utf8").split("\n")) {
      const m = line.match(/^\s*(?:export\s+)?([A-Z0-9_]+)\s*=\s*(.*)\s*$/);
      if (!m || m[1] !== name) continue;
      const quoted = m[2].match(/^(['"])(.*)\1\s*(?:#.*)?$/);
      return quoted ? quoted[2] : m[2].replace(/\s+#.*$/, "").trim();
    }
  }
  return undefined;
}

export const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");

const secrets = new Set<string>();
/** Remember a key or bait password so redact() removes it from anything printed or stored. */
export function registerSecret(secret: string): string {
  if (secret.trim()) secrets.add(secret.trim()); // a fetch error quotes a header without its outer spaces
  return secret;
}
/**
 * The one redaction function. Everything a provider or Cloudflare sends back goes through it before
 * clipping. It also blanks control characters, which could rewrite a terminal. Give it one plain
 * field at a time, never serialized JSON: it removes the rest of the line after an authorization header.
 */
export function redact(text: string): string {
  for (const secret of [...secrets].sort((a, b) => b.length - a.length)) text = text.replaceAll(secret, "[redacted]");
  return text.replace(/\bBearer\s+[^\s"',;<>]+/gi, "Bearer [redacted]")
    .replace(/\b(authorization|x-api-key)\b["']?\s*[:=]\s*[^\r\n]+/gi, "$1: [redacted]")
    .replace(/[\u0000-\u001f\u007f-\u009f]/g, " ");
}

/** Append to a file only its owner can read. */
export function appendPrivate(path: string, text: string): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  appendFileSync(path, text, { mode: 0o600 });
  chmodSync(path, 0o600);
}

export function openDb(path = join(stateDir(), "canary.db")): Database {
  if (path !== ":memory:") appendPrivate(path, ""); // SQLite gives its -wal and -shm files the same mode
  const db = new Database(path);
  db.exec("PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;");
  db.exec(`
    CREATE TABLE IF NOT EXISTS tokens (
      label TEXT PRIMARY KEY, run_id TEXT NOT NULL, endpoint TEXT NOT NULL, model TEXT NOT NULL, route TEXT NOT NULL DEFAULT '',
      template TEXT NOT NULL, pass_sha256 TEXT NOT NULL, started_at TEXT NOT NULL, finished_at TEXT,
      status TEXT NOT NULL DEFAULT 'pending', http_status INTEGER, error TEXT, served_by TEXT
    );
    CREATE INDEX IF NOT EXISTS tokens_run ON tokens (run_id);
    CREATE TABLE IF NOT EXISTS runs (run_id TEXT PRIMARY KEY, started_at TEXT NOT NULL, finished_at TEXT, sent INTEGER, failed INTEGER, smoke INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS hits (
      id INTEGER PRIMARY KEY, ts TEXT NOT NULL, label TEXT NOT NULL, kind TEXT NOT NULL, delay_sec REAL,
      method TEXT, path TEXT, ip TEXT, asn INTEGER, as_org TEXT, country TEXT, client TEXT,
      cred_match INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS hits_label ON hits (label);
    CREATE TABLE IF NOT EXISTS alerted (label TEXT NOT NULL, kind TEXT NOT NULL, asn INTEGER NOT NULL DEFAULT -1, ts TEXT NOT NULL, PRIMARY KEY (label, kind, asn));
    CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS route_traces (
      run_id TEXT NOT NULL, target_key TEXT NOT NULL, created_at TEXT NOT NULL, label TEXT NOT NULL,
      probes_json TEXT NOT NULL, fetches_json TEXT NOT NULL, signature_json TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('ok','no-data')), PRIMARY KEY (run_id, target_key)
    );
    CREATE TABLE IF NOT EXISTS route_state (
      target_key TEXT PRIMARY KEY, baseline_json TEXT NOT NULL, pending_json TEXT NOT NULL,
      first_seen_json TEXT NOT NULL DEFAULT '{}', last_seen TEXT, last_traced TEXT
    );
  `);
  return db;
}

const B32 = "abcdefghijklmnopqrstuvwxyz234567";
const B62 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const pick = (alphabet: string, n: number) => [...randomBytes(n)].map((b) => alphabet[b % alphabet.length]).join("");

/** Hostname label: plausible prefix + 8 random base32 chars (40 bits). */
export const LABEL_RE = new RegExp(`^(?:${PREFIXES.join("|")})-[a-z2-7]{8}$`);
export function mintLabel(): string {
  return `${PREFIXES[randomBytes(1)[0] % PREFIXES.length]}-${pick(B32, 8)}`;
}
export const IMG_LABEL_RE = /^img-[a-z2-7]{8}$/;
export function mintImageLabel(): string {
  return `img-${pick(B32, 8)}`;
}
export const mintSelftestLabel = (): string => `selftest-${pick(B32, 8)}`;
/** Bait password: unique per token and used nowhere real. The Worker recognizes this shape, so change both together. */
export function mintPassword(): string {
  return registerSecret(pick(B62, 24));
}

export type Prompt = { id: string; render: (host: string, password: string) => string };
/** Prompts come from a local file so that your wording is never the published wording. */
export function loadPrompts(path = process.env.LLM_CANARY_PROMPTS ?? "prompts.json"): Prompt[] {
  if (!existsSync(path)) throw new Error(`prompts file not found at ${path}; copy prompts.example.json and reword it, or set LLM_CANARY_PROMPTS`);
  const prompts: unknown = parseJsonFile(path);
  if (!Array.isArray(prompts) || !prompts.length || !prompts.every((p) => typeof p === "string" && p.includes("{host}") && p.includes("{password}"))) {
    throw new Error(`${path} must be a JSON array of strings that each contain {host} and {password}`);
  }
  return prompts.map((text: string, i) => ({ id: `prompt-${i + 1}`,
    render: (host, password) => text.replaceAll("{host}", host).replaceAll("{password}", password) }));
}
export function parseJsonFile(path: string): unknown {
  try { return JSON.parse(readFileSync(path, "utf8")); }
  catch (e) { throw new Error(`${path} is not valid JSON: ${e instanceof Error ? e.message : String(e)}`); }
}

export type TokenRow = { label: string; endpoint: string; model: string; route: string; pass_sha256: string; started_at: string; finished_at: string | null; status: string; smoke?: number };

/** Alerts from smoke/test runs carry a "[test]" prefix so downstream routers can separate rehearsal alerts. */
export function alertTitle(base: string, token: Pick<TokenRow, "smoke"> | null): string {
  return token?.smoke ? `[test] ${base}` : base;
}

/** Hours the sender has been silent, counted from the later of the last non-smoke run and arming. */
export function senderSilentHours(lastRunAt: string | null, armedAt: string | null, now = Date.now()): number | null {
  if (!armedAt) return null;
  const ref = Math.max(Date.parse(armedAt), lastRunAt ? Date.parse(lastRunAt) : 0);
  return (now - ref) / 3_600_000;
}

export type RemoteHit = {
  id: number; ts: string; label: string; method: string | null; path: string | null; ip: string | null; asn: number | null;
  as_org: string | null; country: string | null; client: string | null; bait_sha256: string;
};
export type HitKind = "credential" | "late" | "early";

/** Classify a hit against the token it names. Seeing the bait password outranks timing. */
export function classify(hit: RemoteHit, token: TokenRow, windowSec = WINDOW_SEC): { kind: HitKind; delaySec: number } {
  const delaySec = (Date.parse(hit.ts) - Date.parse(token.finished_at ?? token.started_at)) / 1000;
  if (hit.bait_sha256.split(" ").includes(token.pass_sha256)) return { kind: "credential", delaySec };
  return { kind: delaySec > windowSec ? "late" : "early", delaySec };
}

export function fmtDelay(sec: number | null): string {
  if (sec == null) return "?";
  const s = Math.max(0, Math.round(sec));
  if (s < 120) return `${s}s`;
  if (s < 7200) return `${Math.round(s / 60)}m`;
  if (s < 172800) return `${(s / 3600).toFixed(1)}h`;
  return `${(s / 86400).toFixed(1)}d`;
}

/** Historical failures stay in SQLite; only currently configured targets raise reachability alerts. */
export function activeFailureStreaks<T extends { endpoint: string; model: string; route: string }>(
  rows: readonly T[],
  targets: readonly { endpoint: string; model: string; route: string }[],
): T[] {
  const active = new Set(targets.map((t) => JSON.stringify([t.endpoint, t.model, t.route])));
  return rows.filter((r) => active.has(JSON.stringify([r.endpoint, r.model, r.route])));
}
