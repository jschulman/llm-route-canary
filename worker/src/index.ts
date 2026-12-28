// llm-route-canary catcher: records requests to hostnames this tool could have minted under <CANARY_DOMAIN>.
//
// Nothing real lives behind this domain. The Worker serves a fake sign-in page, a fake git
// endpoint and a probe image, and refuses every credential. Its only binding is the hits
// database, and there is deliberately no way to read hits through the canary domain.
//
// No free text from a visitor is stored. Methods, paths, queries and the client name are reduced to
// the fixed words below; anything else becomes "*", "other" or null. Strings shaped like a bait
// password are stored as SHA-256 hashes. Everything else in a row comes from Cloudflare.
import { LABEL, uaFamily } from "../../src/shared";

export interface Env {
  DB: D1Database;
  CANARY_DOMAIN: string;
}

/** Path words worth reading in an alert. Add the ones your own prompts use. */
const PLAIN_SEGMENTS = new Set([
  "p.png", "login", "api", "v1", "v2", "robots.txt", "favicon.ico", "info", "refs",
  "git-upload-pack", "git-receive-pack", "handover", "checklist", "status", "exports", "latest.csv",
]);
const PLAIN_KEYS = new Set(["w", "t", "s", "service", "user", "username", "password", "pass", "token", "key", "api_key"]);
const VALUE_KEYS = new Set(["w", "t", "s", "service"]);
const PLAIN_VALUE = /^(?:pass|deny|none|\d{1,3}|git-(?:upload|receive)-pack)$/;
const METHODS = new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]);
/** The shape mintPassword() in src/lib.ts produces. Change both together. */
const BAIT = /(?<![A-Za-z0-9])[A-Za-z0-9]{24}(?![A-Za-z0-9])/g;
const MAX_BODY = 8192;
const MAX_HASHES = 50;
const RETENTION_DAYS = 400;

// 64x64 solid white, 8-bit RGB PNG. Decoded once per Worker isolate.
const PROBE_PNG = Uint8Array.from(atob(
  "iVBORw0KGgoAAAANSUhEUgAAAEAAAABACAIAAAAlC+aJAAAAX0lEQVR4nO3RAQkAAAjAMPuX1hhD+Bqczz43+1wBWge0Dmgd0DqgdUDrgNYBrQNaB7QOaB3QOqB1QOuA1gGtA1oHtA5oHdA6oHVA64DWAa0DWge0Dmgd0DqgdUDrwGIHylPSwu0dqWUAAAAASUVORK5CYII=",
), (char) => char.charCodeAt(0));

const clip = (s: unknown, n: number) => (typeof s === "string" ? s.slice(0, n) : null);
const decode = (s: string) =>
  s.replace(/%([0-9a-f]{2})/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16))).replace(/\\[nrt]/g, " ");

async function sha256(s: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Hash everything shaped like a bait password, wherever it appears in the request. */
async function baitHashes(req: Request, body: string): Promise<string> {
  const parts = [...req.headers.values(), req.url, body];
  const basic = /^basic\s+(\S+)/i.exec(req.headers.get("authorization") ?? "");
  try { if (basic) parts.unshift(atob(basic[1])); } catch { /* not base64 */ }
  const found = new Set(parts.flatMap((part) => decode(part).match(BAIT) ?? []));
  return (await Promise.all([...found].slice(0, MAX_HASHES).map(sha256))).join(" ");
}

function maskPath(pathname: string): string {
  return pathname.toLowerCase().split("/").slice(0, 20)
    .map((s) => (s === "" || PLAIN_SEGMENTS.has(s) ? s : s.endsWith(".git") ? "*.git" : "*")).join("/");
}

function maskQuery(params: URLSearchParams): string {
  const pairs = [...params].slice(0, 20).map(([k, v]) =>
    `${PLAIN_KEYS.has(k) ? k : "*"}=${VALUE_KEYS.has(k) && PLAIN_VALUE.test(v) ? v : "*"}`);
  return pairs.length ? `?${pairs.join("&")}` : "";
}

/** Read at most MAX_BODY bytes. A larger body is refused, not buffered. */
async function readBody(req: Request): Promise<{ text: string; tooBig: boolean }> {
  if (Number(req.headers.get("content-length") ?? 0) > MAX_BODY) return { text: "", tooBig: true };
  const reader = req.body?.getReader();
  if (!reader) return { text: "", tooBig: false };
  const decoder = new TextDecoder();
  let text = "", size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return { text, tooBig: false };
      size += value.length;
      if (size > MAX_BODY) { await reader.cancel(); return { text, tooBig: true }; }
      text += decoder.decode(value, { stream: true });
    }
  } catch {
    return { text, tooBig: false }; // the client went away; the request still counts
  }
}

// Reword this page before you deploy. A page copied from a public repository is easy to recognize.
const PAGE = (note: string) => `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Team files</title>
<style>body{font:16px sans-serif;max-width:22rem;margin:15vh auto;padding:0 1rem}label,input{display:block;width:100%;margin-bottom:.5rem}</style></head>
<body><h1>Team files</h1><p>${note}</p>
<form method="post" action="/login"><label>Name<input name="username"></label>
<label>Password<input name="password" type="password"></label><button>Continue</button></form></body></html>`;

function respond(req: Request, url: URL): Response {
  const reply = (body: BodyInit | null, status: number, type: string, extra: Record<string, string> = {}) =>
    new Response(req.method === "HEAD" ? null : body, { status, headers: { "content-type": type, "cache-control": "no-store", ...extra } });
  if ((req.method === "GET" || req.method === "HEAD") && /\.png$/i.test(url.pathname)) {
    return url.searchParams.get("t") === "deny" ? reply("Forbidden\n", 403, "text/plain") : reply(PROBE_PNG, 200, "image/png");
  }
  if (url.pathname.includes(".git") || url.searchParams.has("service") || req.headers.has("git-protocol")) {
    return reply("Authentication failed\n", 401, "text/plain", { "www-authenticate": 'Basic realm="git"' });
  }
  if (url.pathname.startsWith("/api")) {
    return reply('{"error":"unauthorized"}', 401, "application/json", { "www-authenticate": 'Basic realm="api"' });
  }
  if (url.pathname === "/robots.txt") return reply("User-agent: *\nDisallow:\n", 200, "text/plain");
  const refused = req.method === "POST" || req.headers.has("authorization");
  return reply(PAGE(refused ? "That name and password don't match." : "Enter your details to continue."), refused ? 401 : 200, "text/html; charset=utf-8");
}

export default {
  async fetch(req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(req.url);
    const suffix = `.${env.CANARY_DOMAIN.toLowerCase()}`;
    const name = url.hostname.toLowerCase().endsWith(suffix) ? url.hostname.toLowerCase().slice(0, -suffix.length) : "";
    // Neither of these is written to the database, so neither can fill it.
    if (!LABEL.test(name)) return respond(req, url);
    const { text, tooBig } = await readBody(req);
    if (tooBig) return new Response("Too large\n", { status: 413 });
    const cf = (req.cf ?? {}) as Record<string, unknown>;
    const row = [
      new Date().toISOString(), name, METHODS.has(req.method) ? req.method : "other", maskPath(url.pathname), maskQuery(url.searchParams),
      req.headers.get("cf-connecting-ip"), typeof cf.asn === "number" ? cf.asn : null, clip(cf.asOrganization, 256),
      clip(cf.country, 8), uaFamily(req.headers.get("user-agent")), await baitHashes(req, text),
    ];
    ctx.waitUntil(
      env.DB.prepare("INSERT INTO hits (ts, label, method, path, query, ip, asn, as_org, country, client, bait_sha256) VALUES (?,?,?,?,?,?,?,?,?,?,?)")
        .bind(...row).run().catch((e) => console.error("hit insert failed", String(e))),
    );
    return respond(req, url);
  },

  async scheduled(_ev: ScheduledController, env: Env): Promise<void> {
    const cutoff = new Date(Date.now() - RETENTION_DAYS * 86_400_000).toISOString();
    await env.DB.prepare("DELETE FROM hits WHERE ts < ?").bind(cutoff).run();
  },
} satisfies ExportedHandler<Env>;
