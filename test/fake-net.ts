// Preloaded into the CLI by cli.test.ts. Replaces the network with the real Worker, a local SQLite
// file standing in for D1, and a fake provider. Any other request fails the test.
import { Database } from "bun:sqlite";
import { appendFileSync, readFileSync } from "node:fs";
import { join } from "node:path";
import worker from "../worker/src/index";

const db = new Database(process.env.FAKE_D1!);
db.exec(readFileSync(join(import.meta.dir, "..", "worker", "schema.sql"), "utf8"));
const env = { CANARY_DOMAIN: "canary.test", DB: { prepare: (sql: string) => ({ bind: (...values: any[]) => ({ run: async () => db.query(sql).run(...values) }) }) } };

let queries = 0;
globalThis.fetch = (async (input: any, init: any = {}) => {
  const url = new URL(String(input));
  const headers = new Headers(init.headers);
  if (url.hostname === "llm.test") {
    appendFileSync(process.env.FAKE_LOG!, `${init.body}\n`);
    const mode = process.env.FAKE_PROVIDER ?? "ok";
    // A provider that echoes the whole request back in its error, key and prompt included.
    if (mode === "echo") return Response.json({ error: { message: `bad request: key=${headers.get("authorization")!.slice(7)} body=${init.body}` } }, { status: 400 });
    if (mode === "down") throw new Error("connection refused");
    if (mode === "hostile") return Response.json({ error: { message: 'Authorization: "quoted\u001b[2J\nnext line' } }, { status: 400 });
    return Response.json({ id: "chatcmpl-abc123" });
  }
  // FAKE_SELLERS lists the catalogue's seller tags; without it the catalogue is down.
  if (url.hostname === "openrouter.ai" && url.pathname.endsWith("/endpoints")) {
    const sellers = process.env.FAKE_SELLERS;
    return sellers ? Response.json({ data: { endpoints: sellers.split(",").map((tag) => ({ tag })) } }) : new Response("down", { status: 503 });
  }
  if (url.hostname === "openrouter.ai" && init.method === "POST") {
    appendFileSync(process.env.FAKE_LOG!, `${init.body}\n`);
    return Response.json({ id: "gen-abc123" });
  }
  if (url.hostname === "openrouter.ai") return new Response("no", { status: 404 });
  if (url.hostname.endsWith(".canary.test")) {
    if (process.env.FAKE_CATCHER === "down") throw new Error("unable to verify the first certificate");
    if (process.env.FAKE_CATCHER === "deaf") return new Response("someone else's page");
    const pending: Promise<unknown>[] = [];
    const response = await worker.fetch(new Request(url, init) as any, env as any, { waitUntil: (p: Promise<unknown>) => pending.push(p) } as any);
    await Promise.all(pending);
    return response;
  }
  if (url.hostname === "api.cloudflare.com") {
    new Request(url, init); // refuses a malformed token, as the real fetch does
    if (process.env.FAKE_D1_DOWN || ++queries > Number(process.env.FAKE_D1_QUERIES ?? Infinity)) return new Response("no", { status: 500 });
    const { sql, params } = JSON.parse(init.body);
    return Response.json({ success: true, result: [{ success: true, results: db.query(sql).all(...params) }] });
  }
  throw new Error(`unexpected request to ${url.hostname}`);
}) as typeof fetch;
Bun.sleep = async () => {};
