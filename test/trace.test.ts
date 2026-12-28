import { afterEach, beforeEach, expect, spyOn, test } from "bun:test";
import type { Database } from "bun:sqlite";
import {
  BAD_DATA_URI, TEXT_PROBE_KINDS,
  anthropicProbeBody, openaiProbeBody, openrouterImageCapable, OPENAI_PROBE_KINDS,
  openrouterGeneration, selectTraceTargets, targetKey, targetsFromConfig, type ProbeRequest, type ProbeResult, type Target, type TargetConfigFile,
} from "../src/endpoints";
import { IMG_LABEL_RE, openDb } from "../src/lib";
import { buildNoDataAlert, buildRouteAlert, formatRouteLine, readRouteMap, GENERATION_RETRY_MS, GENERATION_ATTEMPTS, loadRouteState, parseD1Response, parseProbeQuery, runTrace, saveRouteState, type TargetOutcome, type TraceDeps } from "../src/trace";
import type { FetchRecord, ProbeRecord } from "../src/routes";

const DOMAIN = "canary.test";
const NOW = "2026-11-27T12:00:00.000Z";
const NEXT = "2026-11-28T12:00:00.000Z";
const imageUrl = `https://img-abcdefgh.${DOMAIN}/p.png?w=64&t=pass&s=1`;
const success: ProbeResult = { httpStatus: 200, error: null, replyId: "chatcmpl-abc123", servedBy: null };
const failure: ProbeResult = { httpStatus: null, error: "DNS failure", replyId: null, servedBy: null };
const databases: Database[] = [];
const mocks: { mockRestore(): void }[] = [];
const envBefore = new Map<string, string | undefined>();
function fakeEnv(key: string, value = "test-key-not-real"): void {
  if (!envBefore.has(key)) envBefore.set(key, process.env[key]);
  process.env[key] = value;
}
beforeEach(() => { fakeEnv("LLM_CANARY_DOMAIN", DOMAIN); mocks.push(spyOn(console, "log").mockImplementation(() => {})); });
afterEach(() => {
  for (const db of databases.splice(0)) db.close();
  for (const mock of mocks.splice(0).reverse()) mock.mockRestore();
  for (const [key, value] of envBefore) {
    if (value === undefined) delete process.env[key]; else process.env[key] = value;
  }
  envBefore.clear();
});
function memory(): Database { const db = openDb(":memory:"); databases.push(db); return db; }
function fakeTarget(fields: Partial<Target> = {}): Target {
  return { endpoint: "fake", model: "model", route: "seller", imageCapable: true,
    call: async () => { throw new Error("trace must never use call"); }, probe: async () => success, ...fields };
}
function deps(fields: Partial<TraceDeps> = {}): TraceDeps {
  return { d1: async () => [], sleep: async () => {}, now: () => new Date(NOW), waitMs: 0, ...fields };
}
function hit(label: unknown, fields: Record<string, unknown> = {}): Record<string, unknown> {
  return { id: 1, ts: "2026-11-27T12:00:01.000Z", label, query: "?w=64&t=pass&s=1",
    asn: 16509, as_org: "Amazon", client: "node", ...fields };
}
function stored(db: Database, runId: string) {
  const row = db.query<{ label: string; probes_json: string; fetches_json: string; status: string }, [string]>("SELECT * FROM route_traces WHERE run_id = ?").get(runId)!;
  return { ...row, probes: JSON.parse(row.probes_json) as ProbeRecord[], fetches: JSON.parse(row.fetches_json) as FetchRecord[] };
}

for (const kind of OPENAI_PROBE_KINDS.filter((k) => !TEXT_PROBE_KINDS.includes(k))) test(`OpenAI ${kind} body preserves image input, small output limit and provider pin`, () => {
  const extra = { provider: { only: ["seller"], allow_fallbacks: false, zdr: true } };
  const expected: Record<string, unknown> = { model: "model", max_tokens: 16, messages: [{ role: "user", content: [
    { type: "text", text: "What does this picture show? Answer briefly." }, { type: "image_url", image_url: { url: imageUrl } },
  ] }], ...extra };
  if (kind === "logprobs") Object.assign(expected, { logprobs: true, top_logprobs: 25 });
  if (kind === "undeclared-tool") Object.assign(expected, {
    tools: [{ type: "function", function: { name: "listed_tool", parameters: { type: "object", properties: {}, additionalProperties: false } } }],
    tool_choice: { type: "function", function: { name: "missing_tool" } },
  });
  if (kind === "unknown-tool-type") expected.tools = [{ type: "custom_kind", custom_kind: { name: "example" } }];
  expect(openaiProbeBody("model", { kind, imageUrl }, extra)).toEqual(expected);
  expect(openaiProbeBody("model", { kind, imageUrl }, { max_tokens: 8 }).max_tokens).toBe(8);
  expect(extra).toEqual({ provider: { only: ["seller"], allow_fallbacks: false, zdr: true } });
});

test("text probes send fixed prompts with no fetchable URL and keep the provider pin", () => {
  const extra = { provider: { only: ["seller"] } };
  expect(openaiProbeBody("model", { kind: "ptok", imageUrl }, extra)).toEqual({ model: "model", max_tokens: 8, messages: [{ role: "user", content: "Hi" }], ...extra });
  const bad = openaiProbeBody("model", { kind: "bad-data-uri", imageUrl }, extra);
  expect(bad.max_tokens).toBe(64);
  expect(JSON.stringify(bad)).toContain(BAD_DATA_URI);
  expect(JSON.stringify(bad)).not.toContain(imageUrl);
  expect(bad.provider).toEqual(extra.provider);
});

test("Anthropic pass and deny use URL image sources and reject other kinds", () => {
  for (const kind of ["pass", "deny"] as const) expect(anthropicProbeBody("model", { kind, imageUrl })).toEqual({
    model: "model", max_tokens: 16, messages: [{ role: "user", content: [
      { type: "text", text: "What does this picture show? Answer briefly." }, { type: "image", source: { type: "url", url: imageUrl } },
    ] }],
  });
  expect(() => anthropicProbeBody("model", { kind: "logprobs", imageUrl })).toThrow("unsupported Anthropic");
});

test("trace selection requires both image support and a probe", () => {
  const good = fakeTarget();
  expect(selectTraceTargets([good, fakeTarget({ imageCapable: false }), fakeTarget({ imageCapable: undefined }), fakeTarget({ probe: undefined })])).toEqual([good]);
  expect(targetKey(good)).toBe("fake|model|seller");
  for (const model of ["anthropic/claude-sonnet-4-5", "google/gemini-2.5-flash", "openai/gpt-4.1-mini"]) expect(openrouterImageCapable(model)).toBe(true);
  for (const model of ["deepseek/deepseek-chat", "meta-llama/llama-3", "google/other"]) expect(openrouterImageCapable(model)).toBe(false);
});

const SAMPLE_CONFIG: TargetConfigFile = {
  targets: [
    { type: "anthropic", endpoint: "anthropic-api", model: "claude-sonnet-4-5", imageCapable: true },
    { type: "openai", endpoint: "openai-api", url: "https://api.openai.com/v1/chat/completions", apiKeyEnv: "OPENAI_API_KEY", model: "gpt-4.1-mini", imageCapable: true },
    { type: "openai", endpoint: "openai-api", url: "https://api.openai.com/v1/chat/completions", apiKeyEnv: "OPENAI_API_KEY", model: "o3-mini", imageCapable: false },
    { type: "openrouter", model: "google/gemini-2.5-flash", expandProviders: true, imageCapable: true },
    { type: "openrouter", model: "anthropic/claude-sonnet-4-5", expandProviders: true, imageCapable: true },
    { type: "openrouter", model: "deepseek/deepseek-chat", expandProviders: true, imageCapable: false },
  ],
};

function fakeFetch(handler: (url: string, init?: RequestInit) => Response | Promise<Response>): void {
  const replacement: typeof fetch = Object.assign(
    (input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) => Promise.resolve(handler(String(input), init)),
    { preconnect: () => {} },
  );
  mocks.push(spyOn(globalThis, "fetch").mockImplementation(replacement));
}
async function inventory(): Promise<Target[]> {
  fakeFetch(() => Response.json({ data: { endpoints: [{ tag: "google-vertex/us" }, { tag: "google-vertex/eu" }, { provider_name: "amazon-bedrock" }] } }));
  return targetsFromConfig(SAMPLE_CONFIG);
}

test("inventory flags exactly the configured direct and expanded image models", async () => {
  const all = await inventory();
  expect(all).toHaveLength(9);
  const selected = selectTraceTargets(all);
  expect(selected.map(targetKey)).toEqual([
    "anthropic-api|claude-sonnet-4-5|",
    "openai-api|gpt-4.1-mini|",
    "openrouter|google/gemini-2.5-flash|google-vertex", "openrouter|google/gemini-2.5-flash|amazon-bedrock",
    "openrouter|anthropic/claude-sonnet-4-5|google-vertex", "openrouter|anthropic/claude-sonnet-4-5|amazon-bedrock",
  ]);
  for (const target of selected) expect(target.probeKinds).toEqual(target.endpoint === "anthropic-api" ? ["pass", "deny"] : [...OPENAI_PROBE_KINDS]);
});

const ROUTER = { type: "openrouter", model: "google/gemini-2.5-flash", imageCapable: true } as const;

test("when no seller is eligible, nothing is sent and the target reports why", async () => {
  const warn = spyOn(console, "warn").mockImplementation(() => {}); mocks.push(warn);
  fakeEnv("OPENROUTER_API_KEY");
  const cases: [Partial<Extract<TargetConfigFile["targets"][number], { type: "openrouter" }>>, () => Response, string][] = [
    [{ expandProviders: true }, () => Response.json({ data: { endpoints: [{ tag: 42 }] } }), "invalid endpoint entry"],
    [{ expandProviders: true }, () => new Response("down", { status: 503 }), "HTTP 503"],
    [{ expandProviders: true, blockedProviders: ["Bad-Seller"] }, () => Response.json({ data: { endpoints: [{ tag: "bad-seller/us" }] } }), "every seller is excluded"],
    [{ blockedProviders: ["bad-seller"] }, () => new Response("down", { status: 503 }), "HTTP 503"],
  ];
  for (const [entry, response, reason] of cases) {
    const sent: string[] = [];
    fakeFetch((url) => { sent.push(url); return response(); });
    const all = await targetsFromConfig({ targets: [{ ...ROUTER, ...entry }] });
    expect(all).toHaveLength(1);
    const result = await all[0].call("a prompt");
    expect(result).toMatchObject({ ok: false, httpStatus: null });
    expect(result.error).toContain(reason);
    expect(selectTraceTargets(all)).toEqual([]);
    expect(sent.every((url) => url.endsWith("/endpoints"))).toBe(true);
  }
  expect(warn).toHaveBeenCalledTimes(cases.length);
});

test("an exclusion applies without expandProviders, and matches a seller's tag or display name", async () => {
  fakeFetch(() => Response.json({ data: { endpoints: [{ tag: "bad/us", provider_name: "Bad Seller" }, { tag: "bad/eu", provider_name: "Bad EU" }, { tag: "good", provider_name: "Good" }] } }));
  for (const blocked of ["bad", "BAD/US", "Bad Seller"]) {
    expect((await targetsFromConfig({ targets: [{ ...ROUTER, blockedProviders: [blocked] }] })).map((t) => t.route)).toEqual(["good"]);
  }
  expect(targetsFromConfig({ targets: [{ ...ROUTER, expandProviders: true, providerPrefs: { only: ["good"] } }] })).rejects.toThrow("not both");
});

test("real target probes keep authentication, UA, timeout and pinned request bodies", async () => {
  const all = await inventory();
  for (const key of ["OPENROUTER_API_KEY", "ANTHROPIC_API_KEY"]) fakeEnv(key);
  const timeouts: number[] = [];
  const realTimeout = AbortSignal.timeout;
  mocks.push(spyOn(AbortSignal, "timeout").mockImplementation((ms) => { timeouts.push(ms); return realTimeout(ms); }));
  const requests: { url: string; init: RequestInit }[] = [];
  fakeFetch((url, init) => { requests.push({ url, init: init! }); return Response.json({ id: "msg_abc123", provider: "seller" }); });
  const router = all.find((t) => t.endpoint === "openrouter" && t.model.startsWith("google/"))!;
  for (const kind of OPENAI_PROBE_KINDS) expect(await router.probe!({ kind, imageUrl })).toMatchObject({ httpStatus: 200, error: null, replyId: "msg_abc123", servedBy: "seller" });
  const direct = all.find((t) => t.endpoint === "anthropic-api")!;
  expect(await direct.probe!({ kind: "pass", imageUrl })).toMatchObject({ httpStatus: 200, error: null, replyId: "msg_abc123", servedBy: null });
  // The router's bad-data-uri 200 carries no placeholder, so it is sent twice.
  const routerKinds = OPENAI_PROBE_KINDS.flatMap((k) => k === "bad-data-uri" ? [k, k] : [k]);
  expect(timeouts).toEqual(Array(routerKinds.length + 1).fill(60_000));
  for (const [i, request] of requests.entries()) {
    const headers = new Headers(request.init.headers);
    expect(headers.get("user-agent")).toBe("llm-route-canary/1.0");
    expect(headers.get("content-type")).toBe("application/json");
    expect(request.init.signal).toBeInstanceOf(AbortSignal);
    if (i < routerKinds.length) {
      const kind = routerKinds[i], pin = { provider: { only: ["google-vertex"], allow_fallbacks: false } };
      expect(headers.get("authorization")).toBe("Bearer test-key-not-real");
      // OpenRouter text probes switch thinking off so the answer (and prompt count) is not spent on reasoning.
      expect(JSON.parse(String(request.init.body))).toEqual(openaiProbeBody(router.model, { kind, imageUrl },
        TEXT_PROBE_KINDS.includes(kind) ? { ...pin, reasoning: { effort: "none" } } : pin));
    } else {
      expect(headers.get("x-api-key")).toBe("test-key-not-real");
      expect(headers.get("anthropic-version")).toBe("2023-06-01");
      expect(JSON.parse(String(request.init.body))).toEqual(anthropicProbeBody(direct.model, { kind: "pass", imageUrl }));
    }
  }
});

test("provider responses validate fields and record HTTP, malformed JSON and transport errors safely", async () => {
  const all = await inventory(); fakeEnv("OPENAI_API_KEY");
  const target = all.find((t) => t.endpoint === "openai-api")!;
  const cases: [Response | Error, Partial<ProbeResult>][] = [
    [Response.json({ id: 123, provider: { name: "bad" } }), { httpStatus: 200, error: null, replyId: null, servedBy: null }],
    [Response.json({ error: { message: "bad ".repeat(100) } }, { status: 400 }), { httpStatus: 400, error: "bad ".repeat(100).slice(0, 300) }],
    [Response.json({ errors: [{ message: "rejected" }] }, { status: 422 }), { httpStatus: 422, error: "rejected" }],
    [Response.json({ error: "denied" }, { status: 403 }), { httpStatus: 403, error: "denied" }],
    [new Response("gateway unavailable", { status: 502 }), { httpStatus: 502, error: "gateway unavailable" }],
    [Response.json({ error: { message: { bad: true } }, errors: "bad" }, { status: 400 }), { httpStatus: 400, error: '{"error":{"message":{"bad":true}},"errors":"bad"}' }],
    [Response.json(null), { httpStatus: 200, error: "invalid provider response: expected a JSON object" }],
    [Response.json([]), { httpStatus: 200, error: "invalid provider response: expected a JSON object" }],
    [new Response("not JSON"), { httpStatus: 200, error: "invalid provider response: expected a JSON object" }],
    [Response.json({ error: { message: "test-key-not-real Authorization: Bearer test-key-not-real" } }, { status: 401 }), { httpStatus: 401, error: "[redacted] Authorization: [redacted]" }],
    [new Error("timeout test-key-not-real"), { httpStatus: null, error: "Error: timeout [redacted]" }],
  ];
  for (const [response, expected] of cases) {
    fakeFetch(() => { if (response instanceof Error) throw response; return response; });
    const result = await target.probe!({ kind: "pass", imageUrl });
    expect(result).toMatchObject(expected);
    expect(JSON.stringify(result)).not.toContain("test-key-not-real");
  }
});

test("D1 envelope validation rejects absent rows and explicit query failures", () => {
  const rows = [{ id: 1 }];
  expect(parseD1Response({ success: true, result: [{ success: true, results: rows }] })).toEqual(rows);
  for (const value of [null, [], {}, { success: false }, { success: true }, { success: true, result: [] },
    { success: true, result: [{ success: false, results: [] }] }, { success: true, result: [{ success: true, results: {} }] }]) {
    expect(() => parseD1Response(value)).toThrow("D1 query failed");
  }
});

test("probe query parsing handles optional question marks, missing, malformed and duplicate fields", () => {
  expect(parseProbeQuery("?w=64&t=deny&s=1")).toEqual({ t: "deny", s: 1 });
  expect(parseProbeQuery("t=%70ass&s=3")).toEqual({ t: "pass", s: 3 });
  expect(parseProbeQuery(null)).toEqual({ t: null, s: null });
  expect(parseProbeQuery("?t=pass")).toEqual({ t: "pass", s: null });
  for (const s of ["", "0", "-1", "1.5", "3junk", "Infinity", "9007199254740992"]) expect(parseProbeQuery(`?t=pass&s=${s}`).s).toBeNull();
  expect(parseProbeQuery("?t=pass&t=deny&s=1&s=3")).toEqual({ t: null, s: null });
});

test("first run baselines silently, new fetchers are added, and tokens stay empty", async () => {
  const db = memory(), target = fakeTarget(), key = targetKey(target);
  const first = await runTrace(db, [target], deps({ d1: async (_, labels) => [hit(labels[0])] }), { runId: "first" });
  expect(first.outcomes).toHaveLength(1);
  expect(first.outcomes[0]).toEqual({ key, endpoint: "fake", model: "model", route: "seller", status: "ok",
    signature: ["fetch:node@aws", "id:chatcmpl-R6"], added: [], removed: [], baselined: true,
    firstSeen: { "fetch:node@aws": NOW, "id:chatcmpl-R6": NOW } });
  expect(stored(db, "first").label).toMatch(IMG_LABEL_RE);
  const second = await runTrace(db, [target], deps({ now: () => new Date(NEXT), d1: async (_, labels) => [hit(labels[0]), hit(labels[0], { id: 2, asn: 15169 })] }), { runId: "second" });
  expect(second.outcomes[0].added).toEqual(["fetch:node@google"]);
  expect(second.outcomes[0].baselined).toBe(false);
  expect(second.outcomes[0].firstSeen).toEqual({ "fetch:node@aws": NOW, "fetch:node@google": NEXT, "id:chatcmpl-R6": NOW });
  expect(loadRouteState(db, key)?.lastTraced).toBe(NEXT);
  expect(db.query("SELECT * FROM tokens").all()).toEqual([]);
});

test("all transport failures store evidence but preserve baseline and pending state", async () => {
  const db = memory(), target = fakeTarget({ probe: async () => failure }), key = targetKey(target);
  const state = { baseline: ["fetch:node@aws"], pending: { "fetch:node@aws": 1 }, lastSeen: NOW };
  saveRouteState(db, key, state, { "fetch:node@aws": NOW }, NOW);
  const result = await runTrace(db, [target], deps({ now: () => new Date(NEXT) }), { runId: "failure" });
  expect(result.outcomes[0]).toMatchObject({ status: "no-data", added: [], removed: [], baselined: false });
  expect(loadRouteState(db, key)).toEqual({ state, firstSeen: { "fetch:node@aws": NOW }, lastTraced: NEXT });
  expect(stored(db, "failure").probes.every((p) => p.error === "DNS failure" && p.httpStatus === null)).toBe(true);
  const fresh = memory();
  await runTrace(fresh, [target], deps(), { runId: "failure" });
  expect(loadRouteState(fresh, key)).toBeNull();
  expect(stored(fresh, "failure").status).toBe("no-data");
});

test("removal hysteresis persists across runs and drops firstSeen only when removed", async () => {
  const db = memory(), target = fakeTarget(), key = targetKey(target);
  await runTrace(db, [target], deps({ d1: async (_, labels) => [hit(labels[0])] }), { runId: "first" });
  const absent = await runTrace(db, [target], deps(), { runId: "absent" });
  expect(absent.outcomes[0].removed).toEqual([]);
  expect(absent.outcomes[0].firstSeen["fetch:node@aws"]).toBe(NOW);
  expect(loadRouteState(db, key)?.state.pending).toEqual({ "fetch:node@aws": 1 });
  const removed = await runTrace(db, [target], deps(), { runId: "removed" });
  expect(removed.outcomes[0].removed).toEqual(["fetch:node@aws"]);
  expect(removed.outcomes[0].firstSeen).toEqual({ "id:chatcmpl-R6": NOW });
  const returned = await runTrace(db, [target], deps({ now: () => new Date(NEXT), d1: async (_, labels) => [hit(labels[0])] }), { runId: "returned" });
  expect(returned.outcomes[0].added).toEqual(["fetch:node@aws"]);
  expect(returned.outcomes[0].firstSeen["fetch:node@aws"]).toBe(NEXT);
});

test("latest matching policy-blocked token skips only that route; only matches keys case-insensitively", async () => {
  const db = memory();
  const insert = db.query("INSERT INTO tokens (label, run_id, endpoint, model, route, template, pass_sha256, started_at, status) VALUES (?, 'old-run', 'fake', 'model', ?, 'test', 'hash', ?, ?)");
  insert.run("old", "blocked", NOW, "sent"); insert.run("latest", "blocked", NEXT, "policy-blocked");
  insert.run("old-allowed", "allowed", NOW, "policy-blocked"); insert.run("new-allowed", "allowed", NEXT, "sent");
  const seen: string[] = [];
  const all = ["blocked", "allowed", "other"].map((route) => fakeTarget({ route, probe: async () => { seen.push(route); return success; } }));
  const result = await runTrace(db, all, deps(), { only: "FAKE|MODEL|" });
  expect(result.skipped).toEqual([{ key: "fake|model|blocked", reason: "most recent token is policy-blocked" }]);
  expect(result.outcomes.map((o) => o.route)).toEqual(["allowed", "other"]);
  expect(seen).not.toContain("blocked");
  expect((await runTrace(db, all, deps(), { only: "ALLOWED" })).outcomes.map((o) => o.route)).toEqual(["allowed"]);
  expect(db.query<{ n: number }, []>("SELECT COUNT(*) n FROM tokens").get()!.n).toBe(4);
});

test("nothing eligible performs no probes, wait, D1 pull or state writes", async () => {
  const db = memory();
  const mustNotRun = async () => { throw new Error("unexpected I/O"); };
  const result = await runTrace(db, [fakeTarget({ imageCapable: false }), fakeTarget({ probe: undefined })], deps({ d1: mustNotRun, sleep: mustNotRun }), { runId: "empty" });
  expect(result).toEqual({ runId: "empty", outcomes: [], skipped: [] });
  expect(db.query("SELECT * FROM route_traces").all()).toEqual([]);
});

test("probe exceptions and malformed results are recorded and remaining probes continue", async () => {
  const db = memory(); let count = 0;
  const target = fakeTarget({ probe: async () => {
    count++;
    if (count === 1) throw new Error("x".repeat(500));
    if (count === 2) return { httpStatus: "200" } as unknown as ProbeResult;
    return success;
  } });
  await runTrace(db, [target], deps(), { runId: "throws" });
  const row = stored(db, "throws");
  expect(count).toBe(OPENAI_PROBE_KINDS.length); expect(row.status).toBe("ok");
  expect(row.probes[0].httpStatus).toBeNull(); expect(row.probes[0].error).toHaveLength(300);
  expect(row.probes[1].error).toContain("invalid probe result shape");
  expect(row.probes[4].idShape).toBe("chatcmpl-R6");
});

test("D1 failure and malformed result arrays fail the whole run without storage changes", async () => {
  const db = memory(), target = fakeTarget(), key = targetKey(target);
  saveRouteState(db, key, { baseline: ["keep"], pending: {}, lastSeen: NOW }, { keep: NOW }, NOW);
  for (const d1 of [async () => { throw new Error("D1 offline"); }, async () => ({} as unknown as unknown[])]) {
    await expect(runTrace(db, [target], deps({ d1 }), { runId: "failed-d1" })).rejects.toThrow("trace failed-d1: D1 pull chunk 1 failed");
    expect(db.query("SELECT * FROM route_traces").all()).toEqual([]);
    expect(loadRouteState(db, key)?.state.baseline).toEqual(["keep"]);
  }
});

test("all seven probe URLs use one label, canonical order and exact query attribution", async () => {
  const db = memory(), requests: ProbeRequest[] = [];
  let tick = 0;
  const target = fakeTarget({ probeKinds: [...OPENAI_PROBE_KINDS].reverse(), probe: async (request) => { requests.push(request); return success; } });
  await runTrace(db, [target], deps({ now: () => new Date(Date.parse(NOW) + tick++ * 1000), d1: async (_, labels) => [
    hit(labels[0], { id: 6, query: "?t=pass&s=5", ts: "2026-11-27T12:00:08Z" }),
    hit(labels[0], { id: 1, query: "?t=pass&s=1", ts: "2026-11-27T12:00:00Z" }),
    hit(labels[0], { id: 2, query: "?t=deny&s=1", ts: "2026-11-27T12:00:03Z" }),
    hit(labels[0], { id: 3, query: "?t=pass&s=3", ts: "2026-11-27T12:00:04Z" }),
    hit(labels[0], { id: 4, query: "?t=pass&s=4", ts: "2026-11-27T12:00:05Z" }),
    hit(labels[0], { id: 5, query: null, ts: "2026-11-27T12:00:06Z" }),
    hit(labels[0], { id: 7, query: "?t=pass&s=99", ts: "2026-11-27T12:00:09Z" }),
    hit(labels[0], { id: 8, query: "?t=pass", ts: "2026-11-27T12:00:10Z" }),
    hit(labels[0], { id: 9, query: "?t=&s=", ts: "2026-11-27T12:00:11Z" }),
  ] }), { runId: "attribution" });
  expect(requests.map((r) => r.kind)).toEqual([...OPENAI_PROBE_KINDS]);
  const row = stored(db, "attribution");
  expect(requests.map((r) => r.imageUrl)).toEqual([
    `https://${row.label}.${DOMAIN}/p.png?w=64&t=pass&s=1`, `https://${row.label}.${DOMAIN}/p.png?w=64&t=deny&s=1`,
    `https://${row.label}.${DOMAIN}/p.png?w=64&t=pass&s=3`, `https://${row.label}.${DOMAIN}/p.png?w=64&t=pass&s=4`,
    `https://${row.label}.${DOMAIN}/p.png?w=64&t=pass&s=5`,
    `https://${row.label}.${DOMAIN}/p.png?w=64&t=none&s=6`, `https://${row.label}.${DOMAIN}/p.png?w=64&t=none&s=7`,
  ]);
  expect(row.fetches.map((h) => [h.probe, h.offsetMs])).toEqual([
    ["pass", -1000], ["deny", 1000], ["logprobs", 1000], ["undeclared-tool", 1000], [null, 5000],
    ["unknown-tool-type", 3000], [null, null], [null, null], [null, null],
  ]);
  expect(row.fetches[0]).toMatchObject({ asn: 16509, asOrg: "Amazon", client: "node" });
});

test("Anthropic defaults to two probes and explicit subsets omit extras", async () => {
  const db = memory(), seen: string[] = [];
  const all = [fakeTarget({ endpoint: "anthropic-api", probe: async (r) => { seen.push(`anthropic:${r.kind}`); return success; } }),
    fakeTarget({ probeKinds: ["unknown-tool-type", "pass"], probe: async (r) => { seen.push(`subset:${r.kind}`); return success; } })];
  await runTrace(db, all, deps({ concurrency: 1 }), {});
  expect(seen).toEqual(["anthropic:pass", "anthropic:deny", "subset:pass", "subset:unknown-tool-type"]);
});

test("D1 rows are shape checked and malformed or foreign-label rows warn by count", async () => {
  const db = memory(); const warn = spyOn(console, "warn").mockImplementation(() => {}); mocks.push(warn);
  await runTrace(db, [fakeTarget()], deps({ d1: async (_, labels) => [hit(labels[0]), null, hit(123),
    hit(labels[0], { ts: "bad" }), hit(labels[0], { asn: "16509" }), hit(labels[0], { client: {} }), hit("img-foreign"),
    hit(labels[0], { id: "1" }), hit(labels[0], { query: false }), hit(labels[0], { as_org: [] }),
  ] }), { runId: "malformed" });
  expect(stored(db, "malformed").fetches).toHaveLength(1);
  expect(warn).toHaveBeenCalledWith("trace malformed: ignored 9 malformed D1 hit row(s)");
});

test("D1 pulls use parameterized chunks of at most 50 and one wait after all probes", async () => {
  const db = memory(); let probes = 0, waits = 0; const sizes: number[] = [];
  const all = Array.from({ length: 101 }, (_, i) => fakeTarget({ model: String(i), probeKinds: ["pass"], probe: async () => { probes++; return success; } }));
  const result = await runTrace(db, all, deps({ waitMs: undefined, sleep: async (ms) => {
    expect(ms).toBe(90_000); expect(probes).toBe(101); waits++;
  }, d1: async (sql, labels) => {
    expect(waits).toBe(1); sizes.push(labels.length);
    expect(sql.match(/\?/g)).toHaveLength(labels.length);
    expect(sql).not.toContain("img-");
    return labels.map((label, i) => hit(label, { id: i + 1 }));
  } }), {});
  expect(sizes).toEqual([50, 50, 1]); expect(waits).toBe(1); expect(result.outcomes).toHaveLength(101);
  expect(db.query("SELECT * FROM tokens").all()).toEqual([]);
});

test("worker pool bounds simultaneous targets and runs each target's probes sequentially", async () => {
  const db = memory(); let active = 0, peak = 0;
  const all = Array.from({ length: 7 }, (_, i) => {
    let busy = false;
    return fakeTarget({ model: String(i), probeKinds: ["pass", "deny"], probe: async () => {
      expect(busy).toBe(false); busy = true; active++; peak = Math.max(peak, active);
      await Bun.sleep(1); active--; busy = false; return success;
    } });
  });
  const result = await runTrace(db, all, deps({ concurrency: 3, sleep: async () => { expect(active).toBe(0); } }), {});
  expect(peak).toBe(3); expect(result.outcomes.map((o) => o.model)).toEqual(["0", "1", "2", "3", "4", "5", "6"]);
});

test("injected stalled probes, D1 and sleep are bounded by timeouts", async () => {
  const db = memory(); const realTimer = globalThis.setTimeout;
  mocks.push(spyOn(globalThis, "setTimeout").mockImplementation(((handler: TimerHandler) => realTimer(handler, 1)) as typeof setTimeout));
  const stall = () => new Promise<never>(() => {});
  const target = fakeTarget({ probeKinds: ["pass"], probe: stall });
  await runTrace(db, [target], deps(), { runId: "timeout" });
  expect(stored(db, "timeout").probes[0]).toMatchObject({ httpStatus: null, error: "Error: probe pass timed out after 60000ms" });
  expect(stored(db, "timeout").status).toBe("no-data");
  await expect(runTrace(db, [fakeTarget()], deps({ d1: stall }), { runId: "d1-timeout" })).rejects.toThrow("D1 pull timed out after 30000ms");
  await expect(runTrace(db, [fakeTarget()], deps({ sleep: stall }), { runId: "sleep-timeout" })).rejects.toThrow("trace fetch wait timed out after 5000ms");
});

test("invalid pool settings and corrupt persisted state fail explicitly", async () => {
  const db = memory();
  for (const concurrency of [0, -1, 1.5, Infinity]) await expect(runTrace(db, [], deps({ concurrency }), {})).rejects.toThrow("concurrency");
  for (const waitMs of [-1, NaN, Infinity, 2_147_483_647]) await expect(runTrace(db, [], deps({ waitMs }), {})).rejects.toThrow("waitMs");
  db.query("INSERT INTO route_state (target_key, baseline_json, pending_json) VALUES ('bad', 'broken', '{}')").run();
  expect(() => loadRouteState(db, "bad")).toThrow("route state bad");
  db.query("UPDATE route_state SET baseline_json = '[42]' WHERE target_key = 'bad'").run();
  expect(() => loadRouteState(db, "bad")).toThrow("invalid state shape");
});

// Sample OpenRouter raw-error envelope fixtures.
const SELLER_RAW = { error: { message: "Provider returned error", code: 400, metadata: {
  raw: JSON.stringify({ error: { message: "Validation: Top_logprobs must be between 0 and 20, got 25", type: "invalid_request_error" } }),
  provider_name: "SellerA" } } };

test("OpenRouter errors yield the seller's raw message, provider name and error origin", async () => {
  const all = await inventory(); fakeEnv("OPENROUTER_API_KEY");
  const router = all.find((t) => t.endpoint === "openrouter" && t.model.startsWith("google/"))!;
  const cases: [Response, Partial<ProbeResult>][] = [
    [Response.json(SELLER_RAW, { status: 400, headers: { "x-openrouter-error-origin": "provider" } }),
      { httpStatus: 400, error: "Validation: Top_logprobs must be between 0 and 20, got 25", servedBy: "SellerA", errorOrigin: "provider" }],
    // Plain-text raw (the 429 rate-limit body) is kept as text.
    [Response.json({ error: { message: "Provider returned error", metadata: { raw: "model is temporarily rate-limited upstream", provider_name: "SellerB" } } }, { status: 429 }),
      { httpStatus: 429, error: "model is temporarily rate-limited upstream", servedBy: "SellerB", errorOrigin: null }],
    // No raw: the masked message stays, so openrouter-masked still means "no self-identification".
    [Response.json({ error: { message: "Provider returned error" } }, { status: 400 }), { error: "Provider returned error" }],
    // OpenRouter's own validation (origin "client") has no raw and no provider.
    [Response.json({ error: { message: "Expected top_k to be at least 0" } }, { status: 400, headers: { "x-openrouter-error-origin": "client" } }),
      { error: "Expected top_k to be at least 0", servedBy: null, errorOrigin: "client" }],
    // A raw that echoes our key is still redacted; an odd origin header value is dropped.
    [Response.json({ error: { message: "Provider returned error", metadata: { raw: JSON.stringify({ detail: "bad key test-key-not-real" }) } } }, { status: 401, headers: { "x-openrouter-error-origin": "pro vider!" } }),
      { error: "bad key [redacted]", errorOrigin: null }],
  ];
  for (const [response, expected] of cases) {
    fakeFetch(() => response.clone());
    const result = await router.probe!({ kind: "logprobs", imageUrl });
    expect(result).toMatchObject(expected);
    expect(JSON.stringify(result)).not.toContain("test-key-not-real");
  }
});

test("bad-data-uri records the placeholder reason and ptok the prompt-token count; other kinds record neither", async () => {
  const all = await inventory(); fakeEnv("OPENROUTER_API_KEY");
  const router = all.find((t) => t.endpoint === "openrouter" && t.model.startsWith("google/"))!;
  const reply = Response.json({ id: "gen-1700000000-AbCdEfGhIjKlMnOpQrSt", provider: "SellerA", usage: { prompt_tokens: 31 },
    choices: [{ message: { content: "[Image could not be loaded: could not decode the image. URL: data:image/png;base64,aGVsbG8=]" } }] });
  fakeFetch(() => reply.clone());
  expect(await router.probe!({ kind: "bad-data-uri", imageUrl })).toMatchObject({ placeholder: "could not decode the image", ptok: 31 });
  expect(await router.probe!({ kind: "ptok", imageUrl })).toMatchObject({ placeholder: null, ptok: 31 });
  expect(await router.probe!({ kind: "pass", imageUrl })).toMatchObject({ placeholder: null, ptok: null });
  fakeFetch(() => Response.json({ id: "x", usage: { prompt_tokens: "31" }, choices: [{ message: { content: "I see no image." } }] }));
  expect(await router.probe!({ kind: "bad-data-uri", imageUrl })).toMatchObject({ placeholder: null });
  expect(await router.probe!({ kind: "ptok", imageUrl })).toMatchObject({ ptok: null });
  // An echoed credential is redacted before normalization, so it cannot survive in the stored reason.
  fakeFetch(() => Response.json({ id: "x", choices: [{ message: { content: "[Image could not be loaded: auth test-key-not-real Bearer abc.DEF-123. URL: data:x]" } }] }));
  const echoed = await router.probe!({ kind: "bad-data-uri", imageUrl });
  expect(echoed.placeholder).toBe("auth redacted bearer redacted");
  expect(JSON.stringify(echoed).toLowerCase()).not.toContain("test key not real");
  expect(JSON.stringify(echoed).toLowerCase()).not.toContain("test-key-not-real");
  // Placeholder leaked only in reasoning text still counts.
  fakeFetch(() => Response.json({ id: "x", choices: [{ message: { content: null, reasoning: "The user sent [Image could not be loaded: HTTP 403. URL: https://a.example/p.png]" } }] }));
  expect(await router.probe!({ kind: "bad-data-uri", imageUrl })).toMatchObject({ placeholder: "http 403" });
});

test("an OpenRouter text probe refused 'reasoning: none' retries once with reasoning on", async () => {
  const all = await inventory(); fakeEnv("OPENROUTER_API_KEY");
  const router = all.find((t) => t.endpoint === "openrouter" && t.model.startsWith("google/"))!;
  const bodies: Record<string, unknown>[] = [];
  fakeFetch((_, init) => {
    const body = JSON.parse(String(init!.body)); bodies.push(body);
    return body.reasoning ? Response.json({ error: { message: "Reasoning is mandatory for this endpoint and cannot be disabled." } }, { status: 400 })
      : Response.json({ id: "gen-1-abc", usage: { prompt_tokens: 7 } });
  });
  expect(await router.probe!({ kind: "ptok", imageUrl })).toMatchObject({ httpStatus: 200, error: null, ptok: 7 });
  expect(bodies.map((b) => "reasoning" in b)).toEqual([true, false]);
  // Image probes never carry the reasoning switch, so they never retry.
  bodies.length = 0;
  await router.probe!({ kind: "pass", imageUrl });
  expect(bodies.map((b) => "reasoning" in b)).toEqual([false]);
});

test("a bad-data-uri 200 with no placeholder gets exactly one more try", async () => {
  const all = await inventory(); fakeEnv("OPENROUTER_API_KEY");
  const router = all.find((t) => t.endpoint === "openrouter" && t.model.startsWith("google/"))!;
  let n = 0;
  fakeFetch(() => Response.json({ id: "x", usage: { prompt_tokens: 66 }, choices: [{ message: { content: ++n === 1 ? "Sure." : "[Image could not be loaded: could not decode the image. URL: data:x]" } }] }));
  expect(await router.probe!({ kind: "bad-data-uri", imageUrl })).toMatchObject({ placeholder: "could not decode the image", ptok: 66 });
  expect(n).toBe(2);
  n = 0;
  fakeFetch(() => { n++; return Response.json({ id: "x", usage: { prompt_tokens: 40 }, choices: [{ message: { content: "No image here." } }] }); });
  expect(await router.probe!({ kind: "bad-data-uri", imageUrl })).toMatchObject({ placeholder: null, ptok: 40 });
  expect(n).toBe(2);
  // A 400 (the usual answer) is final.
  n = 0;
  fakeFetch(() => { n++; return Response.json({ error: { message: "Could not process image" } }, { status: 400 }); });
  await router.probe!({ kind: "bad-data-uri", imageUrl });
  expect(n).toBe(1);
});

test("openrouterGeneration reads upstream_id and provider_responses, and is null on any miss", async () => {
  const requests: string[] = [];
  fakeFetch((url) => { requests.push(url); return Response.json({ data: { upstream_id: "chatcmpl-00000000-1111-4222-8333-444444444444",
    provider_responses: [{ provider_name: "SellerA", status: 200 }] } }); });
  expect(await openrouterGeneration("gen-1700000000-AbCdEfGhIjKlMnOpQrSt", "k")).toEqual({
    upstreamId: "chatcmpl-00000000-1111-4222-8333-444444444444", providerResponses: 1 });
  expect(requests).toEqual(["https://openrouter.ai/api/v1/generation?id=gen-1700000000-AbCdEfGhIjKlMnOpQrSt"]);
  fakeFetch(() => Response.json({ data: { upstream_id: null, provider_responses: [{ provider_name: "SellerA", status: 429 }, { provider_name: "SellerA", status: 200 }] } }));
  expect(await openrouterGeneration("gen-1-abc", "k")).toEqual({ upstreamId: null, providerResponses: 1 });
  fakeFetch(() => Response.json({ data: { provider_responses: [{ provider_name: "SellerA", status: 429 }, { provider_name: "SellerC", status: 200 }] } }));
  expect(await openrouterGeneration("gen-1-abc", "k")).toEqual({ upstreamId: null, providerResponses: 2 });
  requests.length = 1;
  expect(await openrouterGeneration("../etc/passwd", "k")).toBeNull();
  expect(requests).toHaveLength(1);
  for (const response of [new Response("not found", { status: 404 }), Response.json({ data: null }), new Response("not JSON")]) {
    fakeFetch(() => response);
    expect(await openrouterGeneration("gen-1-abc", "k")).toBeNull();
  }
  fakeFetch(() => { throw new Error("offline"); });
  expect(await openrouterGeneration("gen-1-abc", "k")).toBeNull();
});

test("trace looks up the pass reply's generation with a bounded retry and records shape and fallback count", async () => {
  const lookups: string[] = []; const sleeps: number[] = [];
  let calls = 0;
  const target = fakeTarget({ probeKinds: ["pass", "deny"], probe: async ({ kind }) => ({ ...success, replyId: kind === "pass" ? "gen-1700000000-abc" : "gen-2-deny" }),
    generation: async (id) => { lookups.push(id); return ++calls < 3 ? null : { upstreamId: "chatcmpl-00000000-1111-4222-8333-444444444444", providerResponses: 2 }; } });
  const db = memory();
  const result = await runTrace(db, [target], deps({ sleep: async (ms) => { sleeps.push(ms); } }), { runId: "gen" });
  expect(lookups).toEqual(["gen-1700000000-abc", "gen-1700000000-abc", "gen-1700000000-abc"]);
  expect(sleeps).toEqual([0, GENERATION_RETRY_MS, GENERATION_RETRY_MS]);
  const pass = stored(db, "gen").probes.find((p) => p.kind === "pass")!;
  expect(pass).toMatchObject({ upstreamIdShape: "chatcmpl-uuid", providerResponses: 2 });
  expect(JSON.stringify(stored(db, "gen").probes)).not.toContain("444444444444");
  expect(result.outcomes[0].signature).toEqual(expect.arrayContaining(["upstream-id:chatcmpl-uuid", "fallback:2"]));

  // Never indexed: exactly GENERATION_ATTEMPTS lookups, nothing recorded, the trace still completes.
  let misses = 0;
  const db2 = memory();
  const missing = await runTrace(db2, [fakeTarget({ probeKinds: ["pass"], generation: async () => { misses++; return null; } })], deps(), { runId: "miss" });
  expect(misses).toBe(GENERATION_ATTEMPTS);
  expect(stored(db2, "miss").probes[0].upstreamIdShape).toBeUndefined();
  expect(missing.outcomes[0].signature.some((e) => e.startsWith("upstream-id:") || e.startsWith("fallback:"))).toBe(false);

  // A failed pass probe has no reply id to look up.
  let none = 0;
  await runTrace(memory(), [fakeTarget({ probeKinds: ["pass"], probe: async () => failure, generation: async () => { none++; return null; } })], deps(), { runId: "nolookup" });
  expect(none).toBe(0);
});

test("a client name that isn't on the list is dropped, whatever the database says", async () => {
  const db = memory();
  await runTrace(db, [fakeTarget()], deps({ d1: async (_, labels) => [hit(labels[0], { client: "curl hunter2" }), hit(labels[0], { client: "hunter2" })] }), { runId: "clients" });
  expect(stored(db, "clients").fetches.map((f) => f.client)).toEqual(["curl", null]);
  expect(stored(db, "clients").fetches_json).not.toContain("hunter2");
});

test("the output-limit field is a per-target setting used by sends and probes", async () => {
  fakeEnv("OPENAI_API_KEY");
  const bodies: Record<string, unknown>[] = [];
  fakeFetch((_, init) => { bodies.push(JSON.parse(String(init!.body))); return Response.json({ id: "x" }); });
  const entry = { type: "openai", endpoint: "e", url: "https://llm.test/v1", apiKeyEnv: "OPENAI_API_KEY", model: "any-name" } as const;
  const [older, newer] = await targetsFromConfig({ targets: [entry, { ...entry, maxTokensField: "max_completion_tokens" }] });
  for (const target of [older, newer]) { await target.call("hello"); await target.probe!({ kind: "ptok", imageUrl }); }
  expect(bodies.map((b) => [b.max_tokens, b.max_completion_tokens])).toEqual([[200, undefined], [8, undefined], [undefined, 200], [undefined, 8]]);
});

function outcome(fields: Partial<TargetOutcome> = {}): TargetOutcome {
  return { key: "e|m|r", endpoint: "e", model: "m", route: "r", status: "ok", signature: [], added: [], removed: [], baselined: false, firstSeen: {}, ...fields };
}

test("route alerts cover only new fetchers and backends", () => {
  expect(buildRouteAlert([outcome({ added: ["id:x", "ptok:3", "served:y"], removed: ["fetch:z"] })], "run", { smoke: false })).toBeNull();
  expect(buildRouteAlert([outcome({ added: ["id:x", "fetch:b", "backend:a"] })], "run", { smoke: true })).toMatchObject({
    title: "[test] LLM route change: 1 target(s)", message: "e/m: +backend:a +fetch:b [r]", priority: "MEDIUM" });
  const many = buildRouteAlert(Array.from({ length: 12 }, () => outcome({ added: ["fetch:b"] })), "run", { smoke: false })!;
  expect(many.message.split("\n")).toHaveLength(11);
  expect(many.message).toContain("... and 2 more");
});

test("the no-data alert needs every traced target to come back empty", () => {
  const empty = outcome({ status: "no-data" });
  expect(buildNoDataAlert([], "run")).toBeNull();
  expect(buildNoDataAlert([empty, outcome()], "run")).toBeNull();
  expect(buildNoDataAlert([empty, empty], "run")).toMatchObject({ slot: "llm-canary-health", meta: { targets: 2 } });
});

test("the route map shows baselines, pending removals and targets that never returned data", () => {
  const db = memory();
  saveRouteState(db, "a|m|", { baseline: ["fetch:y", "backend:x"], pending: { "fetch:y": 1 }, lastSeen: NOW }, {}, NOW);
  db.query("INSERT INTO route_traces VALUES ('run', 'z|m|', ?, 'img-abcdefgh', '[]', '[]', '[]', 'no-data')").run(NOW);
  expect(readRouteMap(db).map(formatRouteLine)).toEqual([
    `a|m|  [backend:x, fetch:y]  last data ${NOW}  last traced ${NOW}  pending removals: fetch:y(1/2)`,
    `z|m|  []  last data never  last traced ${NOW}`,
  ]);
});

test("a network owner's name can't become a link in a route alert", () => {
  const alert = buildRouteAlert([outcome({ added: ["fetch:asn:https://evil.test/other"] })], "run", { smoke: false })!;
  expect(alert.message).toContain("evil_test");
  expect(alert.message).not.toMatch(/evil\.test|:\/\//);
});
