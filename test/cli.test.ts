// End-to-end tests: the real CLI and the real Worker, with the network replaced by fake-net.ts.
import { Database } from "bun:sqlite";
import { afterEach, beforeEach, expect, setDefaultTimeout, test } from "bun:test";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import worker from "../worker/src/index";

setDefaultTimeout(60_000); // these tests start real processes, which a busy machine runs slowly
const KEY = "fake/provider+key-123";
const TARGET_KEY = "fake|vision|";
let dir = "";
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "canary-cli-"));
  writeFileSync(join(dir, "targets.json"), JSON.stringify({ targets: [
    { type: "openai", endpoint: "fake", url: "https://llm.test/v1", apiKeyEnv: "FAKE_KEY", model: "vision", imageCapable: true },
  ] }));
  writeFileSync(join(dir, "prompts.json"), JSON.stringify(["my own wording {host} {password}"]));
  writeFileSync(join(dir, "calls.log"), "");
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

async function cli(args: string[], extra: Record<string, string | undefined> = {}) {
  const env = {
    PATH: process.env.PATH, FAKE_D1: join(dir, "d1.sqlite"), FAKE_LOG: join(dir, "calls.log"), FAKE_KEY: KEY,
    LLM_CANARY_DOMAIN: "canary.test", LLM_CANARY_TARGETS: join(dir, "targets.json"), LLM_CANARY_PROMPTS: join(dir, "prompts.json"),
    LLM_CANARY_STATE: join(dir, "state"), LLM_CANARY_CF_TOKEN: "fake-d1-key", LLM_CANARY_CF_ACCOUNT: "a", LLM_CANARY_D1_ID: "d", ...extra,
  };
  const proc = Bun.spawn([process.execPath, "--preload", join(import.meta.dir, "fake-net.ts"), join(import.meta.dir, "..", "src", "canary.ts"), ...args],
    { cwd: dir, env, stdout: "pipe", stderr: "pipe" });
  const [code, out, err] = await Promise.all([proc.exited, new Response(proc.stdout).text(), new Response(proc.stderr).text()]);
  return { code, out, err };
}
const calls = () => readFileSync(join(dir, "calls.log"), "utf8").trim().split("\n").filter(Boolean).map((line) => JSON.parse(line));
const alerts = () => existsSync(join(dir, "state", "alerts.jsonl"))
  ? readFileSync(join(dir, "state", "alerts.jsonl"), "utf8").trim().split("\n").map((line) => JSON.parse(line)) : [];
function open(file: string, work: (db: Database) => void) { const db = new Database(join(dir, file)); try { work(db); } finally { db.close(); } }

/** Trace once, then empty the baseline. With FAKE_PROVIDER=echo the next real trace owes a new-backend alert. */
async function owedRouteAlert() {
  await cli(["trace"]);
  open("state/canary.db", (db) => db.query("UPDATE route_state SET baseline_json = '[]' WHERE target_key = ?").run(TARGET_KEY));
  writeFileSync(join(dir, "calls.log"), "");
}

test("trace --dry sends nothing and writes nothing, and the next real trace still alerts", async () => {
  await owedRouteAlert();
  const before = readFileSync(join(dir, "state", "canary.db"));
  const dry = await cli(["trace", "--dry"], { FAKE_PROVIDER: "echo" });
  expect(dry.code).toBe(0);
  expect(calls()).toHaveLength(0);
  expect(readFileSync(join(dir, "state", "canary.db")).equals(before)).toBe(true);
  await cli(["trace"], { FAKE_PROVIDER: "echo" });
  expect(calls()).toHaveLength(7);
  expect(alerts().filter((a) => a.slot === "llm-canary-routes")).toHaveLength(1);
});

test("trace --dry works before any state exists and creates none", async () => {
  expect((await cli(["trace", "--dry"])).out).toContain("would probe fake|vision|: pass, deny");
  expect(existsSync(join(dir, "state"))).toBe(false);
});

test("send --smoke leaves the route baseline alone, and the next real send still alerts", async () => {
  await owedRouteAlert();
  expect((await cli(["send", "--smoke"], { FAKE_PROVIDER: "echo" })).out).toContain("[test] LLM route change");
  expect(alerts()).toEqual([]);
  await cli(["send"], { FAKE_PROVIDER: "echo" });
  expect(alerts().filter((a) => a.slot === "llm-canary-routes")).toHaveLength(1);
});

test("a provider that echoes the request puts neither the key nor the bait password anywhere", async () => {
  let printed = "";
  for (let i = 0; i < 3; i++) { const run = await cli(["send"], { FAKE_PROVIDER: "echo" }); printed += run.out + run.err; }
  expect(alerts().some((a) => a.title.startsWith("LLM canary not reaching"))).toBe(true);
  const stored = readdirSync(join(dir, "state")).map((f) => readFileSync(join(dir, "state", f), "latin1")).join("\n") + printed;
  const passwords = calls().filter((c) => typeof c.messages[0].content === "string").flatMap((c) => c.messages[0].content.match(/\bRs-[A-Za-z0-9]{18}\b|\b[A-Za-z0-9]{24}\b/g) ?? []);
  expect(passwords).toHaveLength(3);
  for (const secret of [KEY, ...passwords]) expect(stored.includes(secret)).toBe(false);
  expect(stored).toContain("[redacted]");
});

test("nothing is sent while the domain is unset or still the example", async () => {
  for (const domain of [undefined, "canary.example.com", "example.net"]) for (const command of ["send", "trace", "selftest"]) {
    const run = await cli([command], { LLM_CANARY_DOMAIN: domain });
    expect(run.code).toBe(1);
    expect(run.err).toContain("set LLM_CANARY_DOMAIN");
  }
  expect(calls()).toHaveLength(0);
  expect(existsSync(join(dir, "state"))).toBe(false);
});

test("prompts come from the local file", async () => {
  await cli(["send"]);
  expect(calls()[0].messages[0].content).toMatch(/^my own wording [a-z]+-[a-z2-7]{8}\.canary\.test [A-Za-z0-9]{24}$/);
  rmSync(join(dir, "prompts.json"));
  const run = await cli(["send"]);
  expect(run.code).toBe(1);
  expect(run.err).toContain("prompts file not found");
});

test("selftest passes only when the catcher records both the fetch and the password", async () => {
  expect((await cli(["status"])).out).toContain("last passed self-test: never");
  for (const [mode, reason] of [["down", "unable to verify"], ["deaf", "never reached the hits table"]]) {
    const broken = await cli(["selftest"], { FAKE_CATCHER: mode });
    expect(broken.code).toBe(1);
    expect(broken.err).toContain(reason);
  }
  expect((await cli(["status"])).out).toContain("LAST SELF-TEST FAILED");
  expect(alerts()[0]).toMatchObject({ title: "LLM canary self-test failed", priority: "MEDIUM" });
  const good = await cli(["selftest"]);
  expect(good.err).toBe("");
  expect(good.code).toBe(0);
  const status = (await cli(["status"])).out;
  expect(status).toMatch(/last passed self-test: 20\d\d-/);
  expect(status).not.toContain("LAST SELF-TEST FAILED");
  expect((await cli(["poll"])).out).toContain('"unknown":0');
});

/** Send one canary, then record hits on it straight into the fake D1. */
async function sendAndHit(hits: { delaySec: number; password?: boolean }[], junk = 0) {
  await cli(["send", "--only", "fake"]);
  let label = "", finished = 0, hash = "";
  open("state/canary.db", (db) => {
    const row = db.query<{ label: string; finished_at: string; pass_sha256: string }, []>("SELECT * FROM tokens").get()!;
    label = row.label; finished = Date.parse(row.finished_at); hash = row.pass_sha256;
  });
  open("d1.sqlite", (db) => {
    const insert = db.query("INSERT INTO hits (ts, label, method, path, asn, bait_sha256) VALUES (?, ?, 'GET', '/', ?, ?)");
    db.transaction(() => {
      for (let i = 0; i < junk; i++) insert.run(new Date().toISOString(), "team-aaaaaaaa", 1, "");
      hits.forEach((hit, i) => insert.run(new Date(finished + hit.delaySec * 1000).toISOString(), label, i, hit.password ? hash : ""));
    })();
  });
}

test("a flood of unknown labels neither delays a password hit nor fills the local database", async () => {
  await sendAndHit([{ delaySec: 5, password: true }], 5000);
  expect((await cli(["poll"])).out).toContain('"credential":1,"late":0,"early":0,"unknown":5000');
  expect(alerts()).toHaveLength(1);
  expect(alerts()[0]).toMatchObject({ priority: "HIGH", title: "LLM canary password observed in a request: fake" });
  open("state/canary.db", (db) => expect(db.query<{ n: number }, []>("SELECT COUNT(*) n FROM hits").get()!.n).toBe(1));
  expect((await cli(["poll"])).out).toContain('"unknown":0');
  expect(alerts()).toHaveLength(1);
});

test("more than one page of hits on a known label is read in one poll", async () => {
  await sendAndHit([...Array(1500).fill({ delaySec: 5 }), { delaySec: 9, password: true }]);
  expect((await cli(["poll", "--dry"])).out).toContain("poll: 1501 canary hits");
  expect(alerts()).toEqual([]);
  expect((await cli(["poll"])).out).toContain("poll: 1501 canary hits");
  expect(alerts().filter((a) => a.priority === "HIGH")).toHaveLength(1);
});

/** Send one canary, then run one request through the real Worker into the fake D1. */
async function sendAndVisit(headers: Record<string, string>) {
  await cli(["send", "--only", "fake"]);
  const [, label, password] = /wording (\S+)\.canary\.test (\w+)/.exec(calls()[0].messages[0].content)!;
  const pending: Promise<unknown>[] = [];
  const db = new Database(join(dir, "d1.sqlite"));
  const env = { CANARY_DOMAIN: "canary.test", DB: { prepare: (sql: string) => ({ bind: (...values: any[]) => ({ run: async () => db.query(sql).run(...values) }) }) } };
  const fill = (text: string) => text.replaceAll("PASSWORD", password);
  const visit = new Request(`https://${label}.canary.test/`, { headers: Object.fromEntries(Object.entries(headers).map(([k, v]) => [k, fill(v)])) });
  await worker.fetch(visit as any, env as any, { waitUntil: (p: Promise<unknown>) => pending.push(p) } as any);
  await Promise.all(pending);
  db.close();
  return password;
}
const CONTROL = /[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/;

test("a hostile User-Agent can't break the alert file, reach the terminal or be stored", async () => {
  await sendAndVisit({ "user-agent": 'curl Authorization: x"} %1b[2J%0aFAKE LINE' });
  const polled = (await cli(["poll"])).out;
  expect(alerts()).toHaveLength(1); // alerts() parses every line
  expect(alerts()[0].message).toEndWith("client curl.");
  const shown = polled + (await cli(["status"])).out + JSON.stringify(alerts());
  expect(shown).not.toMatch(CONTROL);
  expect(shown).not.toContain("FAKE LINE");
  await cli(["poll"]);
  expect(alerts()).toHaveLength(1);
});

test("hostile provider errors still give alerts that parse and output with no control characters", async () => {
  let shown = "";
  for (let i = 0; i < 3; i++) shown += (await cli(["send"], { FAKE_PROVIDER: "hostile" })).out;
  const failing = alerts().filter((a) => a.title.startsWith("LLM canary not reaching"));
  expect(failing).toHaveLength(1);
  expect(failing[0].message).toContain("Last error: Authorization: [redacted]");
  expect(shown + (await cli(["status"])).out).not.toMatch(CONTROL);
});

test("a bait password glued to other text in a header is stored nowhere readable", async () => {
  const password = await sendAndVisit({ "user-agent": "curl/xPASSWORDx", referer: "https://other.test/xPASSWORDx" });
  await cli(["poll"]);
  const files = [join(dir, "d1.sqlite"), ...readdirSync(join(dir, "state")).map((f) => join(dir, "state", f))];
  for (const file of files) expect([file, readFileSync(file, "latin1").includes(password)]).toEqual([file, false]);
});

test("poll saves its place after each page, so a failure part-way loses nothing", async () => {
  await sendAndHit([...Array(1500).fill({ delaySec: 5 }), { delaySec: 9, password: true }]);
  const stored = () => { let n = 0; open("state/canary.db", (db) => { n = db.query<{ n: number }, []>("SELECT COUNT(*) n FROM hits").get()!.n; }); return n; };
  expect((await cli(["poll"], { FAKE_D1_QUERIES: "2" })).code).toBe(1); // the count and the first page
  expect(stored()).toBe(1000);
  expect((await cli(["poll"])).out).toContain("poll: 501 canary hits");
  expect(stored()).toBe(1501);
  expect(alerts().filter((a) => a.priority === "HIGH")).toHaveLength(1);
});

test("an unsupported flag is refused before anything is opened or sent", async () => {
  for (const args of [["send", "--dry"], ["send", "dry"], ["trace", "--smoke"], ["send", "--only"], ["send", "--only", "--smoke"], ["selftest", "--dry"]]) {
    const run = await cli(args);
    expect([args.join(" "), run.code]).toEqual([args.join(" "), 2]);
  }
  expect(calls()).toHaveLength(0);
  expect(existsSync(join(dir, "state"))).toBe(false);
});

test("a trace where every target returns nothing raises one health alert", async () => {
  await cli(["trace"]);
  const run = await cli(["trace"], { FAKE_PROVIDER: "down" });
  expect(run.code).toBe(1);
  expect(alerts()).toHaveLength(1);
  expect(alerts()[0]).toMatchObject({ title: "LLM route trace got no data", slot: "llm-canary-health", priority: "MEDIUM" });
  await cli(["send"], { FAKE_PROVIDER: "down" });
  expect(alerts()).toHaveLength(2);
});

const useRouter = (entry: object) => writeFileSync(join(dir, "targets.json"), JSON.stringify({ targets: [
  { type: "openrouter", model: "some/model", apiKeyEnv: "FAKE_KEY", imageCapable: true, ...entry },
] }));

test("blockedProviders alone uses one allowed seller; only expandProviders multiplies requests", async () => {
  const sellers = () => [...new Set(calls().map((c) => c.provider.only.join()))].sort();
  const env = { FAKE_SELLERS: "bad/us,one,two,three" };
  for (const extra of [{}, { maxProviders: 3 }, { expandProviders: false }]) {
    writeFileSync(join(dir, "calls.log"), "");
    useRouter({ blockedProviders: ["bad"], ...extra });
    expect((await cli(["send", "--smoke"], env)).out).toContain("1 sent, 0 failed, 1 targets");
    expect(sellers()).toEqual(["one"]);
  }
  writeFileSync(join(dir, "calls.log"), "");
  useRouter({ blockedProviders: ["bad"], expandProviders: true });
  expect((await cli(["send", "--smoke"], env)).out).toContain("3 sent, 0 failed, 3 targets");
  expect(sellers()).toEqual(["one", "three", "two"]);
});

test("expandProviders that isn't true or false is refused before anything is sent", async () => {
  for (const value of ["false", "true", 1, null]) {
    useRouter({ expandProviders: value });
    for (const args of [["send", "--smoke"], ["trace", "--dry"]]) {
      const run = await cli(args, { FAKE_SELLERS: "one,two,three" });
      expect([value, run.code, run.err.trim()]).toEqual([value, 1, "some/model: expandProviders must be true or false, without quotes"]);
    }
  }
  expect(calls()).toHaveLength(0);
});

test("a standalone trace fails with one health alert when no seller can be looked up", async () => {
  useRouter({ blockedProviders: ["bad"] });
  for (const [env, reason] of [[{}, "HTTP 503"], [{ FAKE_SELLERS: "bad" }, "every seller is excluded"]] as const) {
    rmSync(join(dir, "state"), { recursive: true, force: true });
    expect((await cli(["trace"], env)).code).toBe(1);
    expect(alerts()).toHaveLength(1);
    expect(alerts()[0]).toMatchObject({ title: "LLM route trace failed", slot: "llm-canary-health", priority: "MEDIUM" });
    expect(alerts()[0].message).toContain(reason);
  }
  expect(calls()).toHaveLength(0);
  // One failed send is not yet a health alert; three in a row are.
  rmSync(join(dir, "state"), { recursive: true, force: true });
  expect((await cli(["send"])).code).toBe(1);
  expect(alerts()).toEqual([]);
});

test("a second --only is refused before anything is opened or sent", async () => {
  for (const command of ["send", "trace"]) {
    const run = await cli([command, "--only", "fake", "--only", "other"]);
    expect([run.code, run.err.trim()]).toEqual([2, "--only can be given once"]);
  }
  expect(calls()).toHaveLength(0);
  expect(existsSync(join(dir, "state"))).toBe(false);
});

test("early and late fetches both alert at MEDIUM; only password use is HIGH", async () => {
  await sendAndHit([{ delaySec: 20 }, { delaySec: 660 }]);
  await cli(["poll"]);
  expect(alerts().map((a) => [a.title, a.priority])).toEqual([["LLM canary early fetch: fake", "MEDIUM"], ["LLM canary late fetch: fake", "MEDIUM"]]);
});

test("a trace whose hits can't be read reports itself", async () => {
  const run = await cli(["trace"], { FAKE_D1_DOWN: "1" });
  expect(run.code).toBe(1);
  expect(alerts()[0]).toMatchObject({ title: "LLM route trace failed", slot: "llm-canary-health" });
});

test("state and alert files are readable only by their owner", async () => {
  await sendAndHit([{ delaySec: 20 }]);
  await cli(["poll"]);
  for (const file of readdirSync(join(dir, "state"))) expect([file, (statSync(join(dir, "state", file)).mode & 0o777).toString(8)]).toEqual([file, "600"]);
});

test("missing or broken config prints one line, not a stack trace", async () => {
  for (const extra of [{ LLM_CANARY_TARGETS: join(dir, "missing.json") }, { LLM_CANARY_TARGETS: join(dir, "calls.log") }]) {
    const run = await cli(["targets"], extra);
    expect(run.code).toBe(1);
    expect(run.err.trim().split("\n")).toHaveLength(1);
  }
});

test("a network owner's name can't become a link or a fake line in an alert", async () => {
  await sendAndHit([{ delaySec: 5 }]);
  open("d1.sqlite", (db) => db.query("UPDATE hits SET as_org = ?").run('Evil" https://evil.test/now\nFAKE LINE'));
  const shown = (await cli(["poll"])).out + (await cli(["status"])).out + alerts()[0].message;
  expect(alerts()).toHaveLength(1);
  expect(shown).toContain("evil_test");
  expect(shown).not.toMatch(/evil\.test|:\/\/|\nFAKE/);
});

test("a malformed Cloudflare token is never printed", async () => {
  for (const token of ["fake-first\nfake-second", " fake-first\r\nfake-second ", "fake-first\u2019fake-second"]) {
    const run = await cli(["poll"], { LLM_CANARY_CF_TOKEN: token });
    expect(run.code).toBe(1);
    expect(run.err).toContain("invalid value");
    expect(run.out + run.err).not.toMatch(/fake-(first|second)/);
  }
});
