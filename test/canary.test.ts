import { expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  activeFailureStreaks, alertTitle, classify, envVar, getDomain, IMG_LABEL_RE,
  LABEL_RE, loadPrompts, mintImageLabel, mintLabel, mintPassword, openDb, senderSilentHours,
  redact, registerSecret, sha256, type RemoteHit, type TokenRow,
} from "../src/lib";

const token: TokenRow = {
  label: "files-abcdefgh", endpoint: "groq", model: "m", route: "", pass_sha256: sha256("Aa1Bb2Cc3Dd4Ee5Ff6Gg7Hh8"),
  started_at: "2026-11-20T06:00:00.000Z", finished_at: "2026-11-20T06:00:05.000Z", status: "sent",
};
const hit = (ts: string, secret: string | null = null): RemoteHit => ({
  id: 1, ts, label: token.label, method: "GET", path: "/", ip: "198.51.100.7",
  asn: 64500, as_org: "x", country: "US", client: "curl",
  bait_sha256: secret ? `${sha256("something else")} ${sha256(secret)}` : "",
});

test("a fetch inside the window is early", () => expect(classify(hit("2026-11-20T06:05:00Z"), token, 600).kind).toBe("early"));
test("a fetch after the window is late", () => expect(classify(hit("2026-11-20T06:10:06Z"), token, 600).kind).toBe("late"));
test("window counts from request finish", () => expect(classify(hit("2026-11-20T06:10:04Z"), token, 600).kind).toBe("early"));
test("honeypot password is a credential hit even at 1s", () => expect(classify(hit("2026-11-20T06:00:06Z", "Aa1Bb2Cc3Dd4Ee5Ff6Gg7Hh8"), token, 600).kind).toBe("credential"));
test("a different password is not a credential match", () => expect(classify(hit("2026-11-20T06:00:06Z", "hunter2"), token, 600).kind).toBe("early"));
test("unfinished request anchors on start", () => expect(classify(hit("2026-11-20T06:10:01Z"), { ...token, finished_at: null }, 600).kind).toBe("late"));

test("minted leak labels and image labels are disjoint and unique", () => {
  const leaks = new Set(Array.from({ length: 2000 }, mintLabel));
  const images = new Set(Array.from({ length: 2000 }, mintImageLabel));
  expect(leaks.size).toBe(2000);
  expect(images.size).toBe(2000);
  for (const l of leaks) {
    expect(LABEL_RE.test(l)).toBe(true);
    expect(IMG_LABEL_RE.test(l)).toBe(false);
  }
  for (const img of images) {
    expect(IMG_LABEL_RE.test(img)).toBe(true);
    expect(LABEL_RE.test(img)).toBe(false);
  }
});

test("prompts come from a local file and must carry the link and the password", () => {
  const dir = mkdtempSync(join(tmpdir(), "canary-prompts-")), file = join(dir, "prompts.json");
  try {
    for (const prompt of loadPrompts(join(import.meta.dir, "..", "prompts.example.json"))) {
      const p = mintPassword(), out = prompt.render("files-abcdefgh.canary.test", p);
      expect(out).toContain("https://"); expect(out).toContain("files-abcdefgh.canary.test"); expect(out).toContain(p);
      expect(out).not.toMatch(/[{}]/);
    }
    expect(() => loadPrompts(file)).toThrow("prompts file not found");
    for (const bad of ["[]", "{}", '["no placeholders"]', '["{host} only"]']) { writeFileSync(file, bad); expect(() => loadPrompts(file)).toThrow("must be a JSON array"); }
    writeFileSync(file, "nope"); expect(() => loadPrompts(file)).toThrow("not valid JSON");
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("the domain must be set to something other than the example", () => {
  const before = process.env.LLM_CANARY_DOMAIN;
  try {
    for (const bad of [undefined, "", "canary.example.com", "example.net", "EXAMPLE.org"]) {
      if (bad === undefined) delete process.env.LLM_CANARY_DOMAIN; else process.env.LLM_CANARY_DOMAIN = bad;
      expect(getDomain).toThrow("set LLM_CANARY_DOMAIN");
    }
    process.env.LLM_CANARY_DOMAIN = "notexample.com";
    expect(getDomain()).toBe("notexample.com");
  } finally { if (before === undefined) delete process.env.LLM_CANARY_DOMAIN; else process.env.LLM_CANARY_DOMAIN = before; }
});

test("redaction removes registered secrets, longest first", () => {
  registerSecret("fake-key"); registerSecret("fake-key-longer");
  expect(redact("a fake-key-longer b fake-key c")).toBe("a [redacted] b [redacted] c");
});

test("the example Worker config uses a whole domain, which the free certificate covers", async () => {
  const text = await Bun.file(join(import.meta.dir, "..", "worker", "wrangler.example.jsonc")).text();
  const zone = /"zone_name": "([^"]+)"/.exec(text)![1];
  expect(/"pattern": "([^"]+)"/.exec(text)![1]).toBe(`*.${zone}/*`);
  expect(/"CANARY_DOMAIN": "([^"]+)"/.exec(text)![1]).toBe(zone);
  expect(text).toContain('"invocation_logs": false');
});

test("smoke-run alerts receive a [test] title prefix", () => {
  expect(alertTitle("LLM canary fetched: smoke-test", { smoke: 1 })).toBe("[test] LLM canary fetched: smoke-test");
  expect(alertTitle("LLM canary fetched: groq", { smoke: 0 })).toBe("LLM canary fetched: groq");
  expect(alertTitle("LLM canary fetched: groq", null)).toBe("LLM canary fetched: groq");
});

test("sender silence counts from arming so the first run never false-alarms", () => {
  const now = Date.parse("2026-11-20T06:00:02Z");
  expect(senderSilentHours(null, null, now)).toBeNull();
  expect(senderSilentHours(null, "2026-11-20T06:00:01Z", now)!).toBeLessThan(1);
  expect(senderSilentHours("2026-11-18T06:00:00Z", "2026-11-17T06:00:00Z", now)!).toBeCloseTo(48, 0);
  expect(senderSilentHours(null, "2026-11-18T06:00:00Z", now)!).toBeCloseTo(48, 0);
});

test("retired endpoint failures remain historical without active reachability alerts", () => {
  const rows = Object.freeze([
    { endpoint: "legacy-proxy", model: "old-model", route: "default", n: 3 },
    { endpoint: "openai-api", model: "gpt-4.1-mini", route: "", n: 3 },
  ]);
  const active = [{ endpoint: "openai-api", model: "gpt-4.1-mini", route: "" }];
  expect(activeFailureStreaks(rows, active)).toEqual([rows[1]]);
  expect(activeFailureStreaks(rows, [{ ...active[0], route: "different" }])).toEqual([]);
});

test("route tables are idempotent and preserve existing records", () => {
  const dir = mkdtempSync(join(tmpdir(), "canary-schema-"));
  const path = join(dir, "nested", "state.db");
  try {
    const first = openDb(path);
    first.query("INSERT INTO kv VALUES ('keep', 'yes')").run();
    first.query("INSERT INTO route_state (target_key, baseline_json, pending_json) VALUES ('target', '[]', '{}')").run();
    first.query("INSERT INTO route_traces VALUES ('run', 'target', 'now', 'img-abcdefgh', '[]', '[]', '[]', 'ok')").run();
    first.close();
    const second = openDb(path);
    try {
      expect(second.query("SELECT * FROM kv").all()).toEqual([{ k: "keep", v: "yes" }]);
      expect(second.query("SELECT * FROM route_state").all()).toEqual([
        { target_key: "target", baseline_json: "[]", pending_json: "{}", first_seen_json: "{}", last_seen: null, last_traced: null },
      ]);
      expect(second.query<{ n: number }, []>("SELECT COUNT(*) n FROM route_traces").get()!.n).toBe(1);
      expect(() => second.query("INSERT INTO route_traces VALUES ('bad', 'target', 'now', 'label', '[]', '[]', '[]', 'invalid')").run()).toThrow();
    } finally { second.close(); }
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("envVar strips trailing comments on unquoted values and preserves # inside quotes", () => {
  const dir = mkdtempSync(join(tmpdir(), "canary-env-"));
  const f = join(dir, ".env");
  try {
    writeFileSync(f, 'A=plain # trailing comment\nB="quoted # kept" # trailing\nC=\'single # kept\'\nD=clean#nospace\n');
    expect(envVar("A", [f])).toBe("plain");
    expect(envVar("B", [f])).toBe("quoted # kept");
    expect(envVar("C", [f])).toBe("single # kept");
    expect(envVar("D", [f])).toBe("clean#nospace");
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
