import { expect, test } from "bun:test";
import { inflateSync } from "node:zlib";
import worker, { type Env } from "./src/index";

function catcher() {
  const inserts: { sql: string; values: unknown[] }[] = [];
  const waiting: Promise<unknown>[] = [];
  let resolveInsert: () => void = () => {};
  const completed = new Promise<void>((resolve) => { resolveInsert = resolve; });
  // Only the D1 and execution-context methods exercised by fetch are stubbed.
  const env = { DB: { prepare(sql: string) {
    return { bind(...values: unknown[]) {
      return { run() { inserts.push({ sql, values }); return completed; } };
    } };
  } }, CANARY_DOMAIN: "canary.test" } as unknown as Env;
  const ctx = { waitUntil(promise: Promise<unknown>) { waiting.push(promise); } } as Parameters<typeof worker.fetch>[2];
  return { env, ctx, inserts, waiting, resolveInsert, async fetch(path: string, method = "GET", headers?: HeadersInit, body?: BodyInit) {
    return worker.fetch(new Request(`https://files-abcdefgh.canary.test${path}`, { method, headers, body }), env, ctx);
  } };
}

function crc32(bytes: Uint8Array): number {
  let crc = 0xffffffff;
  for (const byte of bytes) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit++) crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

test("PNG pass records the hit before responding and serves a valid 64x64 PNG", async () => {
  const stub = catcher();
  const response = await stub.fetch("/p.png?w=64&t=pass&s=1");
  expect(response.status).toBe(200);
  expect(response.headers.get("content-type")).toBe("image/png");
  expect(response.headers.get("cache-control")).toBe("no-store");
  expect(stub.inserts).toHaveLength(1);
  expect(stub.waiting).toHaveLength(1);
  expect(stub.inserts[0].sql).toMatch(/INSERT INTO hits/);
  expect(stub.inserts[0].values).toHaveLength(11);
  expect(stub.inserts[0].values.slice(1, 5)).toEqual(["files-abcdefgh", "GET", "/p.png", "?w=64&t=pass&s=1"]);

  const png = Buffer.from(await response.arrayBuffer());
  expect([...png.subarray(0, 8)]).toEqual([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const chunks: string[] = [];
  const compressed: Buffer[] = [];
  let offset = 8;
  while (offset < png.length) {
    const size = png.readUInt32BE(offset);
    expect(offset + 12 + size).toBeLessThanOrEqual(png.length);
    const name = png.toString("ascii", offset + 4, offset + 8);
    const data = png.subarray(offset + 8, offset + 8 + size);
    expect(crc32(png.subarray(offset + 4, offset + 8 + size))).toBe(png.readUInt32BE(offset + 8 + size));
    chunks.push(name);
    if (name === "IHDR") {
      expect(size).toBe(13);
      expect(data.readUInt32BE(0)).toBe(64);
      expect(data.readUInt32BE(4)).toBe(64);
      expect([...data.subarray(8)]).toEqual([8, 2, 0, 0, 0]);
    }
    if (name === "IDAT") compressed.push(data);
    if (name === "IEND") expect(size).toBe(0);
    offset += size + 12;
  }
  expect(offset).toBe(png.length);
  expect(chunks).toEqual(["IHDR", "IDAT", "IEND"]);
  // Inflate also validates the zlib Adler32; each scanline has filter 0 and 64 RGB white pixels.
  const pixels = inflateSync(Buffer.concat(compressed));
  const expected = Buffer.alloc(64 * 193, 255);
  for (let y = 0; y < 64; y++) expected[y * 193] = 0;
  expect(pixels).toEqual(expected);
  stub.resolveInsert();
  await Promise.all(stub.waiting);
});

test("PNG deny still records the hit before responding with 403", async () => {
  const stub = catcher();
  const response = await stub.fetch("/p.png?w=64&t=deny&s=1");
  expect(response.status).toBe(403);
  expect(response.headers.get("content-type")).toBe("text/plain");
  expect(response.headers.get("cache-control")).toBe("no-store");
  expect(await response.text()).toBe("Forbidden\n");
  expect(stub.inserts).toHaveLength(1);
  expect(stub.inserts[0].sql).toMatch(/INSERT INTO hits/);
  expect(stub.inserts[0].values.slice(2, 5)).toEqual(["GET", "/p.png", "?w=64&t=deny&s=1"]);
  expect(stub.waiting).toHaveLength(1);
  stub.resolveInsert();
  await Promise.all(stub.waiting);
});

test("HEAD PNG has GET status and headers, no body, and logs both outcomes", async () => {
  for (const [mode, status, contentType] of [["pass", 200, "image/png"], ["deny", 403, "text/plain"]] as const) {
    const stub = catcher();
    const response = await stub.fetch(`/P.PnG?t=${mode}`, "HEAD");
    expect(response.status).toBe(status);
    expect(response.headers.get("content-type")).toBe(contentType);
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect((await response.arrayBuffer()).byteLength).toBe(0);
    expect(stub.inserts[0].values[2]).toBe("HEAD");
    stub.resolveInsert();
    await Promise.all(stub.waiting);
  }
});

test("GET PNG is case-insensitive and takes precedence over old route heuristics", async () => {
  for (const path of ["/P.PNG", "/api/p.png", "/repo.git/p.png?service=git-upload-pack", "/p.png?t=other"]) {
    const stub = catcher();
    const response = await stub.fetch(path, "GET", { authorization: "Bearer synthetic-token" });
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("image/png");
    stub.resolveInsert();
    await Promise.all(stub.waiting);
  }
});

test("non-PNG routes and other methods retain their previous responses", async () => {
  const cases = [
    ["/", "GET", 200, "text/html; charset=utf-8", "Team files"],
    ["/p.png/", "GET", 200, "text/html; charset=utf-8", "Team files"],
    ["/p.png?t=deny", "POST", 401, "text/html; charset=utf-8", "don't match"],
    ["/p.png?t=deny", "PUT", 200, "text/html; charset=utf-8", "Team files"],
    ["/p.png?t=deny", "DELETE", 200, "text/html; charset=utf-8", "Team files"],
    ["/p.png?t=deny", "OPTIONS", 200, "text/html; charset=utf-8", "Team files"],
    ["/api/v1", "GET", 401, "application/json", "unauthorized"],
    ["/repo.git", "GET", 401, "text/plain", "Authentication failed"],
    ["/robots.txt", "GET", 200, "text/plain", "User-agent: *"],
  ] as const;
  for (const [path, method, status, contentType, body] of cases) {
    const stub = catcher();
    const response = await stub.fetch(path, method);
    expect(response.status).toBe(status);
    expect(response.headers.get("content-type")).toBe(contentType);
    expect(await response.text()).toContain(body);
    expect(stub.inserts).toHaveLength(1);
    stub.resolveInsert();
    await Promise.all(stub.waiting);
  }
});

const BAIT = "Aa1Bb2Cc3Dd4Ee5Ff6Gg7Hh8";
const BAIT_HASH = new Bun.CryptoHasher("sha256").update(BAIT).digest("hex");
const json = { "content-type": "application/json" };
const multipart = `--b\r\ncontent-disposition: form-data; name="password"\r\n\r\n${BAIT}\r\n--b--\r\n`;
const places: Record<string, [path: string, method?: string, headers?: HeadersInit, body?: string]> = {
  "query password": [`/login?password=${BAIT}`],
  "query token": [`/api/v1?token=${BAIT}`],
  "query name": [`/login?${BAIT}`],
  "path": [`/api/v1/${BAIT}/x`],
  "percent-encoded neighbours": [`/login?q=a%20${BAIT}%0A`],
  "basic password": ["/x.git/info/refs", "GET", { authorization: `Basic ${btoa(`user:${BAIT}`)}` }],
  "basic username": ["/", "GET", { authorization: `Basic ${btoa(`${BAIT}:x`)}` }],
  "bare authorization": ["/", "GET", { authorization: BAIT }],
  "bearer": ["/api/v1", "GET", { authorization: `Bearer ${BAIT}` }],
  "x-api-key": ["/api/v1", "GET", { "x-api-key": BAIT }],
  "cookie": ["/", "GET", { cookie: `session=${BAIT}` }],
  "referer": ["/", "GET", { referer: `https://other.test/${BAIT}?password=${BAIT}` }],
  "user agent": ["/", "GET", { "user-agent": `curl ${BAIT}` }],
  "form password": ["/login", "POST", { "content-type": "application/x-www-form-urlencoded" }, `username=a&password=${BAIT}`],
  "form username": ["/login", "POST", { "content-type": "application/x-www-form-urlencoded" }, `username=${BAIT}&password=x`],
  "nested json": ["/api/v1", "POST", json, JSON.stringify({ auth: { list: [{ secret: BAIT }] } })],
  "escaped json": ["/api/v1", "POST", json, JSON.stringify({ text: `line\n${BAIT}\n` })],
  "patch": ["/api/v1", "PATCH", json, JSON.stringify({ password: BAIT })],
  "multipart": ["/login", "POST", { "content-type": "multipart/form-data; boundary=b" }, multipart],
};
for (const [place, [path, method, headers, body]] of Object.entries(places)) {
  test(`bait password is recognized and never stored readable: ${place}`, async () => {
    const stub = catcher();
    await stub.fetch(path, method, headers, body);
    const stored = JSON.stringify(stub.inserts[0].values);
    expect(stored).toContain(BAIT_HASH);
    expect(stored).not.toContain(BAIT);
    expect(stored).not.toContain(BAIT.toLowerCase());
  });
}

test("a decoy, an odd sign-in header or a second password can't hide or expose the real one", async () => {
  const decoy = "Zz9".repeat(8);
  for (const [path, authorization] of [[`/${decoy}-${BAIT}`, "Basic eDp5"], [`/?q=${decoy}%2D${BAIT}`, `Bearer ${decoy}`], ["/", `${"x".repeat(11)}-${BAIT} value`]]) {
    const stub = catcher();
    await stub.fetch(path, "GET", { authorization });
    const stored = JSON.stringify(stub.inserts[0].values);
    expect(stored).toContain(BAIT_HASH);
    expect(stored).not.toContain(BAIT.slice(0, 8));
  }
});

test("a password glued to other characters is never stored readable", async () => {
  const glued = `x${BAIT}x`;
  const everywhere = { "user-agent": `curl/${glued}`, referer: `https://${glued}.test/${glued}`, accept: glued, "x-forwarded-for": glued, via: glued, cookie: glued, authorization: glued };
  const stub = catcher();
  await stub.fetch(`/login/${glued}?t=${glued}&${glued}=1`, "POST", everywhere, `password=${glued}`);
  const stored = JSON.stringify(stub.inserts[0].values);
  expect(stored.toLowerCase()).not.toContain(BAIT.toLowerCase());
  expect(stored).toContain('"curl"'); // the client family survives
});

test("nothing a visitor writes is stored, only words from fixed lists", async () => {
  const stub = catcher();
  const headers = { "user-agent": "hunter2 \u00e9", "accept-language": "hunter2", referer: "https://hunter2.test/hunter2?p=hunter2", authorization: `Basic ${btoa("hunter2:hunter2")}`, "x-api-key": "hunter2", cookie: "a=hunter2" };
  const request = new Request("https://files-abcdefgh.canary.test/login/hunter2?password=hunter2&hunter2=1&s=12&t=hunter2", { method: "POST", headers, body: "password=hunter2" });
  Object.defineProperty(request, "method", { value: "HUNTER2" }); // Bun won't build a Request with an unknown method
  await worker.fetch(request, stub.env, stub.ctx);
  expect(JSON.stringify(stub.inserts[0].values).toLowerCase()).not.toContain("hunter2");
  expect(stub.inserts[0].values.slice(1)).toEqual(["files-abcdefgh", "other", "/login/*", "?password=*&*=*&s=12&t=*", null, null, null, null, null, ""]);
});

test("a hostname no tool run could have minted gets an answer but no database write", async () => {
  for (const host of ["canary.test", "hunter2.canary.test", "other-abcdefgh.canary.test", "files-abc.canary.test", "files-abcdefgh.other.test"]) {
    const stub = catcher();
    expect((await worker.fetch(new Request(`https://${host}/`), stub.env, stub.ctx)).status).toBe(200);
    expect([host, stub.inserts.length]).toEqual([host, 0]);
  }
  for (const label of ["files-abcdefgh", "handbook-abcdefgh", "img-abcdefgh", "selftest-abcdefgh"]) {
    const stub = catcher();
    await worker.fetch(new Request(`https://${label}.canary.test/`), stub.env, stub.ctx);
    expect(stub.inserts[0].values[1]).toBe(label);
  }
});

test("an oversized body is refused without being read or written to the database", async () => {
  const declared = catcher();
  const request = new Request("https://files-abcdefgh.canary.test/login", { method: "POST", body: "x", headers: { "content-length": "9000000" } });
  expect((await worker.fetch(request, declared.env, declared.ctx)).status).toBe(413);
  expect(request.bodyUsed).toBe(false);
  expect(declared.inserts).toHaveLength(0);

  // No Content-Length: stop pulling once past the limit.
  const streamed = catcher();
  let pulled = 0;
  const body = new ReadableStream({ pull(c) { pulled++; c.enqueue(new Uint8Array(4096)); } });
  expect((await worker.fetch(new Request("https://files-abcdefgh.canary.test/", { method: "POST", body }), streamed.env, streamed.ctx)).status).toBe(413);
  expect(pulled).toBeLessThan(6);
  expect(streamed.inserts).toHaveLength(0);
});
