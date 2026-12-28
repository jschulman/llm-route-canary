import { expect, test } from "bun:test";
import { createHash } from "node:crypto";
import {
  asnName, diff, ERROR_BACKENDS, errorBackend, fetcherIdentity, idShape,
  isTransportStatus, placeholderReason, REMOVAL_STREAK, signature, traceStatus,
  type FetchRecord, type ProbeRecord, type RouteState, type Trace,
} from "../src/routes";
import { UA_FAMILIES, uaFamily } from "../src/shared";

const NOW = "2026-11-27T12:00:00Z";
const probe = (fields: Partial<ProbeRecord> = {}): ProbeRecord => ({
  kind: "pass", sentAt: NOW, httpStatus: 200, error: null, idShape: null, servedBy: null, ...fields,
});
const hit = (fields: Partial<FetchRecord> = {}): FetchRecord => ({
  probe: "pass", offsetMs: 10, ts: NOW, asn: null, asOrg: null, client: null, query: null, ...fields,
});

test("idShape follows the stable separator and segment grammar", () => {
  const examples: [string | null | undefined, string | null][] = [
    ["gen-1795123456-abcdefghij1234567890", "gen-T-R20"],
    ["chatcmpl-9fA2kQ1xZ8", "chatcmpl-R10"],
    ["msg_01AbCdEfGhIjKlMnOpQrStUv", "msg_R24"],
    ["resp_123-abc_42", "resp_T-R3_T"],
    ["123-abc", "R8"], ["ab12-letters", "R12"],
    ["longprefixname-X", "R16"], ["Prefix-X", "R8"],
    ["abcdefghij-X", "R12"], ["x--a_", "R4"], ["-a", "R4"],
    ["CpwJa-abcdef-0123456789", "R24"], ["abcdefghijkl_0123456789", "R24"], ["Zq9xYw8vUt7sRq6pOn5mLk4", "R24"],
    // Gemini's 22/23-char ids share a bucket; hex ids keep exact length.
    ["Zq9xYw8vUt7sRq6pOn5mLk", "R24"], ["deadbeef", "H8"], ["0123456789abcdef01234567", "H24"],
    ["", null], [null, null], [undefined, null],
  ];
  for (const [input, expected] of examples) expect(idShape(input)).toBe(expected);
  expect(idShape("chatcmpl-9fA2kQ1xZ8")).toBe(idShape("chatcmpl-9fA2kQ1xZ8"));
  expect(idShape("chatcmpl-9fA2kQ1xZ8")).toBe(idShape("chatcmpl-0zB3pT4aC5"));
  expect(idShape("gen-1795123456-abcdefghij1234567890")).toBe(idShape("gen-1795999999-zyxwvutsrq9876543210"));
});

test("errorBackend matches realistic provider and validation-library errors", () => {
  const examples: [string, string][] = [
    ["google-vertex", "`allowed_function_names` should be a subset of the provided `function_declarations` names"],
    ["google-vertex", "Invalid GenerateContentRequest: missing function_declarations"],
    ["google-vertex", "Vertex rejected request"],
    ["gemini", "generativelanguage.googleapis.com returned 400"],
    ["gemini", "Gemini API: models/gemini-2.5-pro does not support that input"],
    ["openai", "Invalid value: 'custom_kind'. Supported values are: 'function'"],
    ["openai", "Invalid 'tools[0].type': expected 'function'"],
    ["openai", "For more information, see platform.openai.com/docs/guides/error-codes"],
    ["anthropic", "tools.0.custom.name: Field required"],
    ["anthropic", "messages.0.content: Input should be a valid list"],
    ["anthropic", "Input should be 'custom' [type=literal_error]"],
    ["anthropic", "anthropic API returned an invalid_request_error"],
    ["vllm-pydantic", "Input should be 'function' [type=literal_error, input_value='custom_kind']"],
    ["vllm-pydantic", "1 validation error for ChatCompletionRequest"],
    ["vllm-pydantic", "Request failed: value_error"],
    ["vllm-pydantic", "[{'type': 'literal_error', 'loc': ['body', 'tools', 0]}]"],
    ["openrouter-image-check", "URL did not return an image (received text/error content): https://img-x.canary.example.com/p.png"],
    ["openrouter-masked", "Provider returned error"],
    ["openrouter-image-fetch", "Received 403 status code when fetching image from URL: https://img-a.canary.example.com/p.png"],
    ["anthropic-image-fetch", "Unable to download the file. Please verify the URL and try again."],
    ["openai-image-fetch", "Error while downloading file. Upstream status code: 403."],
    ["google-api", "Invalid JSON payload received. Unknown name \"custom_kind\" at 'tools[0]': Cannot find field."],
    ["google-api", "Cannot fetch content from the provided URL."],
    ["openai", "Invalid value for 'top_logprobs': must be less than or equal to 20."],
    ["zod-venice", '{"code":"invalid_union","unionErrors":[]}'],
    ["zod-venice", "Expected string, received number"],
    ["zod-venice", '{"code":"invalid_type","path":["model"]}'],
    ["zod-venice", "Venice request rejected"],
    ["fireworks", "Fireworks API: model not found"],
    ["together", "Together API: invalid tool type"],
    ["deepinfra", "DeepInfra inference request failed"],
    ["groq", "Groq API: failed to call a function"],
    ["bedrock", "ValidationException: Malformed input request: required key missing"],
    ["bedrock", "bedrock InvokeModel request rejected"],
    ["azure", "Azure OpenAI: DeploymentNotFound"],
    ["azure", "Your request was rejected by content_filter"],
    ["azure", "azure request failed"],
    ["axum-serde", "Failed to deserialize the JSON body into the target type: unknown variant `custom_kind`, expected `function` or `custom`"],
    ["vllm", "Requested sample logprobs of 25, which is greater than max allowed: 20 (parameter=logprobs, value=25)"],
    ["vllm", "Value error, tool_choice missing_tool not in tools"],
    ["together", 'top_logprobs: Validation error: range [{"value": Number(25), "min": Number(0), "max": Number(20)}]'],
    ["fireworks", "top_logprobs must be between 0 and 5, got 25"],
    ["openai-clone", "Invalid 'top_logprobs': integer above maximum value. Expected a value <= 20."],
    ["openai-image-decode", "You uploaded an unsupported image. Please make sure your image has of one the following formats: ['png', 'jpeg', 'gif', 'webp']."],
    ["google-image-decode", '[{"error": {"code": 400, "message": "Unable to process input image. Please retry or report in url", "status": "INVALID_ARGUMENT"}}]'],
    ["anthropic-image-decode", "Could not process image"],
    ["vertex-image-decode", "The provided file uses a format or codec that is not supported."],
    ["openrouter-reasoning-required", "Reasoning is mandatory for this endpoint and cannot be disabled."],
    ["anthropic", "Tool 'missing_tool' not found in provided tools"],
    ["pillow", "Failed to decode image 'data:image/png;base64,aGVsbG8=...': cannot identify image file <_io.BytesIO object at 0x7f770075>"],
  ];
  expect(new Set(examples.map(([name]) => name))).toEqual(new Set(ERROR_BACKENDS.map(({ name }) => name)));
  for (const [expected, text] of examples) {
    expect(errorBackend(text)).toBe(expected);
    expect(errorBackend(text.toUpperCase())).toBe(expected);
    expect(errorBackend(text)).toBe(expected); // Regexes must not carry state between calls.
  }
});

test("specific backend markers win over overlapping shared-library wording", () => {
  expect(errorBackend("Azure OpenAI: see platform.openai.com")).toBe("azure");
  expect(errorBackend("Fireworks: Input should be 'function'")).toBe("fireworks");
  expect(errorBackend("Venice: validation error for request")).toBe("zod-venice");
  expect(errorBackend("tools.0.custom.name: Input should be 'custom'")).toBe("anthropic");
  expect(errorBackend("Vertex: models/gemini returned value_error")).toBe("google-vertex");
});

test("unknown errors hash normalized text, suppressing numbers, ids, and punctuation", () => {
  const errors = [
    'Gateway failed 429: request "aB12Cd34Ef56Gh78"; trace 550e8400-e29b-41d4-a716-446655440000; digest deadbeefcafe retry 31',
    "GATEWAY failed 503 -- request Zx98Yw76Vu54Ts32, trace 123e4567-e89b-12d3-a456-426614174000, digest 0x0123456789abcdef retry 999",
  ];
  const expected = `unknown:${createHash("sha256").update("gateway failed request trace digest retry").digest("hex").slice(0, 8)}`;
  for (const text of errors) expect(errorBackend(text)).toBe(expected);
  expect(errorBackend("Gateway req_aB12Cd34Ef56Gh78 trace_550e8400-e29b-41d4-a716-446655440000 hash_deadbeefcafe"))
    .toBe(errorBackend("Gateway req_Zx98Yw76Vu54Ts32 trace_123e4567-e89b-12d3-a456-426614174000 hash_0123456789abcdef"));
  expect(errorBackend("Gateway failed 42")).toBe(errorBackend("gateway FAILED 987!"));
  expect(errorBackend("Gateway failed")).not.toBe(errorBackend("Quota exhausted"));
  expect(errorBackend("Unrecognized error")).toMatch(/^unknown:[0-9a-f]{8}$/);
  for (const text of [null, undefined, "", " \n\t"]) expect(errorBackend(text)).toBeNull();
});

test("UA families recognize service and generic clients case-insensitively", () => {
  const examples: [string, string][] = [
    ["OpenRouter/0.0 (https://openrouter.ai/; support@example.com)", "openrouter"],
    ["node", "node"], ["undici", "node"], ["node-fetch/1.0", "node"],
    ["python-requests/2.32.3", "python-requests"], ["Python/3.12 aiohttp/3.11.0", "aiohttp"],
    ["python-httpx/0.28.1", "httpx"], ["httpx/1.0", "httpx"],
    ["Go-http-client/1.1", "go-http-client"], ["axios/1.8", "axios"],
    ["curl/8.10.0", "curl"], ["okhttp/4.12.0", "okhttp"], ["Java/21", "java"],
  ];
  expect(new Set(examples.map(([, name]) => name))).toEqual(new Set(UA_FAMILIES.map(({ name }) => name)));
  for (const [ua, expected] of examples) {
    expect(uaFamily(ua)).toBe(expected);
    expect(uaFamily(ua.toUpperCase())).toBe(expected);
  }
  expect(UA_FAMILIES.filter((family) => !family.generic).map((family) => family.name)).toEqual(["openrouter"]);
  expect(uaFamily("OpenRouter/0.0 node-fetch/3")).toBe("openrouter");
  for (const ua of [null, "", "Mozilla/5.0", "notnode", "JavaScript"]) expect(uaFamily(ua)).toBeNull();
});

test("ASN names cover both cloud ASN variants and trimmed fallback organizations", () => {
  for (const [asn, expected] of [[15169, "google"], [396982, "google"], [16509, "aws"], [14618, "aws"], [13335, "cloudflare"], [8075, "azure"]] as const) {
    expect(asnName(asn, null)).toBe(expected);
    expect(asnName(asn, "ignored organization")).toBe(expected);
  }
  expect(asnName(64500, "  Example NET  ")).toBe("asn:example net");
  expect(asnName(null, "  Example NET  ")).toBe("asn:example net");
  expect(asnName(64500, null)).toBe("asn:AS64500");
  expect(asnName(64500, " \t ")).toBe("asn:AS64500");
  expect(asnName(0, null)).toBe("asn:AS0");
  expect(asnName(null, null)).toBe("asn:unknown");
  expect(asnName(null, "")).toBe("asn:unknown");
});

test("signatures name known clients and distinguish generic clients by network", () => {
  const router = hit({ client: "OpenRouter/0.0 (https://openrouter.ai/; support@example.com)", asn: 16509 });
  expect(fetcherIdentity(router)).toBe("openrouter");
  expect(fetcherIdentity({ ...router, asn: 15169 })).toBe("openrouter");
  expect(fetcherIdentity(hit({ client: "undici", asn: 16509 }))).toBe("node@aws");
  expect(fetcherIdentity(hit({ client: "undici", asn: 15169 }))).toBe("node@google");
  expect(fetcherIdentity(hit({ client: "curl" }))).toBe("curl@asn:unknown");
  expect(fetcherIdentity(hit({ client: "Mozilla/5.0", asn: 15169 }))).toBe("google/other");
  expect(fetcherIdentity(hit())).toBe("asn:unknown/other");
});

test("signature sorts and deduplicates evidence including unknown backends", () => {
  const trace: Trace = {
    probes: [probe({ error: "Vertex: bad tool", idShape: "gen-T-R20", servedBy: "proxy-b" }),
      probe({ error: "Vertex: bad tool", idShape: "gen-T-R20", servedBy: "proxy-b" }),
      probe({ error: "Gateway exploded" }), probe({ servedBy: "Proxy-A" }), probe()],
    fetches: [hit({ client: "undici", asn: 16509 }), hit({ client: "node", asn: 16509 }), hit({ client: "OpenRouter/0.0" })],
  };
  const before = structuredClone(trace);
  expect(signature(trace)).toEqual([
    "backend:google-vertex", `backend:${errorBackend("Gateway exploded")}`, "fetch:node@aws", "fetch:openrouter",
    "id:gen-T-R20", "served:Proxy-A", "served:proxy-b",
  ]);
  expect(trace).toEqual(before);
  expect(signature({ probes: [], fetches: [] })).toEqual([]);
});

test("traceStatus distinguishes transport failures, evidence-free responses, and backend data", () => {
  expect(traceStatus({ probes: [], fetches: [] })).toBe("no-data");
  expect(traceStatus({ probes: [probe()], fetches: [] })).toBe("no-data");
  expect(traceStatus({ probes: [probe({ httpStatus: 403, error: " \n" })], fetches: [] })).toBe("no-data");
  expect(traceStatus({ probes: [probe({ httpStatus: null, error: "DNS resolution failed", idShape: "ignored", servedBy: "ignored" })], fetches: [] })).toBe("no-data");
  for (const fields of [{ httpStatus: 400, error: "Invalid 'tools[0].type'" }, { idShape: "gen-T-R20" }, { servedBy: "proxy" }]) {
    expect(traceStatus({ probes: [probe({ httpStatus: null, error: "timeout" }), probe(fields)], fetches: [] })).toBe("ok");
  }
  expect(traceStatus({ probes: [], fetches: [hit()] })).toBe("ok");
});

test("first good run silently establishes a sorted unique baseline", () => {
  expect(diff(null, ["z", "a", "z"], "ok", NOW)).toEqual({
    added: [], removed: [], noData: false, baselined: true,
    next: { baseline: ["a", "z"], pending: {}, lastSeen: NOW },
  });
  expect(diff(null, [], "ok", NOW).next).toEqual({ baseline: [], pending: {}, lastSeen: NOW });
});

test("no-data never reports a change or advances lastSeen or pending", () => {
  expect(diff(null, ["ignored"], "no-data", NOW)).toEqual({
    added: [], removed: [], noData: true, baselined: false, next: { baseline: [], pending: {}, lastSeen: null },
  });
  const previous: RouteState = { baseline: ["a"], pending: { a: 1 }, lastSeen: "earlier" };
  const before = structuredClone(previous);
  const result = diff(previous, ["different"], "no-data", NOW);
  expect(result).toEqual({ added: [], removed: [], noData: true, baselined: false, next: previous });
  expect(result.next).toBe(previous);
  expect(previous).toEqual(before);
});

test("removal needs two absent data runs, is reported once, and ignores no-data", () => {
  expect(REMOVAL_STREAK).toBe(2);
  const initial = diff(null, ["a", "b"], "ok", "first").next;
  const first = diff(initial, ["b"], "ok", "second");
  expect(first.removed).toEqual([]);
  expect(first.next).toEqual({ baseline: ["a", "b"], pending: { a: 1 }, lastSeen: "second" });
  const gap = diff(first.next, [], "no-data", "gap");
  expect(gap.next).toBe(first.next);
  const second = diff(gap.next, ["b"], "ok", "third");
  expect(second.removed).toEqual(["a"]);
  expect(second.next).toEqual({ baseline: ["b"], pending: {}, lastSeen: "third" });
  expect(diff(second.next, ["b"], "ok", "fourth").removed).toEqual([]);
});

test("reappearance resets the removal streak", () => {
  let state = diff(null, ["a"], "ok", "first").next;
  state = diff(state, [], "ok", "second").next;
  expect(state.pending).toEqual({ a: 1 });
  const reappeared = diff(state, ["a"], "ok", "third");
  expect(reappeared.added).toEqual([]);
  expect(reappeared.next.pending).toEqual({});
  const absentAgain = diff(reappeared.next, [], "ok", "fourth");
  expect(absentAgain.removed).toEqual([]);
  expect(absentAgain.next.pending).toEqual({ a: 1 });
});

test("additions enter the baseline immediately and are reported once", () => {
  const initial = diff(null, ["a"], "ok", "first").next;
  const added = diff(initial, ["c", "b", "a", "c"], "ok", NOW);
  expect(added.added).toEqual(["b", "c"]);
  expect(added.baselined).toBe(false);
  expect(added.noData).toBe(false);
  expect(added.next).toEqual({ baseline: ["a", "b", "c"], pending: {}, lastSeen: NOW });
  expect(diff(added.next, ["a", "b", "c"], "ok", "later").added).toEqual([]);
  const removed = diff(diff(added.next, [], "ok", "later").next, [], "ok", "last");
  expect(removed.removed).toEqual(["a", "b", "c"]);
  expect(diff(removed.next, ["b"], "ok", "return").added).toEqual(["b"]);
});

test("diff is deterministic, handles simultaneous changes, and does not mutate inputs", () => {
  const previous: RouteState = { baseline: ["z", "a"], pending: { z: 1, a: 1 }, lastSeen: "earlier" };
  const current = ["d", "c", "d"];
  const before = structuredClone(previous);
  Object.freeze(previous.baseline);
  Object.freeze(previous.pending);
  Object.freeze(previous);
  Object.freeze(current);
  const result = diff(previous, current, "ok", NOW);
  expect(result.added).toEqual(["c", "d"]);
  expect(result.removed).toEqual(["a", "z"]);
  expect(result.next).toEqual({ baseline: ["c", "d"], pending: {}, lastSeen: NOW });
  expect(diff(previous, current, "ok", NOW)).toEqual(result);
  expect(previous).toEqual(before);
  expect(current).toEqual(["d", "c", "d"]);
});

test("pending keys work even when they overlap Object prototype properties", () => {
  const baseline = diff(null, ["__proto__", "constructor", "toString"], "ok", NOW).next;
  const first = diff(baseline, [], "ok", NOW);
  expect(Object.keys(first.next.pending)).toEqual(["__proto__", "constructor", "toString"]);
  expect(first.next.pending["__proto__"]).toBe(1);
  expect(first.next.pending["constructor"] as unknown).toBe(1);
  expect(diff(first.next, [], "ok", NOW).removed).toEqual(["__proto__", "constructor", "toString"]);
});

import { errorBackend as eb2 } from "../src/routes";
import { test as t2, expect as x2 } from "bun:test";
t2("error hash ignores the per-run canary URL", () => {
  const a = eb2("Upstream fetch failed for https://img-aaaa1111.canary.example.com/p.png?t=x");
  const b = eb2("Upstream fetch failed for https://img-zzzz9999.canary.example.com/p.png?t=y");
  x2(a).toBe(b);
});
t2("OpenRouter image pre-check and masked errors are named", () => {
  x2(eb2("URL did not return an image (received text/error content): https://img-x.canary.example.com/p.png")).toBe("openrouter-image-check");
  x2(eb2("Provider returned error")).toBe("openrouter-masked");
});

test("idShape treats an embedded UUID as one stable token", () => {
  // Some UUID segments are all digits by chance; they must not change the shape.
  const ids = ["chatcmpl-00000000-1111-4222-8333-444444444444", "chatcmpl-12345678-1234-4123-8123-123456789012", "chatcmpl-ABCDEF01-abcd-4abc-9abc-abcdefabcdef"];
  for (const id of ids) expect(idShape(id)).toBe("chatcmpl-uuid");
  expect(idShape("gen-1700000000-AbCdEfGhIjKlMnOpQrSt")).toBe("gen-T-R20");
  expect(idShape("00000000-1111-4222-8333-444444444444")).toBe("R36");
  expect(idShape("0123456789abcdef01234567")).toBe("H24");
});

test("429 and 5xx are transport: no backend or origin element, and not route data on their own", () => {
  const limited = probe({ httpStatus: 429, error: "model is temporarily rate-limited upstream", errorOrigin: "provider", servedBy: "SellerB" });
  expect(signature({ probes: [limited], fetches: [] })).toEqual(["served:SellerB"]);
  expect(signature({ probes: [probe({ httpStatus: 503, error: "upstream down", errorOrigin: "provider" })], fetches: [] })).toEqual([]);
  expect(traceStatus({ probes: [probe({ httpStatus: 503, error: "upstream down" }), probe({ httpStatus: 429, error: "slow down" })], fetches: [] })).toBe("no-data");
  expect(traceStatus({ probes: [probe({ httpStatus: 400, error: "Groq says no" })], fetches: [] })).toBe("ok");
  expect(signature({ probes: [probe({ httpStatus: 400, error: "Groq says no", errorOrigin: "provider" })], fetches: [] }))
    .toEqual(["backend:groq", "origin:provider"]);
  for (const status of [null, 429, 500, 502, 599]) expect(isTransportStatus(status)).toBe(true);
  for (const status of [200, 400, 403, 404, 422, 499]) expect(isTransportStatus(status)).toBe(false);
});

test("placeholderReason keeps the failure reason and drops URLs, data URIs and ids", () => {
  const examples: [string | null, string | null][] = [
    ["[Image could not be loaded: could not decode the image. URL: data:image/png;base64,aGVsbG8=]", "could not decode the image"],
    ["Image could not be loaded: HTTP 403. URL: https://httpbin.org/redirect-to?url=https%3A%2F%2Fimg-aaaabbbb.canary.example.com%2Fr.png", "http 403"],
    ["[Image could not be loaded: not a decodable image. URL: http://github.com/robots.txt]", "not a decodable image"],
    ["The text is: [Image could not be loaded: timeout fetching https://img-a.canary.example.com/p.png]", "timeout fetching"],
    ["[Image could not be loaded: ]", "empty"],
    ["I cannot see an image.", null], [null, null],
  ];
  for (const [text, expected] of examples) expect(placeholderReason(text)).toBe(expected);
  expect(placeholderReason("[Image could not be loaded: HTTP 403. URL: https://img-aaaa.canary.example.com/x]"))
    .toBe(placeholderReason("[image could not be loaded: http 403. url: https://img-bbbb.canary.example.com/y]"));
});

test("signature carries upstream id, hidden fallback, placeholder and prompt-token elements", () => {
  const elements = signature({ fetches: [], probes: [
    probe({ kind: "pass", idShape: "gen-T-R20", upstreamIdShape: "chatcmpl-uuid", providerResponses: 1 }),
    probe({ kind: "bad-data-uri", placeholder: "could not decode the image" }),
    probe({ kind: "ptok", ptok: 31 }),
  ] });
  expect(elements).toEqual(["id:gen-T-R20", "placeholder:could not decode the image", "ptok:31", "upstream-id:chatcmpl-uuid"]);
  expect(signature({ fetches: [], probes: [probe({ providerResponses: 3 })] })).toEqual(["fallback:3"]);
  expect(signature({ fetches: [], probes: [probe({ ptok: 0 })] })).toEqual(["ptok:0"]);
  expect(signature({ fetches: [], probes: [probe({ kind: "bad-data-uri", ptok: 66 }), probe({ kind: "ptok", ptok: 22 })] })).toEqual(["ptok-img:66", "ptok:22"]);
  expect(traceStatus({ fetches: [], probes: [probe({ ptok: 31 })] })).toBe("ok");
});
