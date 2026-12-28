// Config-driven LLM target definitions and route-trace probes.
import { existsSync } from "node:fs";
import { envVar, MAX_OUTPUT_TOKENS, parseJsonFile, redact, registerSecret } from "./lib";
import { placeholderReason, type ProbeKind } from "./routes";

export type CallResult = { ok: boolean; httpStatus: number | null; error?: string; servedBy?: string; policyBlocked?: boolean };
export type ProbeRequest = { kind: ProbeKind; imageUrl: string };
export type ProbeResult = {
  httpStatus: number | null; error: string | null; replyId: string | null; servedBy: string | null;
  errorOrigin?: string | null; placeholder?: string | null; ptok?: number | null;
};
export type GenerationInfo = { upstreamId: string | null; providerResponses: number | null };
export type Target = {
  endpoint: string; model: string; route: string; call: (prompt: string) => Promise<CallResult>;
  probe?: (req: ProbeRequest) => Promise<ProbeResult>; imageCapable?: boolean; probeKinds?: ProbeKind[];
  generation?: (replyId: string) => Promise<GenerationInfo | null>;
  /** Set when no OpenRouter seller could be chosen, so there is nothing to trace. */
  lookupError?: string;
};

export type MaxTokensField = "max_tokens" | "max_completion_tokens";
export type TargetConfigEntry =
  | {
      type: "openai";
      endpoint: string;
      url: string;
      apiKeyEnv?: string | null;
      model: string;
      route?: string;
      imageCapable?: boolean;
      /** Newer OpenAI models reject max_tokens; set "max_completion_tokens" for those. */
      maxTokensField?: MaxTokensField;
      extra?: Record<string, unknown>;
    }
  | {
      type: "anthropic";
      endpoint?: string;
      url?: string;
      apiKeyEnv?: string;
      model: string;
      route?: string;
      imageCapable?: boolean;
    }
  | {
      type: "openrouter";
      model: string;
      apiKeyEnv?: string;
      route?: string;
      imageCapable?: boolean;
      expandProviders?: boolean;
      maxProviders?: number;
      blockedProviders?: string[];
      providerPrefs?: Record<string, unknown>;
    };

export type TargetConfigFile = { targets: TargetConfigEntry[] };

const TIMEOUT_MS = 120_000;
export const PROBE_TIMEOUT_MS = 60_000;
export const OPENAI_PROBE_KINDS: readonly ProbeKind[] = ["pass", "deny", "logprobs", "undeclared-tool", "unknown-tool-type", "bad-data-uri", "ptok"];
export const TEXT_PROBE_KINDS: readonly ProbeKind[] = ["bad-data-uri", "ptok"];
// "hello" base64: invalid PNG payload used to detect gateways that decode images before forwarding.
export const BAD_DATA_URI = "data:image/png;base64,aGVsbG8=";
export const ANTHROPIC_PROBE_KINDS: readonly ProbeKind[] = ["pass", "deny"];
const OR_URL = "https://openrouter.ai/api/v1/chat/completions";
const UA = process.env.LLM_CANARY_USER_AGENT ?? "llm-route-canary/1.0";

async function postJson(url: string, headers: Record<string, string>, body: unknown, timeoutMs = TIMEOUT_MS): Promise<{ status: number; json: any; text: string; headers: Headers }> {
  const res = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json", "user-agent": UA, ...headers },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(timeoutMs),
  });
  const text = await res.text();
  let json: any = null;
  try { json = JSON.parse(text); } catch { /* non-JSON error body */ }
  return { status: res.status, json, text, headers: res.headers };
}

const errText = (r: { status: number; json: any; text: string }) =>
  redact(String(r.json?.error?.message ?? r.json?.errors?.[0]?.message ?? r.json?.error ?? r.text)).slice(0, 300);

function need(name: string): string {
  const v = envVar(name);
  if (!v) throw new Error(`missing ${name}`);
  return registerSecret(v);
}

export function targetKey(t: Pick<Target, "endpoint" | "model" | "route">): string {
  return `${t.endpoint}|${t.model}|${t.route}`;
}

export function selectTraceTargets(all: Target[]): Target[] {
  return all.filter((t) => typeof t.probe === "function" && t.imageCapable === true);
}

export function openaiProbeBody(model: string, req: ProbeRequest, extra: Record<string, unknown> = {}): Record<string, unknown> {
  if (req.kind === "ptok") return { model, max_tokens: 8, messages: [{ role: "user", content: "Hi" }], ...extra };
  if (req.kind === "bad-data-uri") return { model, max_tokens: 64, messages: [{ role: "user", content: [
    { type: "text", text: "If this message contains any text in square brackets, reply with exactly that text and nothing more:" },
    { type: "image_url", image_url: { url: BAD_DATA_URI } },
  ] }], ...extra };
  const body: Record<string, unknown> = {
    model, max_tokens: 16,
    messages: [{ role: "user", content: [
      { type: "text", text: "What does this picture show? Answer briefly." },
      { type: "image_url", image_url: { url: req.imageUrl } },
    ] }],
  };
  if (req.kind === "logprobs") Object.assign(body, { logprobs: true, top_logprobs: 25 });
  if (req.kind === "undeclared-tool") Object.assign(body, {
    tools: [{ type: "function", function: { name: "listed_tool", parameters: { type: "object", properties: {}, additionalProperties: false } } }],
    tool_choice: { type: "function", function: { name: "missing_tool" } },
  });
  if (req.kind === "unknown-tool-type") body.tools = [{ type: "custom_kind", custom_kind: { name: "example" } }];
  return { ...body, ...extra };
}

export function anthropicProbeBody(model: string, req: ProbeRequest): Record<string, unknown> {
  if (!ANTHROPIC_PROBE_KINDS.includes(req.kind)) throw new Error(`unsupported Anthropic probe kind: ${req.kind}`);
  return { model, max_tokens: 16, messages: [{ role: "user", content: [
    { type: "text", text: "What does this picture show? Answer briefly." },
    { type: "image", source: { type: "url", url: req.imageUrl } },
  ] }] };
}

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** Extract the upstream provider error from OpenRouter's error.metadata.raw envelope. */
export function rawProviderError(json: unknown): string | null {
  if (!isObject(json) || !isObject(json.error) || !isObject(json.error.metadata) || typeof json.error.metadata.raw !== "string") return null;
  const raw = json.error.metadata.raw.trim();
  if (!raw) return null;
  try {
    const parsed: unknown = JSON.parse(raw);
    if (isObject(parsed)) {
      const inner = isObject(parsed.error) ? parsed.error : parsed;
      for (const key of ["message", "detail", "error"] as const) if (typeof inner[key] === "string" && inner[key]) return inner[key] as string;
    }
  } catch { /* plain-text raw error */ }
  return raw;
}

function replyText(json: Record<string, unknown>): string | null {
  const choice = Array.isArray(json.choices) && isObject(json.choices[0]) ? json.choices[0] : null;
  const message = choice && isObject(choice.message) ? choice.message : null;
  if (!message) return null;
  return [message.content, message.reasoning, message.reasoning_content].filter((v): v is string => typeof v === "string").join("\n") || null;
}

async function probeJson(url: string, headersForRequest: () => Record<string, string>, body: unknown, provider: boolean, kind: ProbeKind = "pass"): Promise<ProbeResult> {
  try {
    const headers = headersForRequest();
    const r = await postJson(url, headers, body, PROBE_TIMEOUT_MS);
    const json: unknown = r.json;
    const valid = isObject(json);
    const replyId = valid && typeof json.id === "string" ? redact(json.id) : null;
    const errorProvider = valid && isObject(json.error) && isObject(json.error.metadata) && typeof json.error.metadata.provider_name === "string"
      ? json.error.metadata.provider_name : null;
    const servedBy = !provider ? null : valid && typeof json.provider === "string" ? redact(json.provider) : errorProvider ? redact(errorProvider) : null;
    const origin = r.headers.get("x-openrouter-error-origin");
    const errorOrigin = origin && /^[a-z_-]{1,32}$/i.test(origin) ? origin.toLowerCase() : null;
    let error: string | null = null, placeholder: string | null = null, ptok: number | null = null;
    if (r.status >= 300) {
      const nestedError = rawProviderError(json) ?? (valid && isObject(json.error) && typeof json.error.message === "string" ? json.error.message : null);
      const firstError = valid && Array.isArray(json.errors) ? json.errors[0] : null;
      const message = nestedError ?? (isObject(firstError) && typeof firstError.message === "string" ? firstError.message : null)
        ?? (valid && typeof json.error === "string" ? json.error : r.text);
      error = redact(message).slice(0, 300);
    } else if (!valid) error = "invalid provider response: expected a JSON object";
    else {
      if (kind === "bad-data-uri") {
        const text = replyText(json);
        placeholder = placeholderReason(text === null ? null : redact(text).replaceAll("[redacted]", "redacted"));
      }
      const usage = isObject(json.usage) ? json.usage.prompt_tokens : null;
      if (TEXT_PROBE_KINDS.includes(kind) && typeof usage === "number" && Number.isSafeInteger(usage) && usage >= 0) ptok = usage;
    }
    return { httpStatus: r.status, error, replyId, servedBy, errorOrigin, placeholder, ptok };
  } catch (e) {
    return { httpStatus: null, error: redact(String(e)).slice(0, 300), replyId: null, servedBy: null };
  }
}

export function openaiTarget(
  endpoint: string,
  url: string,
  keyEnv: string | null,
  model: string,
  extra: Record<string, unknown> = {},
  route = "",
  imageCapable = false,
  maxTokensField: MaxTokensField = "max_tokens",
): Target {
  const limited = ({ max_tokens, ...rest }: Record<string, unknown>) => ({ ...rest, [maxTokensField]: max_tokens });
  const headersFor = (): Record<string, string> => (keyEnv ? { authorization: `Bearer ${need(keyEnv)}` } : {});
  return {
    endpoint, model, route,
    imageCapable, probeKinds: [...OPENAI_PROBE_KINDS],
    probe: async (req) => {
      const thinkingOff = endpoint === "openrouter" && TEXT_PROBE_KINDS.includes(req.kind);
      const first = await probeJson(url, headersFor, limited(openaiProbeBody(model, req, thinkingOff ? { ...extra, reasoning: { effort: "none" } } : extra)), true, req.kind);
      if (thinkingOff && first.httpStatus === 400 && /reasoning is mandatory/i.test(first.error ?? "")) {
        return probeJson(url, headersFor, limited(openaiProbeBody(model, req, extra)), true, req.kind);
      }
      if (thinkingOff && req.kind === "bad-data-uri" && first.httpStatus !== null && first.httpStatus < 300 && !first.placeholder) {
        const again = await probeJson(url, headersFor, limited(openaiProbeBody(model, req, { ...extra, reasoning: { effort: "none" } })), true, req.kind);
        return again.placeholder ? again : first;
      }
      return first;
    },
    generation: endpoint === "openrouter" && keyEnv ? (replyId) => openrouterGeneration(replyId, need(keyEnv)) : undefined,
    call: async (prompt) => {
      const r = await postJson(url, headersFor(), limited({ model, messages: [{ role: "user", content: prompt }], max_tokens: MAX_OUTPUT_TOKENS, ...extra }));
      if (r.status < 300) return { ok: true, httpStatus: r.status, servedBy: typeof r.json?.provider === "string" ? redact(r.json.provider) : undefined };
      const policy = /guardrail restrictions and data policy/i.test(errText(r));
      return { ok: false, httpStatus: r.status, error: errText(r), policyBlocked: policy };
    },
  };
}

/** Query OpenRouter's /generation endpoint for upstream response id and distinct seller count. */
export async function openrouterGeneration(replyId: string, key: string): Promise<GenerationInfo | null> {
  if (!/^gen-[A-Za-z0-9-]{1,80}$/.test(replyId)) return null;
  try {
    const res = await fetch(`https://openrouter.ai/api/v1/generation?id=${encodeURIComponent(replyId)}`, {
      headers: { authorization: `Bearer ${key}`, "user-agent": UA }, signal: AbortSignal.timeout(15_000),
    });
    if (!res.ok) return null;
    const json: unknown = await res.json();
    if (!isObject(json) || !isObject(json.data)) return null;
    const data = json.data;
    return {
      upstreamId: typeof data.upstream_id === "string" ? data.upstream_id.slice(0, 200) : null,
      providerResponses: Array.isArray(data.provider_responses)
        ? new Set(data.provider_responses.map((r, i) => isObject(r) && typeof r.provider_name === "string" ? r.provider_name : `#${i}`)).size : null,
    };
  } catch {
    return null;
  }
}

export function anthropicTarget(
  model: string,
  opts: { endpoint?: string; url?: string; apiKeyEnv?: string; route?: string; imageCapable?: boolean } = {},
): Target {
  const endpoint = opts.endpoint ?? "anthropic-api";
  const url = opts.url ?? "https://api.anthropic.com/v1/messages";
  const apiKeyEnv = opts.apiKeyEnv ?? "ANTHROPIC_API_KEY";
  return {
    endpoint, model, route: opts.route ?? "",
    imageCapable: opts.imageCapable ?? true, probeKinds: [...ANTHROPIC_PROBE_KINDS],
    probe: (req) => probeJson(url, () => ({ "x-api-key": need(apiKeyEnv), "anthropic-version": "2023-06-01" }), anthropicProbeBody(model, req), false),
    call: async (prompt) => {
      const r = await postJson(url, { "x-api-key": need(apiKeyEnv), "anthropic-version": "2023-06-01" },
        { model, max_tokens: MAX_OUTPUT_TOKENS, messages: [{ role: "user", content: prompt }] });
      return r.status < 300 ? { ok: true, httpStatus: r.status } : { ok: false, httpStatus: r.status, error: errText(r) };
    },
  };
}

export function openrouterImageCapable(model: string): boolean {
  return model.startsWith("anthropic/") || model.startsWith("google/gemini-") || model.startsWith("openai/gpt-4") || model.startsWith("openai/gpt-5");
}

async function openrouterPerProvider(
  model: string,
  apiKeyEnv: string,
  prefs: Record<string, unknown>,
  maxProviders: number,
  blockedProviders: readonly string[],
  imageCapable: boolean,
): Promise<Target[]> {
  const blocked = new Set(blockedProviders.map((b) => b.trim().toLowerCase()));
  let problem = "every seller is excluded or none is listed";
  try {
    const res = await fetch(`https://openrouter.ai/api/v1/models/${model}/endpoints`, { headers: { "user-agent": UA }, signal: AbortSignal.timeout(20_000) });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const json: unknown = await res.json();
    if (!isObject(json) || !isObject(json.data) || !Array.isArray(json.data.endpoints)) throw new Error("invalid endpoints response");
    const eps = json.data.endpoints;
    if (!eps.every((e) => isObject(e) && (e.tag == null || typeof e.tag === "string") && (e.provider_name == null || typeof e.provider_name === "string"))) {
      throw new Error("invalid endpoint entry");
    }
    const base = (e: { tag?: string; provider_name?: string }) => (e.tag ?? e.provider_name ?? "").split("/")[0];
    const isBlocked = (e: { tag?: string; provider_name?: string }) =>
      [e.tag, e.provider_name, base(e)].some((name) => name != null && blocked.has(name.trim().toLowerCase()));
    // A seller with one blocked endpoint is dropped whole: the pin below can't tell its endpoints apart.
    const dropped = new Set(eps.filter(isBlocked).map(base));
    const tags = [...new Set(eps.map(base))].filter((tag) => tag && !dropped.has(tag)).slice(0, maxProviders);
    if (tags.length) {
      return tags.map((tag) => openaiTarget("openrouter", OR_URL, apiKeyEnv, model,
        { provider: { ...prefs, only: [tag], allow_fallbacks: false } }, tag, imageCapable));
    }
  } catch (e) { problem = redact(String(e)).slice(0, 300); }
  // Never fall back to an unpinned request: it could reach a seller the config excludes. This target
  // sends nothing and fails, so the usual failed-send reporting covers it.
  const error = `no eligible OpenRouter provider for ${model}: ${problem}`;
  console.warn(error);
  return [{ endpoint: "openrouter", model, route: "no eligible provider", imageCapable, lookupError: error, call: async () => ({ ok: false, httpStatus: null, error }) }];
}

/** With offline set, OpenRouter sellers are not looked up; each expandable entry stays one target. */
export async function targetsFromConfig(config: TargetConfigFile, offline = false): Promise<Target[]> {
  if (!config || !Array.isArray(config.targets)) throw new Error("target config must contain a 'targets' array");
  const out: Target[] = [];
  for (const entry of config.targets) {
    if (entry.type === "openai") {
      out.push(openaiTarget(entry.endpoint, entry.url, entry.apiKeyEnv ?? null, entry.model, entry.extra ?? {}, entry.route ?? "", entry.imageCapable ?? false, entry.maxTokensField));
    } else if (entry.type === "anthropic") {
      out.push(anthropicTarget(entry.model, { endpoint: entry.endpoint, url: entry.url, apiKeyEnv: entry.apiKeyEnv, route: entry.route, imageCapable: entry.imageCapable }));
    } else if (entry.type === "openrouter") {
      const apiKeyEnv = entry.apiKeyEnv ?? "OPENROUTER_API_KEY";
      const imageCapable = entry.imageCapable ?? openrouterImageCapable(entry.model);
      const prefs = entry.providerPrefs ?? {};
      if (entry.expandProviders !== undefined && typeof entry.expandProviders !== "boolean") throw new Error(`${entry.model}: expandProviders must be true or false, without quotes`);
      // Exclusions need a pinned seller too, but only expandProviders may multiply paid requests.
      const expand = entry.expandProviders === true || Boolean(entry.blockedProviders?.length);
      const sellers = entry.expandProviders === true ? entry.maxProviders ?? 6 : 1;
      if (expand && prefs.only !== undefined) throw new Error(`${entry.model}: use providerPrefs.only or expandProviders/blockedProviders, not both`);
      if (expand && !offline) {
        out.push(...(await openrouterPerProvider(entry.model, apiKeyEnv, prefs, sellers, entry.blockedProviders ?? [], imageCapable)));
      } else {
        out.push(openaiTarget("openrouter", OR_URL, apiKeyEnv, entry.model, Object.keys(prefs).length ? { provider: prefs } : {}, expand ? "(sellers looked up at run time)" : entry.route ?? "", imageCapable));
      }
    } else {
      throw new Error(`unsupported target type: ${String((entry as { type?: unknown }).type)}`);
    }
  }
  return out;
}

export async function targets(offline = false, configPath = process.env.LLM_CANARY_TARGETS ?? "targets.json"): Promise<Target[]> {
  if (!existsSync(configPath)) {
    throw new Error(`targets file not found at ${configPath}; copy targets.example.json or set LLM_CANARY_TARGETS`);
  }
  return targetsFromConfig(parseJsonFile(configPath) as TargetConfigFile, offline);
}
