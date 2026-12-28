import { createHash } from "node:crypto";
import { UA_FAMILIES, uaFamily } from "./shared";

export type ProbeKind = "pass" | "deny" | "logprobs" | "undeclared-tool" | "unknown-tool-type" | "bad-data-uri" | "ptok";
export type ProbeRecord = {
  kind: ProbeKind; sentAt: string; httpStatus: number | null; error: string | null; idShape: string | null; servedBy: string | null;
  errorOrigin?: string | null; upstreamIdShape?: string | null; providerResponses?: number | null;
  placeholder?: string | null; ptok?: number | null;
};
export type FetchRecord = {
  probe: ProbeKind | null; offsetMs: number | null; ts: string; query: string | null;
  asn: number | null; asOrg: string | null; client: string | null;
};
export type Trace = { probes: ProbeRecord[]; fetches: FetchRecord[] };

const ID_PREFIXES = new Set(["gen", "chatcmpl", "msg", "resp", "cmpl", "req", "chat", "run", "call", "toolu"]);

const UUID_RE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;
const UUID_MARK = "\u0000";

/** Hex ids keep their exact length. Other opaque ids bucket to 4-char base64 steps for nightly stability. */
function opaqueShape(id: string): string {
  return /^[0-9a-f]+$/i.test(id) ? `H${id.length}` : `R${Math.max(4, Math.round(id.length / 4) * 4)}`;
}

export function idShape(id: string | null | undefined): string | null {
  if (!id) return null;
  const prefix = /^([a-z]+)[-_]/.exec(id)?.[1];
  if (!prefix || !ID_PREFIXES.has(prefix)) return opaqueShape(id);
  return id.replace(UUID_RE, UUID_MARK).split(/([-_])/).map((part, i) => {
    if (i % 2 === 1) return part;
    if (i === 0) return part;
    if (part === UUID_MARK) return "uuid";
    if (/^\d+$/.test(part)) return "T";
    return `R${part.length}`;
  }).join("");
}

// Provider-specific markers precede generic validation-library wording.
export const ERROR_BACKENDS: ReadonlyArray<{ name: string; re: RegExp }> = [
  { name: "openrouter-image-check", re: /URL did not return an image/i },
  { name: "openrouter-masked", re: /^Provider returned error$/i },
  { name: "openrouter-image-fetch", re: /Received \d+ status code when fetching image from URL/i },
  { name: "axum-serde", re: /Failed to deserialize the JSON body/i },
  { name: "vllm", re: /Requested sample logprobs of|Value error, tool_choice \S+ not in tools/i },
  { name: "together", re: /Validation error: range \[/i },
  { name: "fireworks", re: /must be between 0 and 5\b/i },
  { name: "openai-clone", re: /integer_above_max_value|integer above maximum value/i },
  { name: "pillow", re: /cannot identify image file/i },
  { name: "openai-image-decode", re: /You uploaded an unsupported image/i },
  { name: "google-image-decode", re: /Unable to process input image/i },
  { name: "vertex-image-decode", re: /The provided file uses a format or codec that is not supported/i },
  { name: "anthropic-image-decode", re: /^Could not process image$/i },
  { name: "openrouter-reasoning-required", re: /Reasoning is mandatory for this endpoint/i },
  { name: "anthropic-image-fetch", re: /Unable to download the file\. Please verify the URL/i },
  { name: "openai-image-fetch", re: /Error while downloading file\. Upstream status code/i },
  { name: "google-api", re: /Invalid JSON payload received\. Unknown name|Cannot fetch content from the provided URL/i },
  { name: "openai", re: /Invalid value for '[a-z_]+'/i },
  { name: "google-vertex", re: /allowed_function_names|function_declarations|GenerateContentRequest|\bVertex\b/i },
  { name: "gemini", re: /generativelanguage|Gemini API|models\/gemini/i },
  { name: "azure", re: /Azure OpenAI|content_filter|DeploymentNotFound|\bazure\b/i },
  { name: "fireworks", re: /\bfireworks\b/i },
  { name: "together", re: /\btogether\b/i },
  { name: "deepinfra", re: /\bdeepinfra\b/i },
  { name: "groq", re: /\bgroq\b/i },
  { name: "bedrock", re: /ValidationException|\bbedrock\b|Malformed input request/i },
  { name: "openai", re: /Invalid value:\s*['"][^'"]+['"]\.\s*Supported values are:\s*['"]function['"]|Invalid\s+['"]tools\[\d+\]\.type['"]|platform\.openai\.com/i },
  { name: "anthropic", re: /tools\.\d+\.custom\.name|messages\.\d+\.content|Input should be\s*['"]custom['"]|Tool '[^']+' not found in provided tools|\banthropic\b/i },
  { name: "zod-venice", re: /invalid_union|Expected string, received|invalid_type|\bvenice\b/i },
  { name: "vllm-pydantic", re: /Input should be|validation error for|value_error|\[\s*\{\s*['"]type['"]\s*:/i },
];

function normalizeError(text: string): string {
  return text.toLowerCase()
    .replace(/https?:\/\/\S+/g, " url ")
    .replace(/(?<![a-z0-9])[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![a-z0-9])/g, " ")
    .replace(/(?<![a-z0-9])(?:0x)?[0-9a-f]{8,}(?![a-z0-9])/g, " ")
    .replace(/(?<![a-z0-9])(?=[a-z0-9]{12,}(?![a-z0-9]))(?=[a-z0-9]*\d)[a-z0-9]+/g, " ")
    .replace(/\d+/g, " ")
    .replace(/[^a-z\s]/g, " ")
    .replace(/\s+/g, " ").trim();
}

export function errorBackend(text: string | null | undefined): string | null {
  if (!text?.trim()) return null;
  for (const backend of ERROR_BACKENDS) if (backend.re.test(text)) return backend.name;
  return `unknown:${createHash("sha256").update(normalizeError(text)).digest("hex").slice(0, 8)}`;
}

export function asnName(asn: number | null, asOrg: string | null): string {
  switch (asn) {
    case 15169: case 396982: return "google";
    case 16509: case 14618: return "aws";
    case 13335: return "cloudflare";
    case 8075: return "azure";
    default: return asOrg?.trim() ? `asn:${asOrg.trim().toLowerCase()}` : asn !== null ? `asn:AS${asn}` : "asn:unknown";
  }
}

export function fetcherIdentity(hit: Pick<FetchRecord, "client" | "asn" | "asOrg">): string {
  const name = uaFamily(hit.client), network = asnName(hit.asn, hit.asOrg);
  if (!name) return `${network}/other`;
  return UA_FAMILIES.find((family) => family.name === name)!.generic ? `${name}@${network}` : name;
}

/** Rate limits and 5xx server errors are transport noise, not backend routing evidence. */
export function isTransportStatus(status: number | null): boolean {
  return status === null || status === 429 || status >= 500;
}

/** Extract the normalized reason from gateway-injected "[Image could not be loaded: <reason>. URL: ...]" text. */
export function placeholderReason(text: string | null | undefined): string | null {
  const match = /\[?Image could not be loaded:\s*(.*?)(?:\.?\s*URL:|\]|$)/is.exec(text ?? "");
  if (!match) return null;
  const reason = match[1].toLowerCase()
    .replace(/\b(?:https?|data):\S+/g, " ")
    .replace(/[^a-z0-9 ]+/g, " ")
    .replace(/\s+/g, " ").trim().slice(0, 60);
  return reason || "empty";
}

export function signature(trace: Trace): string[] {
  const elements = new Set(trace.fetches.map((hit) => `fetch:${fetcherIdentity(hit)}`));
  for (const probe of trace.probes) {
    if (!isTransportStatus(probe.httpStatus)) {
      const backend = errorBackend(probe.error);
      if (backend) elements.add(`backend:${backend}`);
      if (probe.errorOrigin) elements.add(`origin:${probe.errorOrigin}`);
    }
    if (probe.idShape) elements.add(`id:${probe.idShape}`);
    if (probe.servedBy) elements.add(`served:${probe.servedBy}`);
    if (probe.upstreamIdShape) elements.add(`upstream-id:${probe.upstreamIdShape}`);
    if (probe.providerResponses != null && probe.providerResponses > 1) elements.add(`fallback:${probe.providerResponses}`);
    if (probe.placeholder) elements.add(`placeholder:${probe.placeholder}`);
    if (probe.ptok != null) elements.add(probe.kind === "bad-data-uri" ? `ptok-img:${probe.ptok}` : `ptok:${probe.ptok}`);
  }
  return [...elements].sort();
}

export function traceStatus(trace: Trace): "ok" | "no-data" {
  return trace.fetches.length === 0 && trace.probes.every((probe) =>
    isTransportStatus(probe.httpStatus) || (!probe.idShape && !probe.servedBy && !probe.error?.trim()
      && !probe.upstreamIdShape && !probe.placeholder && probe.ptok == null),
  ) ? "no-data" : "ok";
}

export type RouteState = { baseline: string[]; pending: Record<string, number>; lastSeen: string | null };
export type RouteDiff = { added: string[]; removed: string[]; noData: boolean; baselined: boolean; next: RouteState };
export const REMOVAL_STREAK = 2;

export function diff(prev: RouteState | null, cur: string[], status: "ok" | "no-data", now: string): RouteDiff {
  if (status === "no-data") {
    return { added: [], removed: [], noData: true, baselined: false, next: prev ?? { baseline: [], pending: {}, lastSeen: null } };
  }
  const current = new Set(cur);
  if (prev === null) {
    return { added: [], removed: [], noData: false, baselined: true, next: { baseline: [...current].sort(), pending: {}, lastSeen: now } };
  }
  const baseline = new Set(prev.baseline);
  const added = [...current].filter((element) => !baseline.has(element)).sort();
  const removed: string[] = [];
  const pendingEntries: [string, number][] = [];
  for (const element of [...baseline].sort()) {
    if (current.has(element)) continue;
    const streak = (Object.hasOwn(prev.pending, element) ? prev.pending[element] : 0) + 1;
    if (streak >= REMOVAL_STREAK) {
      removed.push(element);
      baseline.delete(element);
    } else pendingEntries.push([element, streak]);
  }
  for (const element of added) baseline.add(element);
  return {
    added, removed, noData: false, baselined: false,
    next: { baseline: [...baseline].sort(), pending: Object.fromEntries(pendingEntries), lastSeen: now },
  };
}
