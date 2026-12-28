// Used by both the CLI and the Worker. It has no imports, so it bundles into the Worker as is.

export const PREFIXES = ["files", "team", "build", "share", "assets", "handbook"];
/** Every label this tool mints: prompt links, probe images and self-tests. The Worker records nothing else. */
export const LABEL = new RegExp(`^(?:${[...PREFIXES, "img", "selftest"].join("|")})-[a-z2-7]{8}$`);

export const UA_FAMILIES: ReadonlyArray<{ name: string; re: RegExp; generic: boolean }> = [
  { name: "openrouter", re: /\bopenrouter\b/i, generic: false },
  { name: "node", re: /\b(?:node(?:-fetch)?|undici)\b/i, generic: true },
  { name: "python-requests", re: /\bpython-requests\b/i, generic: true },
  { name: "aiohttp", re: /\baiohttp\b/i, generic: true },
  { name: "httpx", re: /\b(?:python-)?httpx\b/i, generic: true },
  { name: "go-http-client", re: /\bgo-http-client\b/i, generic: true },
  { name: "axios", re: /\baxios\b/i, generic: true },
  { name: "curl", re: /\bcurl\b/i, generic: true },
  { name: "okhttp", re: /\bokhttp\b/i, generic: true },
  { name: "java", re: /\bjava\b/i, generic: true },
];

/** The only thing kept from a User-Agent: a name from the list above, or null. Running it twice changes nothing. */
export function uaFamily(ua: string | null): string | null {
  return ua ? UA_FAMILIES.find((family) => family.re.test(ua))?.name ?? null : null;
}
