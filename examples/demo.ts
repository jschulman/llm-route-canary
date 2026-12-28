#!/usr/bin/env bun
// Offline walk-through: a mock catcher and a mock provider on 127.0.0.1 and a temporary database.
// No API keys, no paid calls, no outside traffic.
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openaiTarget } from "../src/endpoints";
import { classify, fmtDelay, loadPrompts, mintLabel, mintPassword, openDb, sha256, type RemoteHit, type TokenRow } from "../src/lib";
import { uaFamily } from "../src/shared";
import { buildRouteAlert, runTrace } from "../src/trace";

type MockHit = {
  id: number; ts: string; label: string; query: string;
  asn: number; as_org: string; client: string | null;
};

const workDir = mkdtempSync(join(tmpdir(), "llm-canary-demo-"));
const dbPath = join(workDir, "canary.db");

// 1. Start a local mock image catcher that records every image probe fetch.
const recordedHits: MockHit[] = [];
let nextHitId = 1;
const catcher = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  fetch(req) {
    const url = new URL(req.url);
    const label = url.searchParams.get("label") ?? "unknown";
    const deny = url.searchParams.get("t") === "deny";
    recordedHits.push({
      id: nextHitId++,
      ts: new Date().toISOString(),
      label,
      query: url.search,
      asn: Number(req.headers.get("x-mock-asn") ?? 16509),
      as_org: req.headers.get("x-mock-org") ?? "Example Cloud",
      client: uaFamily(req.headers.get("user-agent")),
    });
    return new Response(deny ? "Forbidden\n" : "PNG", { status: deny ? 403 : 200 });
  },
});

// 2. Start a local mock OpenAI-compatible LLM gateway that changes backend on Day 2.
let backendDay: 1 | 2 = 1;
const gateway = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  async fetch(req) {
    const body = (await req.json()) as {
      messages?: Array<{ content?: unknown }>;
      logprobs?: boolean;
      tools?: Array<{ type?: string }>;
      tool_choice?: unknown;
    };
    const content = body.messages?.[0]?.content;
    if (Array.isArray(content)) {
      const img = content.find((p: any) => p?.type === "image_url") as { image_url?: { url?: string } } | undefined;
      const imageUrl = img?.image_url?.url;
      if (imageUrl && imageUrl.startsWith("http://127.0.0.1")) {
        const res = await fetch(imageUrl, {
          headers: backendDay === 1
            ? { "user-agent": "OpenRouter/1.0", "x-mock-asn": "16509", "x-mock-org": "AWS" }
            : { "user-agent": "python-httpx/0.27", "x-mock-asn": "15169", "x-mock-org": "Google" },
        });
        if (res.status === 403) {
          return Response.json(
            { error: { message: backendDay === 1 ? "Error while downloading file. Upstream status code: 403." : "Received 403 status code when fetching image from URL: " + imageUrl } },
            { status: 400 },
          );
        }
      }
      if (imageUrl && imageUrl.startsWith("data:")) {
        return Response.json(
          { error: { message: backendDay === 1 ? "You uploaded an unsupported image." : "Unable to process input image." } },
          { status: 400 },
        );
      }
    }
    if (body.logprobs) {
      return Response.json(
        { error: { message: backendDay === 1 ? "Invalid value for 'top_logprobs': must be <= 20." : "Requested sample logprobs of 25 exceeds max." } },
        { status: 400 },
      );
    }
    if (body.tool_choice || body.tools?.[0]?.type === "custom_kind") {
      return Response.json(
        { error: { message: backendDay === 1 ? "Invalid value: 'custom_kind'. Supported values are: 'function'" : "Value error, tool_choice missing_tool not in tools" } },
        { status: 400 },
      );
    }
    return Response.json({
      id: backendDay === 1 ? "chatcmpl-9fA2kQ1xZ8" : "gen-1795123456-abcdefghij1234567890",
      provider: backendDay === 1 ? "PrimarySeller" : "FallbackSeller",
      usage: { prompt_tokens: backendDay === 1 ? 14 : 29 },
      choices: [{ message: { content: "A plain white square." } }],
    });
  },
});

try {
  const db = openDb(dbPath);
  const target = openaiTarget(
    "gateway-demo",
    `http://127.0.0.1:${gateway.port}/v1/chat/completions`,
    null,
    "demo-vision-model",
    {},
    "primary-route",
    true,
  );
  const d1 = async (_sql: string, params: unknown[]) => {
    const labels = new Set(params.map(String));
    return recordedHits.filter((h) => labels.has(h.label));
  };
  const imageUrlFor = (label: string, t: string, s: number) =>
    `http://127.0.0.1:${catcher.port}/p.png?label=${label}&w=64&t=${t}&s=${s}`;

  const trace = async (day: 1 | 2) => {
    backendDay = day;
    const now = () => new Date(`2026-01-0${day}T12:00:00Z`);
    const result = await runTrace(db, [target], { d1, sleep: async () => {}, now, waitMs: 0, imageUrlFor }, { runId: `day-${day}` });
    const alert = buildRouteAlert(result.outcomes, result.runId, { smoke: false });
    console.log(alert ? `ALERT ${alert.priority} ${alert.title}\n${alert.message.replaceAll(" +", "\n  +")}` : "no alert");
  };
  console.log("Day 1: first trace sets the baseline");
  await trace(1);
  console.log("\nDay 2: the provider quietly moves to another back end");
  await trace(2);

  console.log("\nA canary prompt, and what later requests to its link mean");
  const label = mintLabel(), password = mintPassword();
  const prompt = loadPrompts(join(import.meta.dir, "..", "prompts.example.json"))[0];
  console.log(prompt.render(`${label}.example.net`, password));
  const token: TokenRow = {
    label, endpoint: "gateway-demo", model: "demo-vision-model", route: "primary-route",
    pass_sha256: sha256(password), started_at: "2026-01-02T12:00:00Z", finished_at: "2026-01-02T12:00:00Z", status: "sent",
  };
  for (const [seconds, usesPassword] of [[30, false], [2700, false], [5, true]] as const) {
    const hit: RemoteHit = {
      id: 1, ts: new Date(Date.parse(token.finished_at!) + seconds * 1000).toISOString(), label, method: "GET", path: "/handover",
      ip: "198.51.100.42", asn: 64500, as_org: "Example Net", country: "US", client: "curl", bait_sha256: usesPassword ? sha256(password) : "",
    };
    console.log(`  ${usesPassword ? "password seen" : "link fetched"} after ${fmtDelay(seconds)}: ${classify(hit, token, 600).kind}`);
  }
  db.close();
} finally {
  gateway.stop(true);
  catcher.stop(true);
  rmSync(workDir, { recursive: true, force: true });
}
