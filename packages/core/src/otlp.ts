/**
 * ShroudKey v0.4.0 — OpenTelemetry OTLP/HTTP JSON Trace Exporter
 * & HMAC-SHA256 Signed Security-Alert / Slack Block-Kit Formatter.
 *
 * Pure zero-dependency TypeScript (Web Crypto) — runs identically in Bun, Node, and Browser!
 */

import type { ChainedFlightEvent } from "./types.ts";

export interface OtlpAnyValue {
  stringValue?: string;
  intValue?: string;
  boolValue?: boolean;
}

export interface OtlpKeyValue {
  key: string;
  value: OtlpAnyValue;
}

export interface OtlpSpan {
  traceId: string;
  spanId: string;
  parentSpanId?: string;
  name: string;
  kind: number;
  startTimeUnixNano: string;
  endTimeUnixNano: string;
  attributes: OtlpKeyValue[];
  status: {
    code: 0 | 1 | 2;
    message?: string;
  };
}

export interface OtlpExportTraceRequest {
  resourceSpans: Array<{
    resource: {
      attributes: OtlpKeyValue[];
    };
    scopeSpans: Array<{
      scope: {
        name: string;
        version: string;
      };
      spans: OtlpSpan[];
    }>;
  }>;
}

export interface OtlpBuildOptions {
  serviceName?: string;
  serviceVersion?: string;
  environment?: string;
  agentName?: string;
}

const enc = new TextEncoder();

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(input));
  return bytesToHex(new Uint8Array(digest));
}

function kvStr(key: string, val: string): OtlpKeyValue {
  return { key, value: { stringValue: val } };
}

function kvInt(key: string, val: number): OtlpKeyValue {
  return { key, value: { intValue: String(Math.trunc(val)) } };
}

function isErrorEvent(ev: ChainedFlightEvent): boolean {
  return (
    ev.action === "deny" ||
    ev.kind === "secret_exfil_blocked" ||
    ev.kind === "egress_blocked" ||
    ev.kind === "mcp_tool_blocked" ||
    ev.kind === "mcp_rugpull_quarantined" ||
    ev.kind === "approval_denied" ||
    ev.kind === "approval_timeout" ||
    ev.kind === "scenario_error"
  );
}

/**
 * Convert hash-chained ShroudKey FlightEvents into a standards-compliant
 * OpenTelemetry OTLP/HTTP JSON `ExportTraceServiceRequest` (`POST /v1/traces`).
 */
export async function buildOtlpTracePayload(
  events: ChainedFlightEvent[],
  opts: OtlpBuildOptions = {}
): Promise<OtlpExportTraceRequest> {
  const serviceName = opts.serviceName ?? "shroudkey-proxy";
  const serviceVersion = opts.serviceVersion ?? "0.4.0";
  const sessionId = events[0]?.sessionId ?? "empty-session";

  const traceId = (await sha256Hex(`shroudkey.trace:${sessionId}`)).slice(0, 32);
  const rootSpanId = (await sha256Hex(`shroudkey.root:${sessionId}`)).slice(0, 16);

  const spans: OtlpSpan[] = [];
  for (const ev of events) {
    const spanId = (await sha256Hex(`shroudkey.span:${ev.sessionId}:${ev.seq}`)).slice(0, 16);
    const parsedMs = Date.parse(ev.timestamp);
    const startMs = Number.isFinite(parsedMs) ? parsedMs : Date.now();
    const startNano = (BigInt(startMs) * 1_000_000n).toString();
    const endNano = (BigInt(startMs + 1) * 1_000_000n).toString();

    const attrs: OtlpKeyValue[] = [
      kvStr("shroudkey.session.id", ev.sessionId),
      kvInt("shroudkey.event.seq", ev.seq),
      kvStr("shroudkey.event.kind", ev.kind),
      kvStr("shroudkey.event.severity", ev.severity),
      kvStr("shroudkey.event.hash", ev.eventHash),
      kvStr("shroudkey.event.prev_hash", ev.prevHash),
      kvStr("shroudkey.actor", ev.actor),
      kvStr("shroudkey.summary", ev.summary),
    ];
    if (ev.action) attrs.push(kvStr("shroudkey.action", ev.action));
    if (ev.targetHost) attrs.push(kvStr("server.address", ev.targetHost));
    if (ev.method) attrs.push(kvStr("http.request.method", ev.method));
    if (ev.path) attrs.push(kvStr("url.path", ev.path));
    if (ev.secretName) attrs.push(kvStr("shroudkey.secret.name", ev.secretName));
    if (ev.ruleId) attrs.push(kvStr("shroudkey.rule.id", ev.ruleId));

    const err = isErrorEvent(ev);
    spans.push({
      traceId,
      spanId,
      ...(ev.seq > 1 ? { parentSpanId: rootSpanId } : {}),
      name: `shroudkey.${ev.kind}`,
      kind: ev.targetHost ? 3 : 1, // SPAN_KIND_CLIENT (3) for egress, INTERNAL (1) otherwise
      startTimeUnixNano: startNano,
      endTimeUnixNano: endNano,
      attributes: attrs,
      status: err
        ? { code: 2, message: ev.summary }
        : { code: 1 },
    });
  }

  const resourceAttrs: OtlpKeyValue[] = [
    kvStr("service.name", serviceName),
    kvStr("service.version", serviceVersion),
    kvStr("telemetry.sdk.name", "shroudkey"),
    kvStr("telemetry.sdk.language", "typescript"),
    kvStr("shroudkey.session.id", sessionId),
  ];
  if (opts.environment) resourceAttrs.push(kvStr("deployment.environment", opts.environment));
  if (opts.agentName) resourceAttrs.push(kvStr("gen_ai.agent.name", opts.agentName));

  return {
    resourceSpans: [
      {
        resource: { attributes: resourceAttrs },
        scopeSpans: [
          {
            scope: { name: "@shroudkey/core", version: serviceVersion },
            spans,
          },
        ],
      },
    ],
  };
}

/** Constant-time ASCII string equality for HMAC verification. */
function timingSafeEqual(a: string, b: string): boolean {
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  if (ab.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ab.length; i++) {
    diff |= ab[i]! ^ bb[i]!;
  }
  return diff === 0;
}

export async function signShroudWebhook(
  rawBody: string,
  secret: string,
  timestampSec = Math.floor(Date.now() / 1000)
): Promise<{ timestamp: string; signatureHeader: string }> {
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBytes = await crypto.subtle.sign("HMAC", key, enc.encode(`${timestampSec}.${rawBody}`));
  return {
    timestamp: String(timestampSec),
    signatureHeader: `sha256=${bytesToHex(new Uint8Array(sigBytes))}`,
  };
}

export async function verifyShroudWebhook(
  rawBody: string,
  headers: Record<string, string | undefined>,
  secret: string,
  opts: { nowSec?: number; toleranceSec?: number } = {}
): Promise<{ valid: boolean; reason: string }> {
  if (!secret.trim()) return { valid: false, reason: "Missing signing secret." };
  const tsRaw = headers["x-shroudkey-timestamp"] ?? headers["X-ShroudKey-Timestamp"];
  const sigRaw = headers["x-shroudkey-signature-256"] ?? headers["X-ShroudKey-Signature-256"];
  if (!tsRaw || !/^\d+$/.test(tsRaw.trim())) {
    return { valid: false, reason: "Missing or invalid X-ShroudKey-Timestamp header." };
  }
  if (!sigRaw || !/^sha256=[0-9a-f]{64}$/i.test(sigRaw.trim())) {
    return { valid: false, reason: "Missing or malformed X-ShroudKey-Signature-256 header." };
  }
  const ts = Number(tsRaw.trim());
  const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);
  const tol = opts.toleranceSec ?? 300;
  if (Math.abs(nowSec - ts) > tol) {
    return { valid: false, reason: `Webhook timestamp outside replay window (${Math.abs(nowSec - ts)}s > ${tol}s).` };
  }
  const expected = await signShroudWebhook(rawBody, secret, ts);
  return timingSafeEqual(sigRaw.trim().toLowerCase(), expected.signatureHeader.toLowerCase())
    ? { valid: true, reason: "Verified authentic ShroudKey HMAC-SHA256 webhook." }
    : { valid: false, reason: "Invalid ShroudKey HMAC-SHA256 signature." };
}

/** Format a ShroudKey security/approval event into Slack Block Kit JSON. */
export function formatSlackAlertPayload(
  event: ChainedFlightEvent,
  opts: { studioUrl?: string } = {}
): Record<string, unknown> {
  const badge =
    event.severity === "critical" || event.severity === "high"
      ? "CRITICAL SECURITY ALERT"
      : event.kind === "egress_held"
        ? "APPROVAL REQUIRED"
        : "SHROUDKEY EVENT";
  return {
    text: `[ShroudKey ${badge}] ${event.kind}: ${event.summary}`,
    blocks: [
      {
        type: "header",
        text: { type: "plain_text", text: `ShroudKey · ${badge}`, emoji: false },
      },
      {
        type: "section",
        fields: [
          { type: "mrkdwn", text: `*Event:*\n\`${event.kind}\`` },
          { type: "mrkdwn", text: `*Session:*\n\`${event.sessionId}\`` },
          { type: "mrkdwn", text: `*Actor:*\n\`${event.actor}\`` },
          { type: "mrkdwn", text: `*Action / Target:*\n\`${event.action ?? "info"}\` ${event.targetHost ? `→ \`${event.targetHost}\`` : ""}` },
        ],
      },
      {
        type: "section",
        text: { type: "mrkdwn", text: `*Summary:*\n${event.summary}` },
      },
      {
        type: "context",
        elements: [
          {
            type: "mrkdwn",
            text: `Chain Seq #${event.seq} · Hash \`${event.eventHash.slice(0, 16)}…\`${opts.studioUrl ? ` · Studio: ${opts.studioUrl}` : ""}`,
          },
        ],
      },
    ],
  };
}
