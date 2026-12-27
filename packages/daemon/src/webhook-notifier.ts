/**
 * ShroudKey v0.4.0 — SSRF-Protected Signed Webhook Notifier & Live OTLP Trace Pusher.
 *
 * Validates every outbound collector/webhook URL via `@shroudkey/core`'s `validateOutboundUrl`
 * (blocking cloud metadata, RFC1918, loopback, octal/hex IP SSRF unless explicit test opt-in),
 * signs webhooks with constant-time verifiable HMAC-SHA256, and pushes OTLP/HTTP JSON traces.
 */

import {
  buildOtlpTracePayload,
  formatSlackAlertPayload,
  signShroudWebhook,
  validateOutboundUrl,
  type ChainedFlightEvent,
  type OtlpBuildOptions,
} from "@shroudkey/core";

export interface WebhookNotifyOptions {
  url: string;
  signingSecret?: string;
  format?: "generic" | "slack";
  studioUrl?: string;
  timeoutMs?: number;
  /** Test-only opt-in to allow 127.0.0.1 loopback receivers. NEVER enable in production! */
  allowLoopbackForTests?: boolean;
}

export interface DeliveryResult {
  ok: boolean;
  statusCode: number | null;
  error?: string;
}

function assertSafeDestination(url: string, allowLoopbackForTests = false): string | null {
  const check = validateOutboundUrl(url, {
    allowLoopback: allowLoopbackForTests,
    requireHttps: !allowLoopbackForTests,
  });
  if (!check.ok) {
    return `SSRF/URL guard rejected destination (${url}): ${check.reason}`;
  }
  return null;
}

/** Deliver an authenticated ShroudKey security or approval-hold webhook alert. */
export async function deliverShroudWebhook(
  event: ChainedFlightEvent,
  opts: WebhookNotifyOptions
): Promise<DeliveryResult> {
  const err = assertSafeDestination(opts.url, opts.allowLoopbackForTests);
  if (err) return { ok: false, statusCode: null, error: err };

  const bodyObj =
    opts.format === "slack"
      ? formatSlackAlertPayload(event, { studioUrl: opts.studioUrl })
      : {
          schema: "shroudkey.webhook.v1",
          deliveredAt: new Date().toISOString(),
          event,
        };
  const rawBody = JSON.stringify(bodyObj);
  const headers: Record<string, string> = {
    "content-type": "application/json",
    "user-agent": "shroudkey/0.4.0",
  };
  if (opts.signingSecret) {
    const signed = await signShroudWebhook(rawBody, opts.signingSecret);
    headers["x-shroudkey-timestamp"] = signed.timestamp;
    headers["x-shroudkey-signature-256"] = signed.signatureHeader;
  }

  try {
    const res = await fetch(opts.url, {
      method: "POST",
      headers,
      body: rawBody,
      signal: AbortSignal.timeout(opts.timeoutMs ?? 5_000),
    });
    return {
      ok: res.ok,
      statusCode: res.status,
      ...(res.ok ? {} : { error: `HTTP ${res.status}` }),
    };
  } catch (e) {
    return { ok: false, statusCode: null, error: String(e) };
  }
}

/** Push hash-chained ShroudKey events to an OpenTelemetry OTLP/HTTP JSON collector (`POST /v1/traces`). */
export async function pushOtlpTraces(
  events: ChainedFlightEvent[],
  endpointUrl: string,
  opts: OtlpBuildOptions & {
    headers?: Record<string, string>;
    timeoutMs?: number;
    allowLoopbackForTests?: boolean;
  } = {}
): Promise<DeliveryResult> {
  const err = assertSafeDestination(endpointUrl, opts.allowLoopbackForTests);
  if (err) return { ok: false, statusCode: null, error: err };

  const payload = await buildOtlpTracePayload(events, opts);
  try {
    const res = await fetch(endpointUrl, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "user-agent": "shroudkey-otlp/0.4.0",
        ...(opts.headers ?? {}),
      },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(opts.timeoutMs ?? 5_000),
    });
    return {
      ok: res.ok,
      statusCode: res.status,
      ...(res.ok ? {} : { error: `HTTP ${res.status}` }),
    };
  } catch (e) {
    return { ok: false, statusCode: null, error: String(e) };
  }
}
