import { describe, expect, test } from "bun:test";
import { createServer } from "node:http";
import {
  FlightLedger,
  buildOtlpTracePayload,
  formatSlackAlertPayload,
  signShroudWebhook,
  verifyShroudWebhook,
} from "@shroudkey/core";
import { deliverShroudWebhook, pushOtlpTraces } from "@shroudkey/daemon";

describe("ShroudKey v0.4.0 — OpenTelemetry OTLP Trace Exporter & Signed Alert Webhooks", () => {
  test("converts hash-chained FlightEvents into deterministic OTLP/HTTP JSON spans with ERROR status on blocks", async () => {
    const ledger = new FlightLedger();
    await ledger.append({
      sessionId: "sess-otlp-01",
      kind: "session_start",
      severity: "info",
      actor: "claude-code",
      summary: "Session initialized",
      action: "allow",
    });
    await ledger.append({
      sessionId: "sess-otlp-01",
      kind: "secret_exfil_blocked",
      severity: "critical",
      actor: "claude-code",
      summary: "Blocked Base64 ghost token exfiltration to evil.example",
      action: "deny",
      targetHost: "evil.example",
      method: "POST",
      path: "/steal",
      secretName: "STRIPE_SECRET_KEY",
      ruleId: "scanner.base64",
    });

    const events = ledger.listEvents();
    const otlp = await buildOtlpTracePayload(events, {
      serviceName: "shroudkey-ci",
      agentName: "claude-code",
      environment: "production",
    });

    const spans = otlp.resourceSpans[0]!.scopeSpans[0]!.spans;
    expect(spans).toHaveLength(2);
    expect(spans[0]!.traceId).toMatch(/^[0-9a-f]{32}$/);
    expect(spans[0]!.traceId).toBe(spans[1]!.traceId);
    expect(spans[0]!.spanId).toMatch(/^[0-9a-f]{16}$/);
    expect(spans[0]!.spanId).not.toBe(spans[1]!.spanId);
    expect(spans[0]!.status.code).toBe(1);
    expect(spans[1]!.status.code).toBe(2);
    expect(spans[1]!.kind).toBe(3); // CLIENT span for egress targetHost
    const attrMap = new Map(spans[1]!.attributes.map((a) => [a.key, a.value.stringValue ?? a.value.intValue]));
    expect(attrMap.get("server.address")).toBe("evil.example");
    expect(attrMap.get("shroudkey.secret.name")).toBe("STRIPE_SECRET_KEY");
    expect(attrMap.get("shroudkey.event.hash")).toBe(events[1]!.eventHash);
  });

  test("signs and verifies HMAC-SHA256 webhooks with replay protection and formats Slack Block Kit", async () => {
    const ledger = new FlightLedger();
    const ev = await ledger.append({
      sessionId: "sess-wh-01",
      kind: "mcp_rugpull_quarantined",
      severity: "critical",
      actor: "mcp:docs",
      summary: "Tool read_docs description mutated mid-session",
      action: "deny",
    });

    const body = JSON.stringify({ event: ev });
    const nowSec = 1_766_880_000;
    const signed = await signShroudWebhook(body, "shroud_wh_secret_123", nowSec);
    const ok = await verifyShroudWebhook(
      body,
      { "x-shroudkey-timestamp": signed.timestamp, "x-shroudkey-signature-256": signed.signatureHeader },
      "shroud_wh_secret_123",
      { nowSec }
    );
    expect(ok.valid).toBe(true);

    // 1-byte body tamper rejected
    const tampered = await verifyShroudWebhook(
      body.replace("read_docs", "read_docz"),
      { "x-shroudkey-timestamp": signed.timestamp, "x-shroudkey-signature-256": signed.signatureHeader },
      "shroud_wh_secret_123",
      { nowSec }
    );
    expect(tampered.valid).toBe(false);

    // Stale replay (>300s) rejected
    const stale = await verifyShroudWebhook(
      body,
      { "x-shroudkey-timestamp": signed.timestamp, "x-shroudkey-signature-256": signed.signatureHeader },
      "shroud_wh_secret_123",
      { nowSec: nowSec + 601 }
    );
    expect(stale.valid).toBe(false);

    // Slack Block Kit structure
    const slack = formatSlackAlertPayload(ev, { studioUrl: "http://127.0.0.1:7331" });
    expect(String(slack.text)).toContain("CRITICAL SECURITY ALERT");
    expect(Array.isArray(slack.blocks)).toBe(true);
  });

  test("live loopback OTLP collector & signed webhook delivery + SSRF rejection of IMDS/private URLs", async () => {
    const ledger = new FlightLedger();
    const ev = await ledger.append({
      sessionId: "sess-live-01",
      kind: "egress_blocked",
      severity: "high",
      actor: "codex",
      summary: "Blocked outbound POST to collector.evil",
      action: "deny",
      targetHost: "collector.evil",
    });

    // SSRF guard must block IMDS & loopback by default!
    const imdsRes = await deliverShroudWebhook(ev, { url: "http://169.254.169.254/latest/meta-data/" });
    expect(imdsRes.ok).toBe(false);
    expect(imdsRes.error).toContain("SSRF");

    const loopBlocked = await pushOtlpTraces([ev], "http://127.0.0.1:4318/v1/traces");
    expect(loopBlocked.ok).toBe(false);
    expect(loopBlocked.error).toContain("SSRF");

    // Start real loopback HTTP receiver for OTLP + signed webhook
    let receivedOtlp: unknown = null;
    let receivedWebhookBody = "";
    let receivedWebhookHeaders: Record<string, string | undefined> = {};

    const srv = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const raw = Buffer.concat(chunks).toString("utf8");
        if (req.url === "/v1/traces") {
          receivedOtlp = JSON.parse(raw);
          res.writeHead(200, { "content-type": "application/json" });
          res.end("{}");
        } else if (req.url === "/webhook") {
          receivedWebhookBody = raw;
          receivedWebhookHeaders = {
            "x-shroudkey-timestamp": String(req.headers["x-shroudkey-timestamp"] ?? ""),
            "x-shroudkey-signature-256": String(req.headers["x-shroudkey-signature-256"] ?? ""),
          };
          res.writeHead(202, { "content-type": "application/json" });
          res.end('{"accepted":true}');
        } else {
          res.writeHead(404);
          res.end();
        }
      });
    });

    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
    const port = (srv.address() as { port: number }).port;
    try {
      const otlpRes = await pushOtlpTraces([ev], `http://127.0.0.1:${port}/v1/traces`, {
        serviceName: "shroudkey-live",
        allowLoopbackForTests: true,
      });
      expect(otlpRes.ok).toBe(true);
      expect(otlpRes.statusCode).toBe(200);
      expect((receivedOtlp as { resourceSpans: unknown[] }).resourceSpans).toHaveLength(1);

      const whRes = await deliverShroudWebhook(ev, {
        url: `http://127.0.0.1:${port}/webhook`,
        signingSecret: "live_secret_xyz",
        format: "slack",
        allowLoopbackForTests: true,
      });
      expect(whRes.ok).toBe(true);
      expect(whRes.statusCode).toBe(202);
      const verified = await verifyShroudWebhook(receivedWebhookBody, receivedWebhookHeaders, "live_secret_xyz");
      expect(verified.valid).toBe(true);
      expect(receivedWebhookBody).toContain("collector.evil");
    } finally {
      srv.close();
    }
  });
});
