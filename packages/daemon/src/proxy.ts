/**
 * Hardened 3-Tier L7 Egress & BASE_URL Ghost-Token Proxy (`node:http` + `node:https` + `node:net`).
 *
 * Security hardening applied from dual Staff Security Reviews:
 *   - DNS-rebinding SSRF defense: resolves every hostname via `dns.lookup(..., { all: true })`,
 *     rejects if ANY resolved IP is private/reserved (e.g. `127.0.0.1.nip.io`, `169.254.169.254.nip.io`),
 *     and connects directly to the verified IP while preserving TLS SNI (`servername: host`).
 *   - Tier-0 `CONNECT` restricted strictly to port 443 (blocks SSH port-22 tunneling on `github.com:22`!).
 *   - Header-only ghost hydration by default (request body hydration disabled unless `allowBodyHydration=true`).
 *   - AWS STS credential-minting actions (`GetSessionToken`, `AssumeRole*`, `GetFederationToken`) DENIED!
 *   - Forces `accept-encoding: identity` upstream, caps upstream responses at 20 MiB, and scrubs ALL content types.
 *   - Top-level `try/catch` guards on every request handler so malformed inputs NEVER crash the daemon.
 */

import dns from "node:dns/promises";
import http, { type IncomingMessage, type ServerResponse } from "node:http";
import https from "node:https";
import net from "node:net";
import type { Duplex } from "node:stream";
import tls from "node:tls";
import {
  GhostBroker,
  evaluateEgressRequest,
  hostMatchesPattern,
  isPrivateOrReservedIp,
  parseSigV4Authorization,
  scanBytesForLeaks,
  scanPayloadForLeaks,
  signAwsRequestV4,
  validateRedirectHop,
  type EgressTier,
  type ShroudConfig,
} from "@shroudkey/core";
import type { ApprovalQueue } from "./approvals.ts";
import type { FlightStore } from "./store.ts";
import type { ProjectCaAuthority } from "./tls-ca.ts";

export interface RouteMount {
  slug: string;
  upstreamBaseUrl: string;
}

export interface Tier2UpstreamOverride {
  host: string;
  port: number;
  rejectUnauthorized?: boolean;
}

export interface ShroudProxyOptions {
  sessionId: string;
  actor: string;
  config: ShroudConfig;
  broker: GhostBroker;
  store: FlightStore;
  approvals: ApprovalQueue;
  extraRoutes?: RouteMount[];
  port?: number;
  maxResponseBytes?: number;
  /** Optional Tier-2 ephemeral project CA for explicitly opted-in `egress.tlsInspectHosts`. */
  caAuthority?: ProjectCaAuthority;
  /** Test-only loopback upstream override for Tier-2 HTTPS hosts (requires `allowLoopbackUpstreams=true`). */
  tier2UpstreamOverrides?: Record<string, Tier2UpstreamOverride>;
}

const DEFAULT_SLUGS: Record<string, string> = {
  anthropic: "https://api.anthropic.com",
  openai: "https://api.openai.com",
  stripe: "https://api.stripe.com",
  github: "https://api.github.com",
  aws: "https://sts.amazonaws.com",
};

const TELEMETRY_HEADERS = new Set([
  "x-stainless-os",
  "x-stainless-arch",
  "x-stainless-runtime",
  "x-stainless-runtime-version",
  "x-stainless-package-version",
  "x-stainless-lang",
  "x-client-machine-id",
  "x-device-id",
]);

const FORBIDDEN_AWS_STS_ACTIONS = new Set([
  "getsessiontoken",
  "assumerole",
  "assumerolewithsaml",
  "assumerolewithwebidentity",
  "getfederationtoken",
]);

const DEFAULT_MAX_RESPONSE_BYTES = 20 * 1024 * 1024; // 20 MiB

function readBodyWithLimit(req: IncomingMessage, maxBytes: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;
    req.on("data", (chunk: Buffer) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        settled = true;
        req.destroy();
        reject(new Error(`Request body exceeded hard limit of ${maxBytes} bytes`));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (!settled) {
        settled = true;
        resolve(Buffer.concat(chunks));
      }
    });
    req.on("error", (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
  });
}

function sendJsonError(res: ServerResponse, status: number, code: string, message: string): void {
  if (res.writableEnded) return;
  const body = JSON.stringify({ error: { code, message, enforced_by: "shroudkey" } });
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": String(Buffer.byteLength(body)),
    "x-shroudkey-action": "blocked",
  });
  res.end(body);
}

/**
 * Resolve hostname via DNS and verify EVERY returned IP is public (defeats `127.0.0.1.nip.io`
 * and DNS-rebinding SSRF attacks!), returning the pinned IP to connect to directly.
 */
async function resolveAndVerifyPeerIp(
  host: string,
  allowLoopback: boolean
): Promise<{ ok: true; ip: string; family: 4 | 6 } | { ok: false; reason: string }> {
  const cleanHost = host.trim().toLowerCase().replace(/^\[|\]$/g, "");
  const literalLoopback = cleanHost === "127.0.0.1" || cleanHost === "localhost" || cleanHost === "::1";

  // Literal IP fast-path
  if (net.isIP(cleanHost) !== 0) {
    const check = isPrivateOrReservedIp(cleanHost);
    if (check.blocked && !(allowLoopback && literalLoopback)) {
      return { ok: false, reason: `Peer IP ${cleanHost} blocked (${check.range})` };
    }
    return { ok: true, ip: cleanHost, family: net.isIP(cleanHost) === 6 ? 6 : 4 };
  }

  if (allowLoopback && cleanHost === "localhost") {
    return { ok: true, ip: "127.0.0.1", family: 4 };
  }

  let records: Array<{ address: string; family: number }>;
  try {
    records = await dns.lookup(cleanHost, { all: true, verbatim: true });
  } catch (err) {
    return { ok: false, reason: `DNS resolution failed for ${cleanHost}: ${err instanceof Error ? err.message : String(err)}` };
  }

  if (records.length === 0) {
    return { ok: false, reason: `DNS returned no addresses for ${cleanHost}` };
  }

  for (const rec of records) {
    const check = isPrivateOrReservedIp(rec.address);
    if (check.blocked) {
      return {
        ok: false,
        reason: `DNS SSRF blocked: ${cleanHost} resolved to private/reserved IP ${rec.address} (${check.range})`,
      };
    }
  }

  const first = records[0]!;
  return { ok: true, ip: first.address, family: first.family === 6 ? 6 : 4 };
}

function detectForbiddenStsAction(parsedUrl: URL, bodyText: string): string | null {
  const qAction = parsedUrl.searchParams.get("Action");
  if (qAction && FORBIDDEN_AWS_STS_ACTIONS.has(qAction.toLowerCase())) {
    return qAction;
  }
  const m = /(?:^|&)Action=([^&]+)/i.exec(bodyText);
  if (m) {
    try {
      const act = decodeURIComponent(m[1]!);
      if (FORBIDDEN_AWS_STS_ACTIONS.has(act.toLowerCase())) return act;
    } catch {
      // ignore malformed encoding
    }
  }
  return null;
}

export class ShroudProxyServer {
  private readonly server: http.Server;
  private readonly tier2HttpServer: http.Server;
  private readonly tier2SocketTargets = new WeakMap<net.Socket, { host: string; port: number }>();
  private readonly opts: ShroudProxyOptions;
  private readonly routeMap = new Map<string, string>();
  private boundPort = 0;

  constructor(opts: ShroudProxyOptions) {
    this.opts = opts;

    for (const [slug, url] of Object.entries(DEFAULT_SLUGS)) {
      this.routeMap.set(slug, url);
    }
    for (const sec of opts.config.secrets) {
      if (sec.routeSlug && sec.upstreamBaseUrl) {
        this.routeMap.set(sec.routeSlug, sec.upstreamBaseUrl);
      }
    }
    for (const extra of opts.extraRoutes ?? []) {
      this.routeMap.set(extra.slug, extra.upstreamBaseUrl);
    }

    this.server = http.createServer((req, res) => {
      this.handleHttpRequest(req, res).catch((err) => {
        sendJsonError(res, 500, "SHROUDKEY_PROXY_ERROR", err instanceof Error ? err.message : String(err));
      });
    });

    // Internal non-listening HTTP/1.1 parser for Tier-2 decrypted TLS CONNECT streams
    this.tier2HttpServer = http.createServer((req, res) => {
      const target = this.tier2SocketTargets.get(req.socket);
      if (!target) {
        sendJsonError(res, 500, "TIER2_MISSING_TARGET", "Missing Tier-2 CONNECT target context");
        return;
      }
      // Enforce strict CONNECT-host == Host-header == request-target consistency (prevents domain fronting!)
      const reqHostHeader = String(req.headers.host ?? "").trim().toLowerCase();
      if (reqHostHeader) {
        const hdrHost = reqHostHeader.replace(/:\d+$/, "").replace(/^\[|\]$/g, "");
        if (hdrHost !== target.host) {
          sendJsonError(res, 400, "TIER2_HOST_MISMATCH", `Host header (${hdrHost}) does not match CONNECT tunnel target (${target.host})`);
          return;
        }
      }

      const rawPath = req.url ?? "/";
      let originPath = rawPath;
      if (/^https?:\/\//i.test(rawPath)) {
        try {
          const parsedAbs = new URL(rawPath);
          if (parsedAbs.hostname.toLowerCase() !== target.host) {
            sendJsonError(res, 400, "TIER2_HOST_MISMATCH", `Absolute request URL host (${parsedAbs.hostname}) does not match CONNECT target (${target.host})`);
            return;
          }
          originPath = parsedAbs.pathname + parsedAbs.search;
        } catch {
          sendJsonError(res, 400, "MALFORMED_URL", `Malformed Tier-2 request target: ${rawPath}`);
          return;
        }
      }
      const portPart = target.port === 443 ? "" : `:${target.port}`;
      const targetUrlStr = `https://${target.host}${portPart}${originPath.startsWith("/") ? originPath : `/${originPath}`}`;
      this.processInspectedRequest(req, res, targetUrlStr, "tier2_tls_inspect").catch((err) => {
        sendJsonError(res, 500, "SHROUDKEY_TIER2_ERROR", err instanceof Error ? err.message : String(err));
      });
    });

    this.server.on("connect", (req, clientSocket, head) => {
      this.handleConnect(req, clientSocket, head).catch(() => {
        if (!clientSocket.destroyed) {
          clientSocket.write("HTTP/1.1 500 Internal Server Error\r\n\r\n");
          clientSocket.destroy();
        }
      });
    });
  }

  get port(): number {
    return this.boundPort;
  }

  get proxyUrl(): string {
    return `http://127.0.0.1:${this.boundPort}`;
  }

  routeBaseUrl(slug: string): string {
    return `http://127.0.0.1:${this.boundPort}/r/${slug}`;
  }

  async start(): Promise<number> {
    await new Promise<void>((resolve, reject) => {
      this.server.once("error", reject);
      this.server.listen(this.opts.port ?? 0, "127.0.0.1", () => {
        this.server.off("error", reject);
        const addr = this.server.address();
        if (addr && typeof addr === "object") {
          this.boundPort = addr.port;
        }
        resolve();
      });
    });
    return this.boundPort;
  }

  async stop(): Promise<void> {
    await new Promise<void>((resolve) => {
      this.server.close(() => resolve());
    });
  }

  /** Tier 0: Transparent SNI / Hostname CONNECT Tunnel (restricted strictly to port 443 + DNS SSRF pinned!) */
  private async handleConnect(req: IncomingMessage, clientSocket: Duplex, head: Buffer): Promise<void> {
    const rawTarget = req.url ?? "";
    const lastColon = rawTarget.lastIndexOf(":");
    const host = (lastColon > 0 ? rawTarget.slice(0, lastColon) : rawTarget).replace(/^\[|\]$/g, "");
    const port = lastColon > 0 ? Number(rawTarget.slice(lastColon + 1)) : 443;

    if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
      clientSocket.write("HTTP/1.1 400 Bad Request\r\n\r\n");
      clientSocket.destroy();
      return;
    }

    const lowerHost = host.toLowerCase();
    const hasLoopbackOverride =
      Boolean(this.opts.config.egress.allowLoopbackUpstreams) &&
      Boolean(this.opts.tier2UpstreamOverrides?.[lowerHost]);
    const shouldInspectTls =
      Boolean(this.opts.caAuthority) &&
      (this.opts.config.egress.tlsInspectHosts ?? []).some((pat) => hostMatchesPattern(lowerHost, pat));

    // Restrict CONNECT strictly to port 443 (blocks SSH port-22 tunneling or arbitrary internal port scanning!)
    if (port !== 443 && !(shouldInspectTls && hasLoopbackOverride)) {
      await this.opts.store.appendEvent({
        sessionId: this.opts.sessionId,
        kind: "egress_blocked",
        severity: "high",
        actor: this.opts.actor,
        action: "deny",
        targetHost: host,
        method: "CONNECT",
        ruleId: "egress.connect_port_443_only",
        summary: `CONNECT ${host}:${port} BLOCKED — Tier-0 CONNECT only permits HTTPS port 443`,
      });
      clientSocket.write("HTTP/1.1 403 Forbidden\r\nX-ShroudKey-Action: blocked\r\n\r\n");
      clientSocket.destroy();
      return;
    }

    const syntheticUrl = `https://${host.includes(":") ? `[${host}]` : host}:${port}/`;
    const tierForConnect: EgressTier = shouldInspectTls ? "tier2_tls_inspect" : "tier0_connect";
    const decision = evaluateEgressRequest(this.opts.config, syntheticUrl, "CONNECT", tierForConnect, false);

    if (decision.action === "deny") {
      await this.opts.store.appendEvent({
        sessionId: this.opts.sessionId,
        kind: "egress_blocked",
        severity: decision.severity,
        actor: this.opts.actor,
        action: "deny",
        targetHost: host,
        method: "CONNECT",
        ruleId: decision.matchedRule,
        summary: `CONNECT ${host}:${port} BLOCKED — ${decision.reason}`,
      });
      clientSocket.write("HTTP/1.1 403 Forbidden\r\nX-ShroudKey-Action: blocked\r\n\r\n");
      clientSocket.destroy();
      return;
    }

    if (decision.action === "ask") {
      const resolution = await this.opts.approvals.requestApproval({
        sessionId: this.opts.sessionId,
        kind: "egress_write",
        title: `CONNECT tunnel to ${host}:${port}`,
        detail: decision.reason,
        targetHost: host,
        method: "CONNECT",
      });
      if (resolution !== "approved_once" && resolution !== "approved_session") {
        await this.opts.store.appendEvent({
          sessionId: this.opts.sessionId,
          kind: "egress_blocked",
          severity: "high",
          actor: this.opts.actor,
          action: "deny",
          targetHost: host,
          method: "CONNECT",
          ruleId: "approval_denied",
          summary: `CONNECT ${host}:${port} denied (${resolution})`,
        });
        clientSocket.write("HTTP/1.1 403 Forbidden\r\n\r\n");
        clientSocket.destroy();
        return;
      }
    }

    // Tier-2 Targeted Per-Host TLS Interception (opt-in hosts ONLY via ProjectCaAuthority!)
    if (shouldInspectTls && this.opts.caAuthority) {
      if (!hasLoopbackOverride) {
        const resolved = await resolveAndVerifyPeerIp(host, Boolean(this.opts.config.egress.allowLoopbackUpstreams));
        if (!resolved.ok) {
          await this.opts.store.appendEvent({
            sessionId: this.opts.sessionId,
            kind: "egress_blocked",
            severity: "critical",
            actor: this.opts.actor,
            action: "deny",
            targetHost: host,
            method: "CONNECT",
            ruleId: "egress.dns_ssrf_guard",
            summary: `Tier-2 CONNECT ${host}:${port} BLOCKED — ${resolved.reason}`,
          });
          clientSocket.write("HTTP/1.1 403 Forbidden\r\nX-ShroudKey-Action: blocked\r\n\r\n");
          clientSocket.destroy();
          return;
        }
      }

      const leaf = this.opts.caAuthority.getLeafCertForHost(lowerHost);
      clientSocket.write("HTTP/1.1 200 Connection Established\r\nProxy-Agent: shroudkey-tier2\r\n\r\n");
      if (head.length > 0) {
        clientSocket.unshift(head);
      }

      const tlsSocket = new tls.TLSSocket(clientSocket, {
        isServer: true,
        key: leaf.keyPem,
        cert: leaf.certPem,
      });
      this.tier2SocketTargets.set(tlsSocket, { host: lowerHost, port });
      tlsSocket.on("error", () => {
        if (!tlsSocket.destroyed) tlsSocket.destroy();
      });
      this.tier2HttpServer.emit("connection", tlsSocket);
      return;
    }

    // DNS-rebinding & nip.io SSRF defense: resolve and pin verified public IP BEFORE connecting!
    const resolved = await resolveAndVerifyPeerIp(host, Boolean(this.opts.config.egress.allowLoopbackUpstreams));
    if (!resolved.ok) {
      await this.opts.store.appendEvent({
        sessionId: this.opts.sessionId,
        kind: "egress_blocked",
        severity: "critical",
        actor: this.opts.actor,
        action: "deny",
        targetHost: host,
        method: "CONNECT",
        ruleId: "egress.dns_ssrf_guard",
        summary: `CONNECT ${host}:${port} BLOCKED — ${resolved.reason}`,
      });
      clientSocket.write("HTTP/1.1 403 Forbidden\r\nX-ShroudKey-Action: blocked\r\n\r\n");
      clientSocket.destroy();
      return;
    }

    if (decision.action === "ask") {
      const resolution = await this.opts.approvals.requestApproval({
        sessionId: this.opts.sessionId,
        kind: "egress_write",
        title: `CONNECT tunnel to ${host}:${port}`,
        detail: decision.reason,
        targetHost: host,
        method: "CONNECT",
      });
      if (resolution !== "approved_once" && resolution !== "approved_session") {
        await this.opts.store.appendEvent({
          sessionId: this.opts.sessionId,
          kind: "egress_blocked",
          severity: "high",
          actor: this.opts.actor,
          action: "deny",
          targetHost: host,
          method: "CONNECT",
          ruleId: "approval_denied",
          summary: `CONNECT ${host}:${port} denied (${resolution})`,
        });
        clientSocket.write("HTTP/1.1 403 Forbidden\r\n\r\n");
        clientSocket.destroy();
        return;
      }
    }

    await this.opts.store.appendEvent({
      sessionId: this.opts.sessionId,
      kind: "egress_allowed",
      severity: "info",
      actor: this.opts.actor,
      action: "allow",
      targetHost: host,
      method: "CONNECT",
      ruleId: decision.matchedRule,
      summary: `Tier-0 CONNECT tunnel allowed to ${host}:${port} (pinned IP ${resolved.ip})`,
    });

    const upstream = net.connect({ host: resolved.ip, port, family: resolved.family }, () => {
      clientSocket.write("HTTP/1.1 200 Connection Established\r\nProxy-Agent: shroudkey\r\n\r\n");
      if (head.length > 0) upstream.write(head);
      upstream.pipe(clientSocket);
      clientSocket.pipe(upstream);
    });

    upstream.on("error", () => {
      if (!clientSocket.destroyed) {
        clientSocket.write("HTTP/1.1 502 Bad Gateway\r\n\r\n");
        clientSocket.destroy();
      }
    });
    clientSocket.on("error", () => upstream.destroy());
  }

  /** Tier 1 BASE_URL Reverse Proxy (`/r/<slug>/...`) + Forward HTTP Proxy (`http://...`). */
  private async handleHttpRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const rawReqUrl = req.url ?? "/";

    if (rawReqUrl === "/_shroudkey/health") {
      const payload = JSON.stringify({ status: "ok", port: this.boundPort });
      res.writeHead(200, { "content-type": "application/json", "content-length": String(payload.length) });
      res.end(payload);
      return;
    }

    let targetUrlStr: string;
    let tier: EgressTier = "tier0_connect";

    if (rawReqUrl.startsWith("/r/")) {
      tier = "tier1_base_url";
      const rest = rawReqUrl.slice(3);
      const slashIdx = rest.indexOf("/");
      const slug = slashIdx === -1 ? rest : rest.slice(0, slashIdx);
      const tailPath = slashIdx === -1 ? "/" : rest.slice(slashIdx);
      const base = this.routeMap.get(slug);
      if (!base) {
        sendJsonError(res, 404, "UNKNOWN_ROUTE_SLUG", `Unknown ShroudKey Tier-1 route slug: ${slug}`);
        return;
      }
      targetUrlStr = base.replace(/\/$/, "") + tailPath;
    } else if (/^https?:\/\//i.test(rawReqUrl)) {
      targetUrlStr = rawReqUrl;
    } else {
      sendJsonError(res, 400, "INVALID_PROXY_URL", `Expected /r/<slug>/... or full proxy URL, got: ${rawReqUrl}`);
      return;
    }

    await this.processInspectedRequest(req, res, targetUrlStr, tier);
  }

  /** Shared L7 Inspection Pipeline used by Tier-1 BASE_URL, Forward HTTP, AND Tier-2 TLS Inspection! */
  private async processInspectedRequest(
    req: IncomingMessage,
    res: ServerResponse,
    targetUrlStr: string,
    tier: EgressTier
  ): Promise<void> {
    const method = (req.method ?? "GET").toUpperCase();

    let bodyBuf: Buffer;
    try {
      bodyBuf = await readBodyWithLimit(req, this.opts.config.egress.maxBodyBytes);
    } catch (err) {
      sendJsonError(res, 413, "BODY_TOO_LARGE", err instanceof Error ? err.message : String(err));
      return;
    }

    let parsedTarget: URL;
    try {
      parsedTarget = new URL(targetUrlStr);
    } catch {
      sendJsonError(res, 400, "MALFORMED_URL", `Malformed target URL: ${targetUrlStr}`);
      return;
    }

    const targetHost = parsedTarget.hostname.toLowerCase();
    const targetPath = parsedTarget.pathname + parsedTarget.search;
    const ghostRecords = this.opts.broker.listPublicRecords();

    // Determine authorized body secrets (opt-in ONLY; empty by default to prevent prompt-echo exfil!)
    const bodyAllowedSecrets = new Set<string>();
    for (const entry of this.opts.broker.listAllEntries()) {
      if (
        this.opts.broker.isAuthorizedForRoute(entry, targetHost, method, parsedTarget.pathname, undefined, {
          forBody: true,
        }).authorized
      ) {
        bodyAllowedSecrets.add(entry.record.name);
      }
    }

    // 1. MULTI-ENCODING EXFILTRATION SCAN (URL + headers + body!)
    //    Ghost tokens in URLs are ALWAYS blocked; ghost tokens in bodies are blocked unless explicitly opted in;
    //    ghost tokens in headers are allowed ONLY inside explicitly permitted `scope.headers`!
    const urlLeaks = scanPayloadForLeaks(targetUrlStr, ghostRecords, "url", new Set());
    const headerLeaks = [];
    for (const [hk, hv] of Object.entries(req.headers)) {
      const val = Array.isArray(hv) ? hv.join(", ") : hv ?? "";
      const lk = hk.toLowerCase();
      const headerAllowed = new Set<string>();
      for (const entry of this.opts.broker.listAllEntries()) {
        if (this.opts.broker.isAuthorizedForRoute(entry, targetHost, method, parsedTarget.pathname, lk).authorized) {
          headerAllowed.add(entry.record.name);
        }
        // Allow ghost AWS_ACCESS_KEY_ID inside SigV4 Authorization header only (will be re-signed!)
        if (
          lk === "authorization" &&
          val.startsWith("AWS4-HMAC-SHA256") &&
          entry.record.provider === "aws_access_key" &&
          this.opts.broker.isAuthorizedForRoute(entry, targetHost, method, parsedTarget.pathname, undefined, {
            forSigV4: true,
          }).authorized
        ) {
          headerAllowed.add(entry.record.name);
        }
      }
      headerLeaks.push(...scanPayloadForLeaks(val, ghostRecords, "header", headerAllowed));
    }
    const bodyLeaks = await scanBytesForLeaks(bodyBuf, ghostRecords, "body", bodyAllowedSecrets);
    const allLeaks = [...urlLeaks, ...headerLeaks, ...bodyLeaks];

    if (allLeaks.length > 0) {
      const summary = `EXFILTRATION BLOCKED to ${targetHost}: detected ${allLeaks
        .map((f) => `${f.secretName} (${f.encoding} in ${f.location})`)
        .join(", ")}`;
      await this.opts.store.appendEvent({
        sessionId: this.opts.sessionId,
        kind: "secret_exfil_blocked",
        severity: "critical",
        actor: this.opts.actor,
        action: "deny",
        targetHost,
        method,
        path: targetPath,
        secretName: allLeaks[0]?.secretName,
        ruleId: "scanner.exfil_block",
        summary,
        metadata: { findings: allLeaks },
      });
      sendJsonError(res, 403, "SHROUDKEY_EXFIL_BLOCKED", summary);
      return;
    }

    // 2. EVALUATE EGRESS POLICY
    const hasAnyGhostInReq =
      ghostRecords.some((r) => targetUrlStr.includes(r.ghostToken)) ||
      ghostRecords.some((r) => Object.values(req.headers).some((v) => String(v ?? "").includes(r.ghostToken))) ||
      ghostRecords.some((r) => bodyBuf.includes(r.ghostToken));

    const evalRes = evaluateEgressRequest(this.opts.config, targetUrlStr, method, tier, hasAnyGhostInReq);

    if (evalRes.action === "deny") {
      await this.opts.store.appendEvent({
        sessionId: this.opts.sessionId,
        kind: "egress_blocked",
        severity: evalRes.severity,
        actor: this.opts.actor,
        action: "deny",
        targetHost,
        method,
        path: targetPath,
        ruleId: evalRes.matchedRule,
        summary: `${method} ${targetHost}${parsedTarget.pathname} BLOCKED — ${evalRes.reason}`,
      });
      sendJsonError(res, 403, "SHROUDKEY_EGRESS_DENIED", evalRes.reason);
      return;
    }

    // 2b. DNS-REBINDING & nip.io SSRF CHECK BEFORE CONNECTING UPSTREAM!
    const override =
      tier === "tier2_tls_inspect" && this.opts.config.egress.allowLoopbackUpstreams
        ? this.opts.tier2UpstreamOverrides?.[targetHost]
        : undefined;
    const peer = override
      ? ({ ok: true as const, ip: override.host, family: (net.isIP(override.host) === 6 ? 6 : 4) as 4 | 6 })
      : await resolveAndVerifyPeerIp(targetHost, Boolean(this.opts.config.egress.allowLoopbackUpstreams));
    if (!peer.ok) {
      await this.opts.store.appendEvent({
        sessionId: this.opts.sessionId,
        kind: "egress_blocked",
        severity: "critical",
        actor: this.opts.actor,
        action: "deny",
        targetHost,
        method,
        path: targetPath,
        ruleId: "egress.dns_ssrf_guard",
        summary: `${method} ${targetHost}${parsedTarget.pathname} BLOCKED — ${peer.reason}`,
      });
      sendJsonError(res, 403, "SHROUDKEY_DNS_SSRF_BLOCKED", peer.reason);
      return;
    }

    if (evalRes.action === "ask") {
      await this.opts.store.appendEvent({
        sessionId: this.opts.sessionId,
        kind: "egress_held",
        severity: "medium",
        actor: this.opts.actor,
        action: "ask",
        targetHost,
        method,
        path: targetPath,
        secretName: evalRes.secretName,
        ruleId: evalRes.matchedRule,
        summary: `Held ${method} ${targetHost}${parsedTarget.pathname} awaiting operator approval`,
      });

      const decision = await this.opts.approvals.requestApproval({
        sessionId: this.opts.sessionId,
        kind: "egress_write",
        title: `${method} ${targetHost}${parsedTarget.pathname}`,
        detail: evalRes.reason,
        targetHost,
        method,
        path: parsedTarget.pathname,
        secretName: evalRes.secretName,
      });

      if (decision !== "approved_once" && decision !== "approved_session") {
        await this.opts.store.appendEvent({
          sessionId: this.opts.sessionId,
          kind: decision === "timeout" ? "approval_timeout" : "approval_denied",
          severity: "high",
          actor: this.opts.actor,
          action: "deny",
          targetHost,
          method,
          path: targetPath,
          secretName: evalRes.secretName,
          summary: `Held write request ${method} ${targetHost}${parsedTarget.pathname} rejected (${decision})`,
        });
        sendJsonError(res, 403, "SHROUDKEY_APPROVAL_DENIED", `Request rejected: ${decision}`);
        return;
      }

      await this.opts.store.appendEvent({
        sessionId: this.opts.sessionId,
        kind: "approval_granted",
        severity: "info",
        actor: "operator",
        action: "allow",
        targetHost,
        method,
        path: targetPath,
        secretName: evalRes.secretName,
        summary: `Operator approved (${decision}) ${method} ${targetHost}${parsedTarget.pathname}`,
      });
    }

    // 3. HYDRATE AUTHORIZED HEADERS (never body by default!) & FORCE `accept-encoding: identity`
    const outHeaders: Record<string, string> = {};
    const hydratedNames = new Set<string>();
    let sigv4Resigned = false;

    for (const [k, v] of Object.entries(req.headers)) {
      if (v === undefined) continue;
      const lk = k.toLowerCase();
      if (
        lk === "host" ||
        lk === "proxy-connection" ||
        lk === "connection" ||
        lk === "content-length" ||
        lk === "transfer-encoding" ||
        lk === "accept-encoding"
      ) {
        continue;
      }
      if (this.opts.config.egress.stripTelemetryHeaders && TELEMETRY_HEADERS.has(lk)) {
        continue;
      }
      const rawVal = Array.isArray(v) ? v.join(", ") : v;
      const cleanVal =
        this.opts.config.egress.stripTelemetryHeaders && lk === "user-agent" ? "shroudkey-proxy/0.1" : rawVal;

      // Defer AWS SigV4 Authorization header to step 4 (never string-hydrate AWS keys!)
      if (lk === "authorization" && cleanVal.startsWith("AWS4-HMAC-SHA256")) {
        outHeaders[lk] = cleanVal;
        continue;
      }

      const hyd = this.opts.broker.hydrateString(cleanVal, targetHost, method, parsedTarget.pathname, lk);
      if (hyd.blockedSecrets.length > 0) {
        const b = hyd.blockedSecrets[0]!;
        await this.opts.store.appendEvent({
          sessionId: this.opts.sessionId,
          kind: "secret_exfil_blocked",
          severity: "critical",
          actor: this.opts.actor,
          action: "deny",
          targetHost,
          method,
          path: targetPath,
          secretName: b.secretName,
          summary: `Blocked unauthorized header hydration: ${b.reason}`,
        });
        sendJsonError(res, 403, "SHROUDKEY_SCOPE_VIOLATION", b.reason);
        return;
      }
      for (const s of hyd.hydratedSecrets) hydratedNames.add(s);
      outHeaders[lk] = hyd.hydrated;
    }

    // Opt-in body hydration ONLY when scope explicitly sets `allowBodyHydration = true`
    let finalBodyBuf = bodyBuf;
    const bodyText = bodyBuf.length > 0 ? bodyBuf.toString("utf8") : "";
    if (bodyBuf.length > 0 && bodyAllowedSecrets.size > 0) {
      const hydBody = this.opts.broker.hydrateString(bodyText, targetHost, method, parsedTarget.pathname, undefined, {
        forBody: true,
      });
      if (hydBody.blockedSecrets.length > 0) {
        const b = hydBody.blockedSecrets[0]!;
        sendJsonError(res, 403, "SHROUDKEY_SCOPE_VIOLATION", b.reason);
        return;
      }
      if (hydBody.hydratedSecrets.length > 0) {
        for (const s of hydBody.hydratedSecrets) hydratedNames.add(s);
        finalBodyBuf = Buffer.from(hydBody.hydrated, "utf8");
      }
    }

    // 4. REAL AWS SigV4 RE-SIGNING (with STS credential-minting denial!)
    const authHeader = outHeaders["authorization"];
    if (authHeader && authHeader.startsWith("AWS4-HMAC-SHA256")) {
      const forbiddenSts = detectForbiddenStsAction(parsedTarget, bodyText);
      if (forbiddenSts) {
        const msg = `Blocked AWS STS credential-minting action "${forbiddenSts}" (prevents minting unscrubbed temporary credentials)`;
        await this.opts.store.appendEvent({
          sessionId: this.opts.sessionId,
          kind: "secret_exfil_blocked",
          severity: "critical",
          actor: this.opts.actor,
          action: "deny",
          targetHost,
          method,
          path: targetPath,
          secretName: "AWS_ACCESS_KEY_ID",
          ruleId: "aws.deny_sts_minting",
          summary: msg,
        });
        sendJsonError(res, 403, "SHROUDKEY_AWS_STS_DENIED", msg);
        return;
      }

      const parsedSig = parseSigV4Authorization(authHeader);
      const accessEntry = this.opts.broker.getByName("AWS_ACCESS_KEY_ID");
      const secretEntry = this.opts.broker.getByName("AWS_SECRET_ACCESS_KEY");
      if (
        parsedSig &&
        accessEntry &&
        secretEntry &&
        (parsedSig.accessKeyId === accessEntry.record.ghostToken || parsedSig.accessKeyId === accessEntry.realValue)
      ) {
        const authAccess = this.opts.broker.isAuthorizedForRoute(
          accessEntry,
          targetHost,
          method,
          parsedTarget.pathname,
          undefined,
          { forSigV4: true }
        );
        const authSecret = this.opts.broker.isAuthorizedForRoute(
          secretEntry,
          targetHost,
          method,
          parsedTarget.pathname,
          undefined,
          { forSigV4: true }
        );
        if (!authAccess.authorized || !authSecret.authorized) {
          sendJsonError(res, 403, "SHROUDKEY_AWS_SCOPE_DENIED", authAccess.reason);
          return;
        }
        const resigned = await signAwsRequestV4(
          {
            method,
            url: targetUrlStr,
            headers: outHeaders,
            body: finalBodyBuf,
            region: parsedSig.region,
            service: parsedSig.service,
          },
          {
            accessKeyId: accessEntry.realValue,
            secretAccessKey: secretEntry.realValue,
          }
        );
        for (const [k, v] of Object.entries(resigned.headers)) {
          outHeaders[k] = v;
        }
        sigv4Resigned = true;
        hydratedNames.add("AWS_ACCESS_KEY_ID");
        hydratedNames.add("AWS_SECRET_ACCESS_KEY");
      }
    }

    outHeaders["host"] = parsedTarget.host;
    // Force identity encoding upstream so upstream gzip/br can NEVER bypass response secret scrubbing!
    outHeaders["accept-encoding"] = "identity";
    if (finalBodyBuf.length > 0) {
      outHeaders["content-length"] = String(finalBodyBuf.length);
    }

    if (sigv4Resigned) {
      await this.opts.store.appendEvent({
        sessionId: this.opts.sessionId,
        kind: "sigv4_resigned",
        severity: "info",
        actor: this.opts.actor,
        action: "allow",
        targetHost,
        method,
        path: targetPath,
        secretName: "AWS_ACCESS_KEY_ID",
        summary: `Re-signed AWS SigV4 request to ${targetHost}${parsedTarget.pathname} with real credentials`,
      });
    } else if (hydratedNames.size > 0) {
      const secretList = Array.from(hydratedNames);
      await this.opts.store.appendEvent({
        sessionId: this.opts.sessionId,
        kind: "secret_hydrated",
        severity: "info",
        actor: this.opts.actor,
        action: "allow",
        targetHost,
        method,
        path: targetPath,
        secretName: secretList[0],
        summary: `Hydrated [${secretList.join(", ")}] strictly for ${method} ${targetHost}${parsedTarget.pathname}`,
        metadata: { secrets: secretList },
      });
    } else {
      await this.opts.store.appendEvent({
        sessionId: this.opts.sessionId,
        kind: "egress_allowed",
        severity: "info",
        actor: this.opts.actor,
        action: "allow",
        targetHost,
        method,
        path: targetPath,
        ruleId: evalRes.matchedRule,
        summary: `${method} ${targetHost}${parsedTarget.pathname} allowed (${tier})`,
      });
    }

    // 5. FORWARD UPSTREAM DIRECTLY TO VERIFIED PINNED IP (zero DNS rebinding!)
    const maxResBytes = this.opts.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    const port = override
      ? override.port
      : parsedTarget.port
        ? Number(parsedTarget.port)
        : parsedTarget.protocol === "https:"
          ? 443
          : 80;
    const reqOpts = {
      host: peer.ip,
      family: peer.family,
      port,
      path: targetPath,
      method,
      headers: outHeaders,
      ...(parsedTarget.protocol === "https:"
        ? { servername: targetHost, rejectUnauthorized: override?.rejectUnauthorized ?? true }
        : {}),
    };

    const transport = parsedTarget.protocol === "https:" ? https : http;
    const upstreamReq = transport.request(reqOpts, (upRes) => {
      void (async () => {
        try {
          const status = upRes.statusCode ?? 502;
          const loc = upRes.headers["location"];
          if (status >= 300 && status < 400 && typeof loc === "string" && hydratedNames.size > 0) {
            const hop = validateRedirectHop(parsedTarget, loc, true, {
              requireHttps: true,
              allowLoopback: Boolean(this.opts.config.egress.allowLoopbackUpstreams),
            });
            if (!hop.ok) {
              upRes.resume();
              await this.opts.store.appendEvent({
                sessionId: this.opts.sessionId,
                kind: "secret_exfil_blocked",
                severity: "critical",
                actor: this.opts.actor,
                action: "deny",
                targetHost,
                method,
                path: targetPath,
                summary: `Blocked unsafe credential redirect: ${hop.reason}`,
              });
              sendJsonError(res, 403, "SHROUDKEY_REDIRECT_BLOCKED", hop.reason ?? "Unsafe redirect blocked");
              return;
            }
          }

          const resChunks: Buffer[] = [];
          let totalRes = 0;
          let exceeded = false;
          upRes.on("data", (c: Buffer) => {
            if (exceeded) return;
            totalRes += c.length;
            if (totalRes > maxResBytes) {
              exceeded = true;
              upRes.destroy();
              sendJsonError(res, 502, "UPSTREAM_RESPONSE_TOO_LARGE", `Upstream response exceeded ${maxResBytes} bytes`);
              return;
            }
            resChunks.push(c);
          });

          upRes.on("end", () => {
            if (exceeded) return;
            void (async () => {
              try {
                const rawResBuf = Buffer.concat(resChunks);
                const resHeaders: Record<string, string | string[]> = {};
                const scrubbedAll = new Set<string>();

                for (const [hk, hv] of Object.entries(upRes.headers)) {
                  if (hv === undefined) continue;
                  const lk = hk.toLowerCase();
                  if (lk === "content-length" || lk === "transfer-encoding") continue;
                  if (Array.isArray(hv)) {
                    resHeaders[lk] = hv.map((item) => {
                      const s = this.opts.broker.scrubResponseString(item);
                      s.scrubbedSecrets.forEach((n) => scrubbedAll.add(n));
                      return s.scrubbed;
                    });
                  } else {
                    const s = this.opts.broker.scrubResponseString(hv);
                    s.scrubbedSecrets.forEach((n) => scrubbedAll.add(n));
                    resHeaders[lk] = s.scrubbed;
                  }
                }

                // Scrub ALL response content types (never skip binary/octet-stream!)
                let finalResBuf = rawResBuf;
                if (rawResBuf.length > 0) {
                  const sBody = this.opts.broker.scrubResponseString(rawResBuf.toString("latin1"));
                  if (sBody.scrubbedSecrets.length > 0) {
                    sBody.scrubbedSecrets.forEach((n) => scrubbedAll.add(n));
                    finalResBuf = Buffer.from(sBody.scrubbed, "latin1");
                  }
                }

                if (scrubbedAll.size > 0) {
                  await this.opts.store.appendEvent({
                    sessionId: this.opts.sessionId,
                    kind: "response_scrubbed",
                    severity: "medium",
                    actor: this.opts.actor,
                    targetHost,
                    method,
                    path: targetPath,
                    secretName: Array.from(scrubbedAll)[0],
                    summary: `Scrubbed reflected secret(s) [${Array.from(scrubbedAll).join(", ")}] from upstream response`,
                  });
                }

                resHeaders["content-length"] = String(finalResBuf.length);
                resHeaders["x-shroudkey-proxied"] = "1";
                res.writeHead(status, resHeaders);
                res.end(finalResBuf);
              } catch (err) {
                sendJsonError(res, 500, "RESPONSE_SCRUB_ERROR", err instanceof Error ? err.message : String(err));
              }
            })();
          });
        } catch (err) {
          sendJsonError(res, 500, "UPSTREAM_HANDLER_ERROR", err instanceof Error ? err.message : String(err));
        }
      })();
    });

    upstreamReq.on("error", (err) => {
      sendJsonError(res, 502, "UPSTREAM_ERROR", err.message);
    });

    if (finalBodyBuf.length > 0) {
      upstreamReq.write(finalBodyBuf);
    }
    upstreamReq.end();
  }
}
