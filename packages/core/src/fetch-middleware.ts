/**
 * ShroudKey v1.1.0 — Drop-in Fetch API Middleware (`createShroudKeyFetch`).
 *
 * Wraps standard `fetch` (for Vercel AI SDK, OpenAI/Anthropic SDKs, MCP HTTP clients,
 * or custom agents) with zero-Docker in-process enforcement of:
 *   1. SSRF / Private-IP / Embedded-Credential / HTTPS-Upgrade validation (`validateOutboundUrl`)
 *   2. Explicit host allowlist (`allowHosts`, wildcard-safe via `hostMatchesPattern`)
 *   3. Multi-encoding exfiltration scanning on URL, headers & body (`scanBytesForLeaks`)
 *   4. Scoped Ghost-Token hydration (`GhostBroker.hydrateString`) strictly on bound (host, method, path, header)
 *   5. Redirect-hop validation (`redirect: "manual"` + `validateRedirectHop`, max 5 hops — ZERO cross-origin credential leak!)
 *   6. Bidirectional response scrubbing (`GhostBroker.scrubResponseString`) on headers and text bodies.
 */

import { GhostBroker, hostMatchesPattern } from "./ghost.ts";
import { scanBytesForLeaks, scanPayloadForLeaks } from "./scanner.ts";
import { validateOutboundUrl, validateRedirectHop } from "./url-guard.ts";

export class ShroudKeyBlockedError extends Error {
  readonly code: string;
  readonly details: Record<string, unknown>;

  constructor(code: string, message: string, details: Record<string, unknown> = {}) {
    super(`[ShroudKey:${code}] ${message}`);
    this.name = "ShroudKeyBlockedError";
    this.code = code;
    this.details = details;
  }
}

export interface ShroudKeyFetchOptions {
  broker: GhostBroker;
  /** Optional explicit host allowlist (e.g. ["api.stripe.com", "*.openai.com"]). Empty/omitted allows any non-SSRF public host unless requireAllowlist=true. */
  allowHosts?: string[];
  /** Fail-closed: require destination host to match `allowHosts` even when no ghost token is present (default: false). */
  requireAllowlist?: boolean;
  /** Require HTTPS for requests carrying hydrated credentials (default: true). */
  requireHttpsForSecrets?: boolean;
  /** Permit loopback (`127.0.0.1` / `localhost`) for local testing (default: false). */
  allowLoopback?: boolean;
  /** Maximum validated HTTP redirect hops (default: 5). */
  maxRedirects?: number;
  /** Underlying fetch implementation (defaults to `globalThis.fetch`). */
  baseFetch?: typeof fetch;
  /** Optional hook notified on every blocked or allowed outbound request. */
  onAuditEvent?: (event: {
    decision: "ALLOW" | "BLOCK";
    url: string;
    method: string;
    reason?: string;
    hydratedSecrets?: string[];
    scrubbedSecrets?: string[];
  }) => void;
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

async function readBodyBytes(body: RequestInit["body"]): Promise<Uint8Array | null> {
  if (body == null) return null;
  if (typeof body === "string") return new TextEncoder().encode(body);
  if (body instanceof Uint8Array) return body;
  if (body instanceof ArrayBuffer) return new Uint8Array(body);
  if (ArrayBuffer.isView(body)) return new Uint8Array(body.buffer, body.byteOffset, body.byteLength);
  if (body instanceof URLSearchParams) return new TextEncoder().encode(body.toString());
  if (typeof Blob !== "undefined" && body instanceof Blob) return new Uint8Array(await body.arrayBuffer());
  throw new ShroudKeyBlockedError(
    "UNSCANNABLE_STREAM_BODY",
    "Streaming/non-bufferable RequestInit.body cannot be deterministically scanned for exfiltration (fail-closed)."
  );
}

/**
 * Returns a drop-in standard `fetch` function enforcing ShroudKey egress,
 * SSRF, anti-exfiltration, scoped ghost-token hydration, and response scrubbing.
 */
export function createShroudKeyFetch(opts: ShroudKeyFetchOptions): typeof fetch {
  const baseFetch = opts.baseFetch ?? globalThis.fetch;
  const maxRedirects = Number.isInteger(opts.maxRedirects) && (opts.maxRedirects ?? 0) >= 0 ? opts.maxRedirects! : 5;
  const requireHttpsForSecrets = opts.requireHttpsForSecrets !== false;
  const allowLoopback = opts.allowLoopback === true;

  const wrapped = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const reqUrlStr =
      typeof input === "string"
        ? input
        : input instanceof URL
          ? input.toString()
          : input.url;
    const method = (init?.method ?? (input instanceof Request ? input.method : "GET")).toUpperCase();
    const rawHeaders = new Headers(input instanceof Request ? input.headers : undefined);
    if (init?.headers) {
      new Headers(init.headers).forEach((v, k) => rawHeaders.set(k, v));
    }

    const bodyBytes = init?.body !== undefined
      ? await readBodyBytes(init.body)
      : input instanceof Request && input.body !== null
        ? new Uint8Array(await input.clone().arrayBuffer())
        : null;

    const ghostRecords = opts.broker.listPublicRecords();

    // Determine whether this request contains any ghost token so HTTPS enforcement applies fail-closed
    let hasGhostToken = ghostRecords.some((g) => reqUrlStr.includes(g.ghostToken));
    if (!hasGhostToken) {
      rawHeaders.forEach((v) => {
        if (ghostRecords.some((g) => v.includes(g.ghostToken))) hasGhostToken = true;
      });
    }
    const bodyText = bodyBytes ? new TextDecoder("utf-8", { fatal: false }).decode(bodyBytes) : "";
    if (!hasGhostToken && bodyText) {
      hasGhostToken = ghostRecords.some((g) => bodyText.includes(g.ghostToken));
    }

    const urlCheck = validateOutboundUrl(reqUrlStr, {
      requireHttps: hasGhostToken && requireHttpsForSecrets,
      allowLoopback,
    });
    if (!urlCheck.ok || !urlCheck.url || !urlCheck.host) {
      opts.onAuditEvent?.({ decision: "BLOCK", url: reqUrlStr, method, reason: urlCheck.reason });
      throw new ShroudKeyBlockedError("SSRF_OR_URL_VIOLATION", urlCheck.reason ?? "Invalid outbound URL", {
        url: reqUrlStr,
      });
    }

    const host = urlCheck.host;
    const path = urlCheck.url.pathname;

    if (opts.allowHosts && (opts.allowHosts.length > 0 || opts.requireAllowlist)) {
      const hostOk = opts.allowHosts.some((p) => hostMatchesPattern(host, p));
      if (!hostOk) {
        const reason = `Host '${host}' is not in ShroudKey allowHosts allowlist.`;
        opts.onAuditEvent?.({ decision: "BLOCK", url: reqUrlStr, method, reason });
        throw new ShroudKeyBlockedError("EGRESS_HOST_DENIED", reason, { host });
      }
    }

    // Never allow ghost tokens or raw secrets in URL path/query
    const urlLeaks = scanPayloadForLeaks(urlCheck.url.pathname + urlCheck.url.search, ghostRecords, "url");
    if (urlLeaks.length > 0) {
      const reason = `Secret exfiltration blocked in URL (${urlLeaks[0]!.secretName}, encoding=${urlLeaks[0]!.encoding}).`;
      opts.onAuditEvent?.({ decision: "BLOCK", url: reqUrlStr, method, reason });
      throw new ShroudKeyBlockedError("URL_EXFIL_BLOCKED", reason, { findings: urlLeaks });
    }

    // Hydrate authorized headers & detect unauthorized header leaks
    const outboundHeaders = new Headers();
    const hydratedSecrets = new Set<string>();
    for (const [k, v] of rawHeaders.entries()) {
      const res = opts.broker.hydrateString(v, host, method, path, k, { forBody: false });
      if (res.blockedSecrets.length > 0) {
        const b = res.blockedSecrets[0]!;
        opts.onAuditEvent?.({ decision: "BLOCK", url: reqUrlStr, method, reason: b.reason });
        throw new ShroudKeyBlockedError("HEADER_SCOPE_VIOLATION", b.reason, { header: k, secretName: b.secretName });
      }
      const allowedSet = new Set(res.hydratedSecrets);
      const hLeaks = scanPayloadForLeaks(v, ghostRecords, "header", allowedSet);
      if (hLeaks.length > 0) {
        const reason = `Encoded/raw secret exfiltration blocked in header '${k}' (${hLeaks[0]!.secretName}, encoding=${hLeaks[0]!.encoding}).`;
        opts.onAuditEvent?.({ decision: "BLOCK", url: reqUrlStr, method, reason });
        throw new ShroudKeyBlockedError("HEADER_EXFIL_BLOCKED", reason, { header: k, findings: hLeaks });
      }
      for (const s of res.hydratedSecrets) hydratedSecrets.add(s);
      outboundHeaders.set(k, res.hydrated);
    }

    // Scan & optionally hydrate body
    let outboundBody: BodyInit | undefined;
    if (bodyBytes !== null) {
      const bodyHyd = opts.broker.hydrateString(bodyText, host, method, path, undefined, { forBody: true });
      if (bodyHyd.blockedSecrets.length > 0) {
        const b = bodyHyd.blockedSecrets[0]!;
        opts.onAuditEvent?.({ decision: "BLOCK", url: reqUrlStr, method, reason: b.reason });
        throw new ShroudKeyBlockedError("BODY_SCOPE_VIOLATION", b.reason, { secretName: b.secretName });
      }
      const allowedBodySet = new Set(bodyHyd.hydratedSecrets);
      const bodyLeaks = await scanBytesForLeaks(bodyBytes, ghostRecords, "body", allowedBodySet);
      if (bodyLeaks.length > 0) {
        const reason = `Secret exfiltration blocked in request body (${bodyLeaks[0]!.secretName}, encoding=${bodyLeaks[0]!.encoding}).`;
        opts.onAuditEvent?.({ decision: "BLOCK", url: reqUrlStr, method, reason });
        throw new ShroudKeyBlockedError("BODY_EXFIL_BLOCKED", reason, { findings: bodyLeaks });
      }
      for (const s of bodyHyd.hydratedSecrets) hydratedSecrets.add(s);
      outboundBody = bodyHyd.hydratedSecrets.length > 0 ? bodyHyd.hydrated : new Uint8Array(bodyBytes);
    }

    // Execute with manual redirect validation so credentials NEVER cross origins or downgrade schemes!
    let currentUrl = urlCheck.url;
    let currentMethod = method;
    let currentHeaders = outboundHeaders;
    let currentBody = outboundBody;
    let response: Response | null = null;

    for (let hop = 0; hop <= maxRedirects; hop++) {
      response = await baseFetch(currentUrl.toString(), {
        ...init,
        method: currentMethod,
        headers: currentHeaders,
        body: currentMethod === "GET" || currentMethod === "HEAD" ? undefined : currentBody,
        redirect: "manual",
      });

      if (!REDIRECT_STATUSES.has(response.status)) break;
      const loc = response.headers.get("location");
      if (!loc) break;
      if (hop === maxRedirects) {
        throw new ShroudKeyBlockedError("REDIRECT_LIMIT_EXCEEDED", `Exceeded max redirect hops (${maxRedirects}).`);
      }
      const hopCheck = validateRedirectHop(currentUrl, loc, hydratedSecrets.size > 0, {
        requireHttps: requireHttpsForSecrets,
        allowLoopback,
      });
      if (!hopCheck.ok || !hopCheck.nextUrl) {
        opts.onAuditEvent?.({ decision: "BLOCK", url: currentUrl.toString(), method: currentMethod, reason: hopCheck.reason });
        throw new ShroudKeyBlockedError("REDIRECT_VIOLATION", hopCheck.reason ?? "Unsafe redirect blocked.");
      }
      if (opts.allowHosts && (opts.allowHosts.length > 0 || opts.requireAllowlist)) {
        const nextHost = hopCheck.nextUrl.hostname.toLowerCase();
        if (!opts.allowHosts.some((p) => hostMatchesPattern(nextHost, p))) {
          throw new ShroudKeyBlockedError("EGRESS_HOST_DENIED", `Redirect target host '${nextHost}' is not in allowHosts.`);
        }
      }
      if (hopCheck.stripCredentials) {
        currentHeaders = new Headers(currentHeaders);
        currentHeaders.delete("authorization");
        currentHeaders.delete("x-api-key");
        currentHeaders.delete("cookie");
      }
      if (response.status === 303 || ((response.status === 301 || response.status === 302) && currentMethod === "POST")) {
        currentMethod = "GET";
        currentBody = undefined;
      }
      currentUrl = hopCheck.nextUrl;
    }

    const finalRes = response!;
    const scrubbedHeaders = new Headers();
    const scrubbedSecrets = new Set<string>();
    finalRes.headers.forEach((v, k) => {
      const s = opts.broker.scrubResponseString(v);
      for (const name of s.scrubbedSecrets) scrubbedSecrets.add(name);
      scrubbedHeaders.set(k, s.scrubbed);
    });

    const contentType = (finalRes.headers.get("content-type") ?? "").toLowerCase();
    const isTextual =
      !contentType ||
      contentType.includes("json") ||
      contentType.includes("text/") ||
      contentType.includes("xml") ||
      contentType.includes("javascript") ||
      contentType.includes("x-www-form-urlencoded");

    if (isTextual) {
      const rawText = await finalRes.text();
      const scrubbed = opts.broker.scrubResponseString(rawText);
      for (const name of scrubbed.scrubbedSecrets) scrubbedSecrets.add(name);
      scrubbedHeaders.delete("content-length");
      opts.onAuditEvent?.({
        decision: "ALLOW",
        url: currentUrl.toString(),
        method: currentMethod,
        hydratedSecrets: Array.from(hydratedSecrets),
        scrubbedSecrets: Array.from(scrubbedSecrets),
      });
      return new Response(scrubbed.scrubbed, {
        status: finalRes.status,
        statusText: finalRes.statusText,
        headers: scrubbedHeaders,
      });
    }

    // Even on binary / application/octet-stream responses, fail-closed if a hydrated real secret was echoed in raw bytes!
    const rawBuf = new Uint8Array(await finalRes.arrayBuffer());
    if (hydratedSecrets.size > 0 && rawBuf.byteLength > 0) {
      const latin1 = new TextDecoder("latin1").decode(rawBuf);
      const binCheck = opts.broker.scrubResponseString(latin1);
      if (binCheck.scrubbedSecrets.length > 0) {
        opts.onAuditEvent?.({
          decision: "BLOCK",
          url: currentUrl.toString(),
          method: currentMethod,
          reason: `Binary upstream response reflected secret(s): ${binCheck.scrubbedSecrets.join(", ")}`,
        });
        throw new ShroudKeyBlockedError(
          "BINARY_SECRET_REFLECTION_BLOCKED",
          `Blocked non-textual upstream response reflecting secret(s): ${binCheck.scrubbedSecrets.join(", ")}.`
        );
      }
    }

    opts.onAuditEvent?.({
      decision: "ALLOW",
      url: currentUrl.toString(),
      method: currentMethod,
      hydratedSecrets: Array.from(hydratedSecrets),
      scrubbedSecrets: Array.from(scrubbedSecrets),
    });
    return new Response(rawBuf, {
      status: finalRes.status,
      statusText: finalRes.statusText,
      headers: scrubbedHeaders,
    });
  };

  return wrapped as typeof fetch;
}
