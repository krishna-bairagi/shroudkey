/**
 * ShroudKey v1.2.0 — Red-Team Hardened Drop-in Fetch API Middleware (`createShroudKeyFetch`).
 *
 * Hardened against ALL Claude Opus v1.1.0 audit findings (P0-SK1..SK3, P1-SK5..SK8):
 *   - P0-SK1: `requireAllowlist: true` fails closed even when `allowHosts` is omitted/empty
 *   - P0-SK2: DNS resolution + private/IMDS IP check on initial URL & every redirect hop (blocks nip.io & internal A/AAAA records)
 *   - P0-SK3: Zero binary/non-UTF-8 response corruption (missing content-type treated as binary; original bytes returned verbatim unless scrubbed)
 *   - P1-SK5/SK6/SK7/SK8: FormData support, preserved implied Content-Type + stripped stale Content-Length, preserved Request signal/credentials/keepalive, and complete redirect-denial audit events.
 */

import { GhostBroker, hostMatchesPattern } from "./ghost.ts";
import { scanBytesForLeaks, scanPayloadForLeaks } from "./scanner.ts";
import { createSecretScrubbingTransformStream } from "./stream-scrubber.ts";
import { isPrivateOrReservedIp, validateOutboundUrl, validateRedirectHop } from "./url-guard.ts";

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
  /** Explicit host allowlist (e.g. ["api.stripe.com", "*.openai.com"]). */
  allowHosts?: string[];
  /** Fail-closed: require destination host to match `allowHosts` even if `allowHosts` is omitted/empty (default: false). */
  requireAllowlist?: boolean;
  /** Require HTTPS for requests carrying hydrated credentials (default: true). */
  requireHttpsForSecrets?: boolean;
  /** Permit loopback (`127.0.0.1` / `localhost`) for local testing (default: false). */
  allowLoopback?: boolean;
  /** Maximum validated HTTP redirect hops (default: 5). */
  maxRedirects?: number;
  /** Optional DNS resolver hook returning resolved IPv4/IPv6 addresses for SSRF validation. */
  resolveHost?: (host: string) => Promise<string[]>;
  /** Enable default Node/Bun DNS lookup when using globalThis.fetch (default: true when baseFetch is globalThis.fetch). */
  resolveDns?: boolean;
  /** Underlying fetch implementation (defaults to `globalThis.fetch`). */
  baseFetch?: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;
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

async function defaultDnsLookup(host: string): Promise<string[]> {
  try {
    const modName = "node:dns/promises";
    const dns = (await import(modName)) as {
      lookup: (hostname: string, opts: { all: true }) => Promise<Array<{ address: string }>>;
    };
    const records = await dns.lookup(host, { all: true });
    return records.map((r) => r.address);
  } catch (err) {
    throw new ShroudKeyBlockedError("DNS_RESOLUTION_FAILED", `DNS resolution failed for '${host}': ${(err as Error).message}`, {
      host,
    });
  }
}

function isIpLiteral(host: string): boolean {
  const h = host.replace(/^\[|\]$/g, "");
  return /^[0-9.]+$/.test(h) || h.includes(":");
}

async function readBodyWithType(
  body: RequestInit["body"]
): Promise<{ bytes: Uint8Array | null; impliedContentType?: string }> {
  if (body == null) return { bytes: null };
  if (typeof body === "string") return { bytes: new TextEncoder().encode(body), impliedContentType: "text/plain;charset=UTF-8" };
  if (body instanceof Uint8Array) return { bytes: body };
  if (body instanceof ArrayBuffer) return { bytes: new Uint8Array(body) };
  if (ArrayBuffer.isView(body)) return { bytes: new Uint8Array(body.buffer, body.byteOffset, body.byteLength) };
  if (body instanceof URLSearchParams) {
    return {
      bytes: new TextEncoder().encode(body.toString()),
      impliedContentType: "application/x-www-form-urlencoded;charset=UTF-8",
    };
  }
  if (typeof FormData !== "undefined" && body instanceof FormData) {
    const serialized = new Response(body);
    return {
      bytes: new Uint8Array(await serialized.arrayBuffer()),
      impliedContentType: serialized.headers.get("content-type") ?? undefined,
    };
  }
  if (typeof Blob !== "undefined" && body instanceof Blob) {
    return {
      bytes: new Uint8Array(await body.arrayBuffer()),
      impliedContentType: body.type || undefined,
    };
  }
  throw new ShroudKeyBlockedError(
    "UNSCANNABLE_STREAM_BODY",
    "Streaming/non-bufferable RequestInit.body cannot be deterministically scanned for exfiltration (fail-closed)."
  );
}

function isUtf8TextualContentType(contentType: string): boolean {
  const ct = contentType.trim().toLowerCase();
  if (!ct) return false; // P0-SK3: missing Content-Type is treated as binary to prevent silent byte corruption!
  const isTextKind =
    ct.includes("json") ||
    ct.startsWith("text/") ||
    ct.includes("xml") ||
    ct.includes("javascript") ||
    ct.includes("x-www-form-urlencoded");
  if (!isTextKind) return false;
  const charsetMatch = ct.match(/charset\s*=\s*["']?([^;\s"']+)/i);
  if (!charsetMatch) return true;
  const cs = charsetMatch[1]!.toLowerCase();
  return cs === "utf-8" || cs === "utf8" || cs === "us-ascii" || cs === "ascii";
}

export function createShroudKeyFetch(opts: ShroudKeyFetchOptions): typeof fetch {
  const baseFetch = opts.baseFetch ?? globalThis.fetch;
  const maxRedirects = Number.isInteger(opts.maxRedirects) && (opts.maxRedirects ?? 0) >= 0 ? opts.maxRedirects! : 5;
  const requireHttpsForSecrets = opts.requireHttpsForSecrets !== false;
  const allowLoopback = opts.allowLoopback === true;
  const shouldResolveDns = opts.resolveHost !== undefined || (opts.resolveDns ?? opts.baseFetch === undefined);
  const resolver = opts.resolveHost ?? defaultDnsLookup;

  const checkAllowlist = (host: string, urlStr: string, method: string): void => {
    // P0-SK1: requireAllowlist=true ALWAYS enforces allowlist even when allowHosts is undefined/empty!
    if (opts.requireAllowlist || (opts.allowHosts?.length ?? 0) > 0) {
      const list = opts.allowHosts ?? [];
      const hostOk = list.some((p) => hostMatchesPattern(host, p));
      if (!hostOk) {
        const reason = `Host '${host}' is not in ShroudKey allowHosts allowlist.`;
        opts.onAuditEvent?.({ decision: "BLOCK", url: urlStr, method, reason });
        throw new ShroudKeyBlockedError("EGRESS_HOST_DENIED", reason, { host });
      }
    }
  };

  const checkDnsSsrf = async (host: string, urlStr: string, method: string): Promise<void> => {
    if (!shouldResolveDns || isIpLiteral(host)) return;
    const isLoopbackName = host === "localhost";
    if (isLoopbackName && allowLoopback) return;
    const addrs = await resolver(host);
    if (!addrs || addrs.length === 0) {
      const reason = `DNS lookup for '${host}' returned no addresses (fail-closed).`;
      opts.onAuditEvent?.({ decision: "BLOCK", url: urlStr, method, reason });
      throw new ShroudKeyBlockedError("SSRF_DNS_EMPTY", reason, { host });
    }
    for (const addr of addrs) {
      const isLoopbackAddr = addr === "127.0.0.1" || addr === "::1" || addr === "::ffff:127.0.0.1";
      if (allowLoopback && isLoopbackAddr) continue;
      const ipRes = isPrivateOrReservedIp(addr);
      if (ipRes.blocked) {
        const reason = `DNS SSRF blocked: '${host}' resolved to private/reserved IP '${addr}' (${ipRes.range}).`;
        opts.onAuditEvent?.({ decision: "BLOCK", url: urlStr, method, reason });
        throw new ShroudKeyBlockedError("SSRF_DNS_PRIVATE_IP", reason, { host, addr, range: ipRes.range });
      }
    }
  };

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

    // P1-SK7: Preserve Request properties (signal, credentials, keepalive, mode, cache) when input is a Request
    const reqBaseInit: RequestInit =
      input instanceof Request
        ? {
            signal: input.signal,
            credentials: input.credentials,
            keepalive: input.keepalive,
            mode: input.mode,
            cache: input.cache,
          }
        : {};

    let bodyBytes: Uint8Array | null = null;
    let impliedContentType: string | undefined;
    if (init?.body !== undefined) {
      const parsedBody = await readBodyWithType(init.body);
      bodyBytes = parsedBody.bytes;
      impliedContentType = parsedBody.impliedContentType;
    } else if (input instanceof Request && input.body !== null) {
      bodyBytes = new Uint8Array(await input.clone().arrayBuffer());
    }

    const ghostRecords = opts.broker.listPublicRecords();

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

    checkAllowlist(host, reqUrlStr, method);
    await checkDnsSsrf(host, reqUrlStr, method);

    const urlLeaks = scanPayloadForLeaks(urlCheck.url.pathname + urlCheck.url.search, ghostRecords, "url");
    if (urlLeaks.length > 0) {
      const reason = `Secret exfiltration blocked in URL (${urlLeaks[0]!.secretName}, encoding=${urlLeaks[0]!.encoding}).`;
      opts.onAuditEvent?.({ decision: "BLOCK", url: reqUrlStr, method, reason });
      throw new ShroudKeyBlockedError("URL_EXFIL_BLOCKED", reason, { findings: urlLeaks });
    }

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

    // P1-SK6: Preserve implied Content-Type (FormData/URLSearchParams/Blob) & strip stale Content-Length
    if (impliedContentType && !outboundHeaders.has("content-type")) {
      outboundHeaders.set("content-type", impliedContentType);
    }
    outboundHeaders.delete("content-length");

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

    let currentUrl = urlCheck.url;
    let currentMethod = method;
    let currentHeaders = outboundHeaders;
    let currentBody = outboundBody;
    let response: Response | null = null;

    for (let hop = 0; hop <= maxRedirects; hop++) {
      response = await baseFetch(currentUrl.toString(), {
        ...reqBaseInit,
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
        opts.onAuditEvent?.({ decision: "BLOCK", url: currentUrl.toString(), method: currentMethod, reason: `Exceeded max redirect hops (${maxRedirects}).` });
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
      const nextHost = hopCheck.nextUrl.hostname.toLowerCase();
      checkAllowlist(nextHost, hopCheck.nextUrl.toString(), currentMethod);
      await checkDnsSsrf(nextHost, hopCheck.nextUrl.toString(), currentMethod);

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

    const contentType = finalRes.headers.get("content-type") ?? "";

    // v1.3.0 (P1-SK4): Stream text/event-stream (OpenAI/Anthropic SSE) live through cross-chunk TransformStream scrubber!
    if (contentType.trim().toLowerCase().startsWith("text/event-stream") && finalRes.body) {
      scrubbedHeaders.delete("content-length");
      const streamScrubber = createSecretScrubbingTransformStream(opts.broker, {
        onScrubbed: (names) => {
          for (const n of names) scrubbedSecrets.add(n);
        },
      });
      opts.onAuditEvent?.({
        decision: "ALLOW",
        url: currentUrl.toString(),
        method: currentMethod,
        hydratedSecrets: Array.from(hydratedSecrets),
        scrubbedSecrets: Array.from(scrubbedSecrets),
      });
      return new Response(finalRes.body.pipeThrough(streamScrubber), {
        status: finalRes.status,
        statusText: finalRes.statusText,
        headers: scrubbedHeaders,
      });
    }

    const rawBuf = new Uint8Array(await finalRes.arrayBuffer());

    // P0-SK3: Never silently corrupt binary or non-UTF-8 bytes; only rewrite UTF-8 text when scrubbing actually occurred!
    if (isUtf8TextualContentType(contentType)) {
      const rawText = new TextDecoder("utf-8", { fatal: false }).decode(rawBuf);
      const scrubbed = opts.broker.scrubResponseString(rawText);
      for (const name of scrubbed.scrubbedSecrets) scrubbedSecrets.add(name);
      opts.onAuditEvent?.({
        decision: "ALLOW",
        url: currentUrl.toString(),
        method: currentMethod,
        hydratedSecrets: Array.from(hydratedSecrets),
        scrubbedSecrets: Array.from(scrubbedSecrets),
      });
      if (scrubbed.scrubbedSecrets.length > 0) {
        scrubbedHeaders.delete("content-length");
        return new Response(scrubbed.scrubbed, {
          status: finalRes.status,
          statusText: finalRes.statusText,
          headers: scrubbedHeaders,
        });
      }
      return new Response(rawBuf, {
        status: finalRes.status,
        statusText: finalRes.statusText,
        headers: scrubbedHeaders,
      });
    }

    // Binary or non-UTF-8 response: fail-closed if any hydrated real secret appears in raw bytes, else return verbatim!
    if (hydratedSecrets.size > 0 && rawBuf.byteLength > 0) {
      const latin1 = new TextDecoder("latin1").decode(rawBuf);
      const binCheck = opts.broker.scrubResponseString(latin1);
      if (binCheck.scrubbedSecrets.length > 0) {
        opts.onAuditEvent?.({
          decision: "BLOCK",
          url: currentUrl.toString(),
          method: currentMethod,
          reason: `Binary/non-UTF-8 response reflected secret(s): ${binCheck.scrubbedSecrets.join(", ")}`,
        });
        throw new ShroudKeyBlockedError(
          "BINARY_SECRET_REFLECTION_BLOCKED",
          `Blocked non-UTF-8 upstream response reflecting secret(s): ${binCheck.scrubbedSecrets.join(", ")}.`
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
