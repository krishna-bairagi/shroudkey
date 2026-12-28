/**
 * ECC-hardened URL, SSRF, IPv4/IPv6-private-range & cross-origin redirect guard.
 *
 * Implements `affaan-m/ECC/skills/agent-security-hardening`:
 *  - Rejects embedded URL credentials (`https://user:pass@host`)
 *  - Rejects non-HTTP(S) schemes and enforces HTTPS for credential-bearing requests
 *  - Blocks private, loopback, link-local, cloud-metadata (169.254.169.254), and
 *    IPv6-mapped IPv4 literals (`::ffff:127.0.0.1`), plus octal/hex/integer IP obfuscation
 *  - Prevents cross-origin & scheme-downgrade credential forwarding on HTTP redirects
 */

export interface UrlValidationOptions {
  requireHttps?: boolean;
  allowLoopback?: boolean;
}

export interface UrlValidationResult {
  ok: boolean;
  url?: URL;
  host?: string;
  port?: number;
  reason?: string;
}

/** Parse IPv4 in dotted-decimal, hex (`0x7f000001`), octal (`0177.0.0.1`), or integer (`2130706433`) form. */
export function parseIpv4ToUint32(rawHost: string): number | null {
  const host = rawHost.trim().toLowerCase();
  if (!host) return null;

  // Single integer / hex / octal form (e.g. 2130706433 or 0x7f000001)
  if (/^(0x[0-9a-f]+|0[0-7]*|[1-9][0-9]*)$/.test(host)) {
    const num = Number(host.startsWith("0") && !host.startsWith("0x") && host.length > 1 ? parseInt(host, 8) : Number(host));
    if (Number.isInteger(num) && num >= 0 && num <= 0xffffffff) {
      return num >>> 0;
    }
    return null;
  }

  const parts = host.split(".");
  if (parts.length < 2 || parts.length > 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!part) return null;
    let val: number;
    if (/^0x[0-9a-f]+$/.test(part)) {
      val = parseInt(part, 16);
    } else if (/^0[0-7]+$/.test(part)) {
      val = parseInt(part, 8);
    } else if (/^[0-9]+$/.test(part)) {
      val = parseInt(part, 10);
    } else {
      return null;
    }
    if (!Number.isFinite(val) || val < 0) return null;
    nums.push(val);
  }

  // Standard 4-part or BSD shorthand (a.b, a.b.c)
  if (nums.length === 4) {
    if (nums.some((n) => n > 255)) return null;
    return (((nums[0]! << 24) | (nums[1]! << 16) | (nums[2]! << 8) | nums[3]!) >>> 0);
  }
  if (nums.length === 3) {
    if (nums[0]! > 255 || nums[1]! > 255 || nums[2]! > 65535) return null;
    return (((nums[0]! << 24) | (nums[1]! << 16) | nums[2]!) >>> 0);
  }
  if (nums.length === 2) {
    if (nums[0]! > 255 || nums[1]! > 0xffffff) return null;
    return (((nums[0]! << 24) | nums[1]!) >>> 0);
  }
  return null;
}

export function isPrivateOrReservedIpv4(ipUint32: number): { blocked: boolean; range?: string } {
  const a = (ipUint32 >>> 24) & 0xff;
  const b = (ipUint32 >>> 16) & 0xff;
  const c = (ipUint32 >>> 8) & 0xff;
  if (a === 0) return { blocked: true, range: "0.0.0.0/8 (this-network)" };
  if (a === 10) return { blocked: true, range: "10.0.0.0/8 (RFC1918 private)" };
  if (a === 100 && b >= 64 && b <= 127) return { blocked: true, range: "100.64.0.0/10 (CGNAT)" };
  if (a === 127) return { blocked: true, range: "127.0.0.0/8 (loopback)" };
  if (a === 169 && b === 254) return { blocked: true, range: "169.254.0.0/16 (link-local/cloud-metadata)" };
  if (a === 172 && b >= 16 && b <= 31) return { blocked: true, range: "172.16.0.0/12 (RFC1918 private)" };
  if (a === 192 && b === 0 && c === 0) return { blocked: true, range: "192.0.0.0/24 (IETF protocol)" };
  if (a === 192 && b === 0 && c === 2) return { blocked: true, range: "192.0.2.0/24 (TEST-NET-1)" };
  if (a === 192 && b === 168) return { blocked: true, range: "192.168.0.0/16 (RFC1918 private)" };
  if (a === 198 && (b === 18 || b === 19)) return { blocked: true, range: "198.18.0.0/15 (benchmarking)" };
  if (a === 198 && b === 51 && c === 100) return { blocked: true, range: "198.51.100.0/24 (TEST-NET-2)" };
  if (a === 203 && b === 0 && c === 113) return { blocked: true, range: "203.0.113.0/24 (TEST-NET-3)" };
  if (a >= 224) return { blocked: true, range: "224.0.0.0/4 (multicast/reserved)" };
  return { blocked: false };
}

export function isPrivateOrReservedIp(rawHost: string): { blocked: boolean; range?: string } {
  const cleaned = rawHost.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!cleaned) return { blocked: true, range: "empty host" };

  if (
    cleaned === "localhost" ||
    cleaned.endsWith(".localhost") ||
    cleaned.endsWith(".local") ||
    cleaned === "metadata.google.internal" ||
    cleaned === "metadata.goog" ||
    cleaned === "metadata.azure.internal" ||
    cleaned === "instance-data" ||
    cleaned.endsWith(".internal")
  ) {
    return { blocked: true, range: "localhost/mDNS/cloud-metadata-internal" };
  }

  // Block wildcard DNS-rebinding reflection domains (nip.io, sslip.io, xip.io, localtest.me, lvh.me)
  if (
    cleaned === "nip.io" ||
    cleaned.endsWith(".nip.io") ||
    cleaned === "sslip.io" ||
    cleaned.endsWith(".sslip.io") ||
    cleaned === "xip.io" ||
    cleaned.endsWith(".xip.io") ||
    cleaned === "localtest.me" ||
    cleaned.endsWith(".localtest.me") ||
    cleaned === "lvh.me" ||
    cleaned.endsWith(".lvh.me")
  ) {
    return { blocked: true, range: "wildcard DNS-rebinding reflection domain" };
  }

  // IPv4 (including octal/hex/int obfuscation)
  const v4 = parseIpv4ToUint32(cleaned);
  if (v4 !== null) {
    return isPrivateOrReservedIpv4(v4);
  }

  // IPv6 literal checks
  if (cleaned.includes(":")) {
    const noZone = cleaned.split("%")[0]!;
    if (noZone === "::" || noZone === "::1" || noZone === "0:0:0:0:0:0:0:1" || noZone === "0:0:0:0:0:0:0:0") {
      return { blocked: true, range: "IPv6 loopback/unspecified" };
    }
    // IPv6-mapped IPv4 (e.g. ::ffff:127.0.0.1 or ::ffff:7f00:1)
    const mappedDotted = /^::ffff:([0-9.]+)$/.exec(noZone);
    if (mappedDotted) {
      const inner = parseIpv4ToUint32(mappedDotted[1]!);
      if (inner !== null) return isPrivateOrReservedIpv4(inner);
      return { blocked: true, range: "malformed IPv6-mapped IPv4" };
    }
    const mappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(noZone);
    if (mappedHex) {
      const hi = parseInt(mappedHex[1]!, 16);
      const lo = parseInt(mappedHex[2]!, 16);
      return isPrivateOrReservedIpv4(((hi << 16) | lo) >>> 0);
    }
    // IPv4-compatible IPv6 (e.g. ::127.0.0.1 or ::7f00:1)
    const compatDotted = /^::([0-9.]+)$/.exec(noZone);
    if (compatDotted) {
      const inner = parseIpv4ToUint32(compatDotted[1]!);
      if (inner !== null) return isPrivateOrReservedIpv4(inner);
      return { blocked: true, range: "malformed IPv4-compatible IPv6" };
    }
    const compatHex = /^::([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(noZone);
    if (compatHex) {
      const hi = parseInt(compatHex[1]!, 16);
      const lo = parseInt(compatHex[2]!, 16);
      return isPrivateOrReservedIpv4(((hi << 16) | lo) >>> 0);
    }
    // NAT64 (64:ff9b::/96) and 6to4 (2002::/16)
    if (noZone.startsWith("64:ff9b:") || noZone.startsWith("64:ff9b:1:")) {
      return { blocked: true, range: "64:ff9b::/96 (NAT64 embedded IPv4)" };
    }
    if (noZone.startsWith("2002:")) {
      return { blocked: true, range: "2002::/16 (6to4 embedded IPv4)" };
    }
    // Unique local (fc00::/7) or link-local (fe80::/10) or multicast (ff00::/8)
    const firstHextet = noZone.split(":")[0] ?? "";
    if (/^(fc|fd)[0-9a-f]{2}$/.test(firstHextet)) {
      return { blocked: true, range: "fc00::/7 (IPv6 ULA private)" };
    }
    if (/^fe[89ab][0-9a-f]$/.test(firstHextet)) {
      return { blocked: true, range: "fe80::/10 (IPv6 link-local)" };
    }
    if (/^ff[0-9a-f]{2}$/.test(firstHextet)) {
      return { blocked: true, range: "ff00::/8 (IPv6 multicast)" };
    }
  }

  return { blocked: false };
}

export function validateOutboundUrl(rawUrl: string, options: UrlValidationOptions = {}): UrlValidationResult {
  if (!rawUrl || /[\x00-\x1f\x7f]/.test(rawUrl)) {
    return { ok: false, reason: "URL contains control characters or is empty" };
  }
  // Inspect RAW authority before `new URL()` normalizes obfuscated hex/octal/integer IPs or ::ffff:127.0.0.1!
  const rawAuthMatch = /^https?:\/\/([^/?#]+)/i.exec(rawUrl.trim());
  if (rawAuthMatch) {
    const rawAuth = rawAuthMatch[1]!;
    const rawHostOnly = rawAuth.startsWith("[")
      ? rawAuth.slice(0, rawAuth.indexOf("]") + 1)
      : (rawAuth.split("@").pop() ?? "").split(":")[0] ?? "";
    if (
      /^0x[0-9a-f]+$/i.test(rawHostOnly) ||
      /^[0-9]+$/.test(rawHostOnly) ||
      /^0[0-7]+\./.test(rawHostOnly) ||
      /^\[?::ffff:/i.test(rawHostOnly)
    ) {
      return { ok: false, reason: `Obfuscated IP literal denied: ${rawHostOnly}` };
    }
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { ok: false, reason: `Malformed URL: ${rawUrl}` };
  }

  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return { ok: false, reason: `Disallowed URL scheme: ${parsed.protocol}` };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, reason: "Embedded URL credentials (user:pass@host) are forbidden" };
  }
  const host = parsed.hostname.toLowerCase();
  if (!host) {
    return { ok: false, reason: "URL missing hostname" };
  }

  const isLoopback = host === "127.0.0.1" || host === "localhost" || host === "[::1]" || host === "::1";
  if (options.requireHttps && parsed.protocol !== "https:" && !(options.allowLoopback && isLoopback)) {
    return { ok: false, reason: `Credential-bearing request requires HTTPS (got ${parsed.protocol})` };
  }

  const ipCheck = isPrivateOrReservedIp(host);
  if (ipCheck.blocked && !(options.allowLoopback && isLoopback)) {
    return { ok: false, reason: `SSRF blocked: ${host} falls in ${ipCheck.range}` };
  }

  const port = parsed.port ? Number(parsed.port) : parsed.protocol === "https:" ? 443 : 80;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return { ok: false, reason: `Invalid port: ${parsed.port}` };
  }

  return { ok: true, url: parsed, host, port };
}

/**
 * Validate an HTTP redirect hop: NEVER allow credentials to cross origins or downgrade HTTPS -> HTTP!
 */
export function validateRedirectHop(
  originalUrl: URL,
  locationHeader: string,
  hasCredentials: boolean,
  options: UrlValidationOptions = {}
): { ok: boolean; nextUrl?: URL; stripCredentials: boolean; reason?: string } {
  let next: URL;
  try {
    next = new URL(locationHeader, originalUrl);
  } catch {
    return { ok: false, stripCredentials: true, reason: `Malformed redirect Location: ${locationHeader}` };
  }

  const check = validateOutboundUrl(next.toString(), {
    requireHttps: hasCredentials && options.requireHttps,
    allowLoopback: options.allowLoopback,
  });
  if (!check.ok) {
    return { ok: false, stripCredentials: true, reason: `Redirect blocked: ${check.reason}` };
  }

  const sameOrigin = originalUrl.origin === next.origin;
  if (hasCredentials && !sameOrigin) {
    return {
      ok: false,
      stripCredentials: true,
      reason: `Cross-origin redirect denied on credential-bearing request (${originalUrl.origin} -> ${next.origin})`,
    };
  }
  if (originalUrl.protocol === "https:" && next.protocol !== "https:") {
    return {
      ok: false,
      stripCredentials: true,
      reason: `HTTPS -> HTTP redirect downgrade denied (${originalUrl.origin} -> ${next.origin})`,
    };
  }

  return { ok: true, nextUrl: next, stripCredentials: !sameOrigin };
}
