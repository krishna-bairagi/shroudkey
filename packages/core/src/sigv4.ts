/**
 * Pure Web-Crypto AWS Signature Version 4 (AWS4-HMAC-SHA256) Request Re-Signer.
 *
 * Solves Trap 2 from our adversarial gstack gate:
 *   Unlike bearer tokens (Stripe, GitHub, Anthropic), AWS SigV4 never sends the
 *   secret key over the wire—the client uses it to sign the request locally.
 *   When an agent holds a ghost `AKIASHRD...` + ghost `AWS_SECRET_ACCESS_KEY`,
 *   ShroudKey intercepts the request at the proxy boundary, verifies the host
 *   belongs to AWS (`*.amazonaws.com` or explicit test loopback), and re-signs
 *   the canonical HTTP request with the real AWS credentials using exact SigV4.
 */

import { sha256Hex } from "./ghost.ts";

export interface SigV4Credentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
}

export interface SigV4RequestInput {
  method: string;
  url: string;
  headers: Record<string, string>;
  body: string | Uint8Array;
  region: string;
  service: string;
  /** Optional explicit ISO basic timestamp `YYYYMMDDTHHMMSSZ` (deterministic for tests). */
  amzDate?: string;
  /** For S3 streaming uploads, use literal `UNSIGNED-PAYLOAD` instead of hashing the body. */
  unsignedPayload?: boolean;
}

export interface SigV4SignedResult {
  authorization: string;
  amzDate: string;
  payloadHash: string;
  signedHeaders: string;
  canonicalRequest: string;
  headers: Record<string, string>;
}

export interface ParsedSigV4Header {
  accessKeyId: string;
  dateStamp: string;
  region: string;
  service: string;
  signedHeaders: string[];
  signature: string;
}

const SIGV4_RE =
  /^AWS4-HMAC-SHA256\s+Credential=([^/\s]+)\/(\d{8})\/([^/\s]+)\/([^/\s]+)\/aws4_request,\s*SignedHeaders=([^,\s]+),\s*Signature=([0-9a-fA-F]{64})$/;

export function parseSigV4Authorization(headerValue: string): ParsedSigV4Header | null {
  const m = SIGV4_RE.exec(headerValue.trim());
  if (!m) return null;
  return {
    accessKeyId: m[1]!,
    dateStamp: m[2]!,
    region: m[3]!,
    service: m[4]!,
    signedHeaders: m[5]!.split(";").map((s) => s.toLowerCase()),
    signature: m[6]!.toLowerCase(),
  };
}

function formatAmzDate(date: Date = new Date()): string {
  return date.toISOString().replace(/[:-]|\.\d{3}/g, "");
}

function uriEncodeAws(str: string, encodeSlash = true): string {
  const encoded = encodeURIComponent(str).replace(
    /[!'()*]/g,
    (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`
  );
  return encodeSlash ? encoded : encoded.replace(/%2F/g, "/");
}

function compareAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function buildCanonicalUri(pathname: string, service: string): string {
  const rawPath = pathname || "/";
  // Per AWS SigV4 spec: S3 single-encodes decoded segments; non-S3 services URI-encode raw segments directly.
  const segments = rawPath.split("/");
  return segments
    .map((seg) => {
      if (service.toLowerCase() === "s3") {
        try {
          return uriEncodeAws(decodeURIComponent(seg), true);
        } catch {
          return uriEncodeAws(seg, true);
        }
      }
      return uriEncodeAws(seg, true);
    })
    .join("/");
}

function buildCanonicalQueryString(url: URL): string {
  const pairs: Array<[string, string]> = [];
  url.searchParams.forEach((value, key) => {
    pairs.push([uriEncodeAws(key, true), uriEncodeAws(value, true)]);
  });
  // AWS SigV4 mandates raw UTF-8/ASCII code-point ordering (NEVER localeCompare!)
  pairs.sort((a, b) => compareAscii(a[0], b[0]) || compareAscii(a[1], b[1]));
  return pairs.map(([k, v]) => `${k}=${v}`).join("&");
}

async function hmacSha256(key: Uint8Array | string, data: string): Promise<Uint8Array> {
  const rawKey = typeof key === "string" ? new TextEncoder().encode(key) : key;
  const keyCopy = new Uint8Array(rawKey.byteLength);
  keyCopy.set(rawKey);
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    keyCopy,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", cryptoKey, new TextEncoder().encode(data));
  return new Uint8Array(sig);
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Compute an exact AWS Signature Version 4 header set using pure Web Crypto HMAC-SHA256.
 */
export async function signAwsRequestV4(
  req: SigV4RequestInput,
  creds: SigV4Credentials
): Promise<SigV4SignedResult> {
  const parsedUrl = new URL(req.url);
  const method = req.method.toUpperCase();
  const amzDate = req.amzDate ?? formatAmzDate();
  const dateStamp = amzDate.slice(0, 8);
  const payloadHash = req.unsignedPayload ? "UNSIGNED-PAYLOAD" : await sha256Hex(req.body);

  // Normalize headers; strip old authorization and set required x-amz-date & host
  const normalized = new Map<string, string>();
  for (const [k, v] of Object.entries(req.headers)) {
    const lk = k.toLowerCase();
    if (lk === "authorization" || lk === "x-amzn-trace-id" || lk === "connection") continue;
    normalized.set(lk, v.trim().replace(/\s+/g, " "));
  }
  normalized.set("host", parsedUrl.host.toLowerCase());
  normalized.set("x-amz-date", amzDate);
  normalized.set("x-amz-content-sha256", payloadHash);
  if (creds.sessionToken) {
    normalized.set("x-amz-security-token", creds.sessionToken);
  }

  const sortedKeys = Array.from(normalized.keys()).sort();
  const canonicalHeaders = sortedKeys.map((k) => `${k}:${normalized.get(k)!}\n`).join("");
  const signedHeaders = sortedKeys.join(";");
  const canonicalUri = buildCanonicalUri(parsedUrl.pathname || "/", req.service);
  const canonicalQuery = buildCanonicalQueryString(parsedUrl);

  const canonicalRequest = [
    method,
    canonicalUri,
    canonicalQuery,
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join("\n");

  const credentialScope = `${dateStamp}/${req.region}/${req.service}/aws4_request`;
  const canonicalRequestHash = await sha256Hex(canonicalRequest);
  const stringToSign = ["AWS4-HMAC-SHA256", amzDate, credentialScope, canonicalRequestHash].join("\n");

  const kDate = await hmacSha256(`AWS4${creds.secretAccessKey}`, dateStamp);
  const kRegion = await hmacSha256(kDate, req.region);
  const kService = await hmacSha256(kRegion, req.service);
  const kSigning = await hmacSha256(kService, "aws4_request");
  const signature = bytesToHex(await hmacSha256(kSigning, stringToSign));

  const authorization =
    `AWS4-HMAC-SHA256 Credential=${creds.accessKeyId}/${credentialScope}, ` +
    `SignedHeaders=${signedHeaders}, Signature=${signature}`;

  const outHeaders: Record<string, string> = {};
  for (const [k, v] of normalized.entries()) {
    outHeaders[k] = v;
  }
  outHeaders["authorization"] = authorization;

  return {
    authorization,
    amzDate,
    payloadHash,
    signedHeaders,
    canonicalRequest,
    headers: outHeaders,
  };
}
