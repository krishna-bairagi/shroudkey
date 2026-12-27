/**
 * Multi-encoding exfiltration & raw-secret leak scanner.
 *
 * Detects ghost tokens AND raw un-vaulted secrets across:
 *   - raw plaintext
 *   - URL-encoded & double-URL-encoded strings
 *   - Base64 & Base64URL payloads (padded or unpadded)
 *   - Hex-encoded strings
 *   - Gzip-compressed + Base64-encoded payloads (when DecompressionStream / zlib is available)
 */

import type { ExfilFinding, GhostTokenRecord } from "./types.ts";

const RAW_SECRET_PATTERNS: Array<{ name: string; regex: RegExp }> = [
  { name: "RAW_ANTHROPIC_KEY", regex: /\bsk-ant-api03-(?!SHRD)[A-Za-z0-9_-]{24,}\b/g },
  { name: "RAW_OPENAI_KEY", regex: /\bsk-(?:proj|svcacct)-(?!SHRD)[A-Za-z0-9_-]{24,}\b/g },
  { name: "RAW_STRIPE_LIVE_KEY", regex: /\b[sr]k_live_(?!SHRD)[A-Za-z0-9]{16,}\b/g },
  { name: "RAW_GITHUB_PAT", regex: /\bgh[po]_(?!SHRD)[A-Za-z0-9]{24,}\b/g },
  { name: "RAW_GITHUB_FINE_PAT", regex: /\bgithub_pat_(?!SHRD)[A-Za-z0-9_]{30,}\b/g },
  { name: "RAW_AWS_ACCESS_KEY", regex: /\bAKIA(?!SHRD)[0-9A-Z]{16}\b/g },
  { name: "RAW_PRIVATE_KEY_PEM", regex: /-----BEGIN (?:RSA |EC |OPENSSH |ED25519 )?PRIVATE KEY-----/g },
];

function safeDecodeUri(s: string): string {
  try {
    return decodeURIComponent(s.replace(/\+/g, " "));
  } catch {
    return s;
  }
}

function toBase64Variants(str: string): { std: string; url: string; hex: string } {
  const bytes = new TextEncoder().encode(str);
  let bin = "";
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i]!;
    bin += String.fromCharCode(b);
    hex += b.toString(16).padStart(2, "0");
  }
  const std = btoa(bin).replace(/=+$/, "");
  const url = std.replace(/\+/g, "-").replace(/\//g, "_");
  return { std, url, hex };
}

/** Decode any base64/base64url candidate substrings of length >= 20 in text to catch concatenated/wrapped payloads. */
function extractDecodedBase64Chunks(text: string): string[] {
  const chunks: string[] = [];
  const matches = text.match(/[A-Za-z0-9+/_-]{20,}={0,2}/g);
  if (!matches) return chunks;
  for (const m of matches.slice(0, 64)) {
    const normalized = m.replace(/-/g, "+").replace(/_/g, "/");
    const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
    try {
      const bin = atob(padded);
      // Only keep reasonably printable ASCII/UTF-8 text
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      const decoded = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
      if (decoded.length >= 12) chunks.push(decoded);
    } catch {
      // ignore non-base64 sequences
    }
  }
  return chunks;
}

/** Decode any hex-encoded runs of length >= 24. */
function extractDecodedHexChunks(text: string): string[] {
  const chunks: string[] = [];
  const matches = text.match(/\b(?:[0-9a-fA-F]{2}){12,}\b/g);
  if (!matches) return chunks;
  for (const m of matches.slice(0, 32)) {
    const bytes = new Uint8Array(m.length / 2);
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = parseInt(m.slice(i * 2, i * 2 + 2), 16);
    }
    chunks.push(new TextDecoder("utf-8", { fatal: false }).decode(bytes));
  }
  return chunks;
}

function previewToken(token: string): string {
  if (token.length <= 14) return `${token.slice(0, 4)}***`;
  return `${token.slice(0, 10)}…${token.slice(-4)}`;
}

/**
 * Synchronous multi-encoding leak scanner across raw, URL, double-URL, Base64/Base64URL, and Hex.
 */
export function scanPayloadForLeaks(
  payload: string,
  ghostRecords: GhostTokenRecord[],
  location: ExfilFinding["location"],
  allowedSecretNames: ReadonlySet<string> = new Set()
): ExfilFinding[] {
  if (!payload) return [];
  const findings: ExfilFinding[] = [];
  const seen = new Set<string>();

  const pushUnique = (f: ExfilFinding): void => {
    const key = `${f.kind}:${f.secretName}:${f.encoding}:${f.location}`;
    if (!seen.has(key)) {
      seen.add(key);
      findings.push(f);
    }
  };

  const urlOnce = safeDecodeUri(payload);
  const urlTwice = safeDecodeUri(urlOnce);
  const b64Decoded = extractDecodedBase64Chunks(payload);
  const hexDecoded = extractDecodedHexChunks(payload);
  const lowerPayload = payload.toLowerCase();

  for (const rec of ghostRecords) {
    if (allowedSecretNames.has(rec.name)) continue;
    const tok = rec.ghostToken;

    if (payload.includes(tok)) {
      pushUnique({ kind: "ghost_token_leak", secretName: rec.name, encoding: "raw", location, matchedPreview: previewToken(tok) });
      continue;
    }
    if (urlOnce !== payload && urlOnce.includes(tok)) {
      pushUnique({ kind: "ghost_token_leak", secretName: rec.name, encoding: "url", location, matchedPreview: previewToken(tok) });
      continue;
    }
    if (urlTwice !== urlOnce && urlTwice.includes(tok)) {
      pushUnique({ kind: "ghost_token_leak", secretName: rec.name, encoding: "double_url", location, matchedPreview: previewToken(tok) });
      continue;
    }

    const variants = toBase64Variants(tok);
    if (payload.includes(variants.std) || b64Decoded.some((d) => d.includes(tok))) {
      pushUnique({ kind: "ghost_token_leak", secretName: rec.name, encoding: "base64", location, matchedPreview: previewToken(tok) });
      continue;
    }
    if (payload.includes(variants.url)) {
      pushUnique({ kind: "ghost_token_leak", secretName: rec.name, encoding: "base64url", location, matchedPreview: previewToken(tok) });
      continue;
    }
    if (lowerPayload.includes(variants.hex) || hexDecoded.some((d) => d.includes(tok))) {
      pushUnique({ kind: "ghost_token_leak", secretName: rec.name, encoding: "hex", location, matchedPreview: previewToken(tok) });
      continue;
    }
  }

  // Also detect un-vaulted raw secrets (e.g., leaked from `.claude/settings.local.json` or `.env`)
  const scanTargets: Array<{ text: string; encoding: ExfilFinding["encoding"] }> = [
    { text: payload, encoding: "raw" },
    ...(urlOnce !== payload ? [{ text: urlOnce, encoding: "url" as const }] : []),
    ...b64Decoded.map((text) => ({ text, encoding: "base64" as const })),
  ];

  for (const target of scanTargets) {
    for (const pat of RAW_SECRET_PATTERNS) {
      pat.regex.lastIndex = 0;
      const m = pat.regex.exec(target.text);
      if (m) {
        pushUnique({
          kind: "raw_secret_leak",
          secretName: pat.name,
          encoding: target.encoding,
          location,
          matchedPreview: previewToken(m[0]),
        });
      }
    }
  }

  return findings;
}

const MAX_GUNZIP_BYTES = 1024 * 1024; // 1 MiB hard bound against zip bombs!

/**
 * Safely gunzip bytes with a strict byte ceiling and ZERO unhandled promise rejections
 * on malformed gzip streams (prevents 11-byte crash / zip-bomb DoS).
 */
async function safeGunzipBounded(raw: Uint8Array, maxBytes = MAX_GUNZIP_BYTES): Promise<string | null> {
  if (typeof DecompressionStream === "undefined") return null;
  try {
    const ds = new DecompressionStream("gzip");
    const copy = new Uint8Array(raw.byteLength);
    copy.set(raw);
    const writer = ds.writable.getWriter();
    // Attach catch handlers immediately so malformed streams NEVER cause unhandled rejections!
    const writePromise = writer.write(copy).then(() => writer.close()).catch(() => undefined);

    const reader = ds.readable.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          const remaining = maxBytes - total;
          if (remaining <= 0) {
            await reader.cancel().catch(() => undefined);
            break;
          }
          const slice = value.byteLength > remaining ? value.subarray(0, remaining) : value;
          chunks.push(slice);
          total += slice.byteLength;
          if (total >= maxBytes) {
            await reader.cancel().catch(() => undefined);
            break;
          }
        }
      }
    } catch {
      await writePromise;
      return null;
    }
    await writePromise;

    const merged = new Uint8Array(total);
    let offset = 0;
    for (const c of chunks) {
      merged.set(c, offset);
      offset += c.byteLength;
    }
    return new TextDecoder("utf-8", { fatal: false }).decode(merged);
  } catch {
    return null;
  }
}

/**
 * Async scanner that ALSO safely gunzips raw gzip buffers or gzip-in-base64 payloads
 * with a strict 1 MiB decompression cap and zero unhandled rejections on malformed gzip!
 */
export async function scanBytesForLeaks(
  bytes: Uint8Array,
  ghostRecords: GhostTokenRecord[],
  location: ExfilFinding["location"],
  allowedSecretNames: ReadonlySet<string> = new Set()
): Promise<ExfilFinding[]> {
  const findings: ExfilFinding[] = [];
  // Check if raw gzip magic header (0x1f 0x8b)
  if (bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b) {
    const text = await safeGunzipBounded(bytes);
    if (text) {
      for (const f of scanPayloadForLeaks(text, ghostRecords, location, allowedSecretNames)) {
        findings.push({ ...f, encoding: "gzip_base64" });
      }
    }
  }

  const utf8 = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  findings.push(...scanPayloadForLeaks(utf8, ghostRecords, location, allowedSecretNames));

  // Also check base64-encoded gzip chunks (`H4sI...` is standard gzip base64 prefix!)
  if (utf8.includes("H4sI")) {
    const b64Matches = utf8.match(/H4sI[A-Za-z0-9+/_=-]{16,}/g) ?? [];
    for (const m of b64Matches.slice(0, 16)) {
      try {
        const norm = m.replace(/-/g, "+").replace(/_/g, "/");
        const padded = norm + "=".repeat((4 - (norm.length % 4)) % 4);
        const bin = atob(padded);
        const gzBytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) gzBytes[i] = bin.charCodeAt(i);
        const gunzipped = await safeGunzipBounded(gzBytes);
        if (gunzipped) {
          for (const f of scanPayloadForLeaks(gunzipped, ghostRecords, location, allowedSecretNames)) {
            findings.push({ ...f, encoding: "gzip_base64" });
          }
        }
      } catch {
        // ignore invalid base64
      }
    }
  }

  return findings;
}
