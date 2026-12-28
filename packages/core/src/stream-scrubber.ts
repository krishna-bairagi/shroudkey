/**
 * ShroudKey v1.4.0 — Red-Team Hardened Cross-Chunk Sliding-Window SSE / Streaming Secret Scrubber.
 *
 * Hardened against ALL Claude Opus v1.3.0 audit findings (P0-SK-A, P0-SK-B, P1-SK1..SK4):
 *   - P0-SK-A: Holds back emit boundary before any unterminated AWS STS opener (`"SecretAccessKey":"...`,
 *     `"SessionToken":"...`, `<SecretAccessKey>...`, `<SessionToken>...`) up to 16 KiB hard cap
 *     (fail-closed scrub + drop on overflow) so char-by-char SSE streams NEVER leak STS tokens!
 *   - P0-SK-B: Never splits UTF-16 surrogate pairs at `emitLen` (preserving astral emojis like `😀`)!
 *   - P1-SK1..SK3: Recomputes dynamic carry length per transform using true UTF-8 byte lengths & 16 KiB cap.
 */

import type { GhostBroker } from "./ghost.ts";

export interface StreamScrubOptions {
  /** Maximum total bytes allowed through the stream before aborting (default: 64 MiB). */
  maxTotalBytes?: number;
  /** Hard cap on unterminated STS opener holdback buffer (default: 16 KiB). */
  maxStsHoldbackChars?: number;
  /** Optional callback invoked whenever one or more secrets are scrubbed from a stream chunk. */
  onScrubbed?: (secretNames: string[]) => void;
}

const MAX_CARRY_CAP = 16_384;
const UNTERMINATED_STS_PATTERNS: ReadonlyArray<{ re: RegExp; closeChar: string; tag: string }> = [
  { re: /"(?:SecretAccessKey|SessionToken)"\s*:\s*"[^"]*$/, closeChar: '"', tag: "AWS_STS_JSON" },
  { re: /<(?:SecretAccessKey|SessionToken)>[^<]*$/i, closeChar: "<", tag: "AWS_STS_XML" },
];

const encoderShared = new TextEncoder();

function computeCarryLength(broker: GhostBroker): number {
  let maxLen = 64;
  for (const entry of broker.listAllEntries()) {
    const rawUtf8Len = encoderShared.encode(entry.realValue).length;
    const urlLen = encodeURIComponent(entry.realValue).length;
    const b64Len = Math.ceil(rawUtf8Len / 3) * 4;
    maxLen = Math.max(maxLen, entry.realValue.length, urlLen, b64Len);
  }
  return Math.min(Math.max(maxLen - 1, 48), MAX_CARRY_CAP);
}

function findUnterminatedStsOpener(text: string): { index: number; closeChar: string; tag: string } | null {
  let earliest: { index: number; closeChar: string; tag: string } | null = null;
  for (const pat of UNTERMINATED_STS_PATTERNS) {
    const m = pat.re.exec(text);
    if (m && (earliest === null || m.index < earliest.index)) {
      earliest = { index: m.index, closeChar: pat.closeChar, tag: pat.tag };
    }
  }
  return earliest;
}

export function createSecretScrubbingTransformStream(
  broker: GhostBroker,
  opts: StreamScrubOptions = {}
): TransformStream<Uint8Array, Uint8Array> {
  const maxTotalBytes =
    typeof opts.maxTotalBytes === "number" && Number.isFinite(opts.maxTotalBytes) && opts.maxTotalBytes > 0
      ? opts.maxTotalBytes
      : 64 * 1024 * 1024;
  const maxStsHoldbackChars =
    typeof opts.maxStsHoldbackChars === "number" &&
    Number.isFinite(opts.maxStsHoldbackChars) &&
    opts.maxStsHoldbackChars >= 256
      ? opts.maxStsHoldbackChars
      : 16_384;

  const decoder = new TextDecoder("utf-8", { fatal: false });
  const encoder = new TextEncoder();

  let carry = "";
  let totalBytes = 0;
  let droppingUntilChar: string | null = null;

  return new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      totalBytes += chunk.byteLength;
      if (totalBytes > maxTotalBytes) {
        controller.error(
          new Error(`[ShroudKey:STREAM_SIZE_LIMIT] Streaming response exceeded maxTotalBytes (${maxTotalBytes}).`)
        );
        return;
      }

      let decoded = decoder.decode(chunk, { stream: true });

      // If an oversized STS value hit the 16 KiB holdback cap, drop bytes fail-closed until its closing delimiter
      if (droppingUntilChar !== null) {
        const closeIdx = decoded.indexOf(droppingUntilChar);
        if (closeIdx === -1) return;
        decoded = decoded.slice(closeIdx);
        droppingUntilChar = null;
      }

      const combined = carry + decoded;
      const carryChars = computeCarryLength(broker);
      const res = broker.scrubResponseString(combined);
      if (res.scrubbedSecrets.length > 0) {
        opts.onScrubbed?.(res.scrubbedSecrets);
      }

      const text = res.scrubbed;
      let emitLen = Math.max(0, text.length - carryChars);

      // P0-SK-A: Hold back before any unterminated AWS STS opener so full SecretAccessKey / SessionToken is scrubbed!
      const opener = findUnterminatedStsOpener(text);
      if (opener !== null) {
        const heldLen = text.length - opener.index;
        if (heldLen > maxStsHoldbackChars) {
          // Fail-closed overflow: emit prefix + opener + [SHROUDKEY_SCRUBBED] and drop remaining value until delimiter
          const valueStart =
            opener.closeChar === '"'
              ? text.indexOf('"', text.indexOf(":", opener.index)) + 1
              : text.indexOf(">", opener.index) + 1;
          const safeOut = text.slice(0, valueStart) + "[SHROUDKEY_SCRUBBED]";
          opts.onScrubbed?.([opener.tag]);
          if (safeOut.length > 0) controller.enqueue(encoder.encode(safeOut));
          carry = "";
          droppingUntilChar = opener.closeChar;
          return;
        }
        emitLen = Math.min(emitLen, opener.index);
      }

      // P0-SK-B: NEVER split a UTF-16 high surrogate (0xD800..0xDBFF) from its trailing low surrogate!
      if (emitLen > 0 && (text.charCodeAt(emitLen - 1) & 0xfc00) === 0xd800) {
        emitLen -= 1;
      }

      if (emitLen > 0) {
        controller.enqueue(encoder.encode(text.slice(0, emitLen)));
        carry = text.slice(emitLen);
      } else {
        carry = text;
      }
    },
    flush(controller) {
      if (droppingUntilChar !== null) {
        droppingUntilChar = null;
        carry = "";
        return;
      }
      const tail = carry + decoder.decode();
      if (tail.length > 0) {
        const res = broker.scrubResponseString(tail);
        if (res.scrubbedSecrets.length > 0) {
          opts.onScrubbed?.(res.scrubbedSecrets);
        }
        controller.enqueue(encoder.encode(res.scrubbed));
      }
      carry = "";
    },
  });
}
