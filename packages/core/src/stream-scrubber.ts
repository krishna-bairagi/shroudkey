/**
 * ShroudKey v1.3.0 — Cross-Chunk Sliding-Window SSE / Streaming Secret Scrubber (`createSecretScrubbingTransformStream`).
 *
 * Solves P1-SK4 from the Claude Opus audit:
 *   - Scrubs real secrets & temporary AWS STS credentials from `text/event-stream` (OpenAI / Anthropic SSE)
 *     and chunked HTTP responses WITHOUT buffering the whole stream in memory!
 *   - Retains a deterministic carry-over tail of `carryChars` characters across chunk boundaries so a secret
 *     split arbitrarily across two TCP/SSE packets (`"sk_live_abc"` + `"def123..."`) is STILL caught and
 *     replaced cleanly with its ghost token!
 *   - Enforces a configurable `maxTotalBytes` DoS ceiling (default 64 MiB) so infinite hostile streams
 *     cannot exhaust memory.
 */

import type { GhostBroker } from "./ghost.ts";

export interface StreamScrubOptions {
  /** Maximum total bytes allowed through the stream before aborting (default: 64 MiB). */
  maxTotalBytes?: number;
  /** Optional callback invoked whenever one or more secrets are scrubbed from a stream chunk. */
  onScrubbed?: (secretNames: string[]) => void;
}

/**
 * Computes the minimum safe carry-over tail length so no registered secret (raw, URL-encoded,
 * Base64-encoded, or AWS STS token) can escape detection across arbitrary chunk boundaries.
 */
function computeCarryLength(broker: GhostBroker): number {
  let maxLen = 48; // Covers AWS STS ASIA... (20) and XML/JSON STS key prefixes
  for (const entry of broker.listAllEntries()) {
    const rawLen = entry.realValue.length;
    const urlLen = encodeURIComponent(entry.realValue).length;
    const b64Len = Math.ceil(rawLen / 3) * 4;
    maxLen = Math.max(maxLen, rawLen, urlLen, b64Len);
  }
  return Math.min(Math.max(maxLen - 1, 32), 4096);
}

/**
 * Creates a Web Standard `TransformStream<Uint8Array, Uint8Array>` that scrubs reflected
 * secrets in real time across arbitrary chunk boundaries while preserving SSE token streaming.
 */
export function createSecretScrubbingTransformStream(
  broker: GhostBroker,
  opts: StreamScrubOptions = {}
): TransformStream<Uint8Array, Uint8Array> {
  const maxTotalBytes =
    typeof opts.maxTotalBytes === "number" && Number.isFinite(opts.maxTotalBytes) && opts.maxTotalBytes > 0
      ? opts.maxTotalBytes
      : 64 * 1024 * 1024;
  const carryChars = computeCarryLength(broker);
  const decoder = new TextDecoder("utf-8", { fatal: false });
  const encoder = new TextEncoder();

  let carry = "";
  let totalBytes = 0;

  return new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      totalBytes += chunk.byteLength;
      if (totalBytes > maxTotalBytes) {
        controller.error(
          new Error(`[ShroudKey:STREAM_SIZE_LIMIT] Streaming response exceeded maxTotalBytes (${maxTotalBytes}).`)
        );
        return;
      }

      const decoded = decoder.decode(chunk, { stream: true });
      const combined = carry + decoded;

      // Scrub the combined buffer first so secrets spanning the carry boundary are caught immediately!
      const res = broker.scrubResponseString(combined);
      if (res.scrubbedSecrets.length > 0) {
        opts.onScrubbed?.(res.scrubbedSecrets);
      }

      if (res.scrubbed.length <= carryChars) {
        carry = res.scrubbed;
        return;
      }

      const emitLen = res.scrubbed.length - carryChars;
      const toEmit = res.scrubbed.slice(0, emitLen);
      carry = res.scrubbed.slice(emitLen);
      if (toEmit.length > 0) {
        controller.enqueue(encoder.encode(toEmit));
      }
    },
    flush(controller) {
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
