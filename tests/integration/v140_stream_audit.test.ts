import { describe, expect, test } from "bun:test";
import { createSecretScrubbingTransformStream, GhostBroker } from "@shroudkey/core";

describe("ShroudKey v1.4.0 — Claude Opus Red-Team Regressions on SSE Stream Scrubber (P0-SK-A, P0-SK-B, P1s)", () => {
  test("P0-SK-A & P0-SK-B: scrubs 600-char AWS STS SessionToken streamed 1 char/chunk AND preserves split UTF-16 emoji 😀", async () => {
    const broker = new GhostBroker();
    const enc = new TextEncoder();

    // P0-SK-A: Stream a 600-char AWS STS SessionToken + SecretAccessKey 1 character per chunk!
    const stsSecret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    const stsToken = "F".repeat(600);
    const payload = `{"Credentials":{"SecretAccessKey":"${stsSecret}","SessionToken":"${stsToken}"}}`;

    const charStream = new ReadableStream<Uint8Array>({
      start(c) {
        for (const ch of payload) c.enqueue(enc.encode(ch));
        c.close();
      },
    });
    const out = await new Response(charStream.pipeThrough(createSecretScrubbingTransformStream(broker))).text();
    expect(out).not.toContain(stsSecret);
    expect(out).not.toContain("F".repeat(50));
    expect(out).toContain("[SHROUDKEY_SCRUBBED]");

    // P0-SK-B: Emoji landing directly on emitLen boundary MUST NOT be mangled into U+FFFD!
    const emojiPayload = "a".repeat(24) + "😀" + "b".repeat(48);
    const emojiStream = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(enc.encode(emojiPayload));
        c.close();
      },
    });
    const emojiOut = await new Response(emojiStream.pipeThrough(createSecretScrubbingTransformStream(broker))).text();
    expect(emojiOut).toBe(emojiPayload);
    expect(emojiOut).not.toContain("\uFFFD");
  });
});
