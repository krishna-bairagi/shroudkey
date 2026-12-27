import { describe, expect, test } from "bun:test";
import { createSecretScrubbingTransformStream, createShroudKeyFetch, GhostBroker } from "@shroudkey/core";

describe("ShroudKey v1.3.0 — Cross-Chunk Sliding-Window SSE Secret Scrubber (P1-SK4)", () => {
  test("scrubs a real secret split directly across two SSE stream chunks without buffering the full response", async () => {
    const broker = new GhostBroker();
    const realKey = ["sk", "live", "51SplitChunkStreamSecretXYZ999"].join("_");
    const rec = await broker.registerSecret(
      {
        name: "STRIPE_API_KEY",
        provider: "stripe_live",
        scopes: [
          {
            host: "api.openai.com",
            methods: ["POST"],
            pathPrefixes: ["/v1/chat/completions"],
            headers: ["authorization"],
            allowBodyHydration: false,
          },
        ],
      },
      realKey
    );

    // Split the real secret right across two separate SSE TCP packets!
    const half = Math.floor(realKey.length / 2);
    const enc = new TextEncoder();
    const sseStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(enc.encode(`data: {"delta":"token1 ${realKey.slice(0, half)}`));
        controller.enqueue(enc.encode(`${realKey.slice(half)} token2"}\n\n`));
        controller.enqueue(enc.encode("data: [DONE]\n\n"));
        controller.close();
      },
    });

    const scrubbed: string[] = [];
    const safeFetch = createShroudKeyFetch({
      broker,
      allowHosts: ["api.openai.com"],
      baseFetch: async () =>
        new Response(sseStream, {
          status: 200,
          headers: { "content-type": "text/event-stream; charset=utf-8" },
        }),
    });

    const res = await safeFetch("https://api.openai.com/v1/chat/completions", {
      method: "POST",
      headers: { authorization: `Bearer ${rec.ghostToken}` },
      body: JSON.stringify({ stream: true }),
    });
    expect(res.status).toBe(200);
    const fullText = await res.text();
    expect(fullText).not.toContain(realKey);
    expect(fullText).toContain(rec.ghostToken);
    expect(fullText).toContain("data: [DONE]");

    // Direct TransformStream maxTotalBytes DoS guard test
    const tiny = createSecretScrubbingTransformStream(broker, {
      maxTotalBytes: 16,
      onScrubbed: (names) => scrubbed.push(...names),
    });
    const huge = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(new Uint8Array(64));
        c.close();
      },
    });
    await expect(new Response(huge.pipeThrough(tiny)).text()).rejects.toThrow("STREAM_SIZE_LIMIT");
  });
});
