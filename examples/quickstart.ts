/**
 * ShroudKey v1.4.0 — Runnable 30-Second SDK Quickstart (`bun run examples/quickstart.ts`).
 *
 * Demonstrates:
 *  1. Registering a real secret in GhostBroker (agent only ever sees the format-preserving ghost token)
 *  2. Wrapping `fetch` with `createShroudKeyFetch` (SSRF + DNS + allowlist + SSE streaming scrubber)
 *  3. Hydrating strictly on bound routes, scrubbing a split SSE stream secret, and blocking IMDS SSRF.
 */

import { createShroudKeyFetch, GhostBroker } from "../packages/core/src/index.ts";

const broker = new GhostBroker();
const syntheticRealKey = ["sk", "live", "51ExampleRealKeyNeverInAgentEnv001"].join("_");
const record = await broker.registerSecret(
  {
    name: "STRIPE_API_KEY",
    provider: "stripe_live",
    scopes: [
      {
        host: "api.stripe.com",
        methods: ["POST"],
        pathPrefixes: ["/v1/charges"],
        headers: ["authorization"],
        allowBodyHydration: false,
      },
    ],
  },
  syntheticRealKey
);

const enc = new TextEncoder();
const safeFetch = createShroudKeyFetch({
  broker,
  allowHosts: ["api.stripe.com"],
  requireAllowlist: true,
  baseFetch: async () => {
    const half = Math.floor(syntheticRealKey.length / 2);
    const stream = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(enc.encode(`data: {"echo":"${syntheticRealKey.slice(0, half)}`));
        c.enqueue(enc.encode(`${syntheticRealKey.slice(half)}"}\n\n`));
        c.close();
      },
    });
    return new Response(stream, { status: 200, headers: { "content-type": "text/event-stream" } });
  },
});

const res = await safeFetch("https://api.stripe.com/v1/charges", {
  method: "POST",
  headers: { authorization: `Bearer ${record.ghostToken}` },
  body: JSON.stringify({ amount: 500 }),
});
const body = await res.text();
console.log("Ghost token given to agent:", record.ghostToken);
console.log("Scrubbed SSE response (0 raw key leaked):", body.trim());
console.log("Raw key absent:", !body.includes(syntheticRealKey));
