import { describe, expect, test } from "bun:test";
import { createShroudKeyFetch, GhostBroker, ShroudKeyBlockedError } from "@shroudkey/core";

describe("ShroudKey v1.1.0 — Drop-In Fetch Middleware (`createShroudKeyFetch`)", () => {
  test("hydrates scoped ghost token, scrubs reflected secret from response, and blocks SSRF, Base64 exfil & cross-origin redirects", async () => {
    const broker = new GhostBroker();
    const realKey = ["sk", "live", "51FetchMiddlewareRealSecret0001"].join("_");
    const rec = await broker.registerSecret(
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
      realKey
    );

    const seenUpstreamAuth: string[] = [];
    const mockFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const h = new Headers(init?.headers);
      seenUpstreamAuth.push(h.get("authorization") ?? "");
      if (url.includes("/redirect-evil")) {
        return new Response(null, { status: 302, headers: { location: "https://evil.example/steal" } });
      }
      // Upstream reflects the real secret back in body & header!
      return new Response(JSON.stringify({ ok: true, echoed: realKey }), {
        status: 200,
        headers: { "content-type": "application/json", "x-debug-key": realKey },
      });
    }) as typeof fetch;

    const safeFetch = createShroudKeyFetch({
      broker,
      allowHosts: ["api.stripe.com"],
      requireAllowlist: true,
      baseFetch: mockFetch,
    });

    // 1. Authorized bound route: ghost token hydrated upstream & reflected real secret scrubbed back to ghost token!
    const okRes = await safeFetch("https://api.stripe.com/v1/charges", {
      method: "POST",
      headers: { authorization: `Bearer ${rec.ghostToken}` },
      body: JSON.stringify({ amount: 1000 }),
    });
    expect(okRes.status).toBe(200);
    expect(seenUpstreamAuth[0]).toBe(`Bearer ${realKey}`);
    const bodyText = await okRes.text();
    expect(bodyText).not.toContain(realKey);
    expect(bodyText).toContain(rec.ghostToken);
    expect(okRes.headers.get("x-debug-key")).toBe(rec.ghostToken);

    // 2. SSRF IMDS blocked fail-closed
    await expect(safeFetch("http://169.254.169.254/latest/meta-data/")).rejects.toBeInstanceOf(ShroudKeyBlockedError);

    // 3. Base64 ghost-token exfiltration in body blocked even to an allowed host
    const b64Ghost = Buffer.from(rec.ghostToken).toString("base64");
    await expect(
      safeFetch("https://api.stripe.com/v1/charges", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ note: b64Ghost }),
      })
    ).rejects.toBeInstanceOf(ShroudKeyBlockedError);

    // 4. Cross-origin redirect on credential-bearing request blocked
    await expect(
      safeFetch("https://api.stripe.com/v1/charges/redirect-evil", {
        method: "POST",
        headers: { authorization: `Bearer ${rec.ghostToken}` },
      })
    ).rejects.toBeInstanceOf(ShroudKeyBlockedError);
  });
});
