import { describe, expect, test } from "bun:test";
import {
  GhostBroker,
  createSecretScrubbingTransformStream,
  parseShroudToml,
  scanPayloadForLeaks,
  validateOutboundUrl,
} from "@shroudkey/core";

function mulberry32(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

describe("ShroudKey v1.7.0 — Deterministic Seeded Property-Based Adversarial Fuzz Suite", () => {
  test("URL SSRF guard: 2,500 fuzzed private/metadata/octal/hex/IPv6/userinfo URLs never bypass & never crash", () => {
    const rng = mulberry32(0x5eed1701);
    const badHosts = [
      "127.0.0.1",
      "169.254.169.254",
      "10.0.0.1",
      "172.16.4.9",
      "192.168.1.5",
      "0.0.0.0",
      "0x7f000001",
      "2130706433",
      "0177.0.0.1",
      "[::1]",
      "[::ffff:127.0.0.1]",
      "[::ffff:169.254.169.254]",
      "localhost",
      "metadata.google.internal",
      "127.0.0.1.nip.io",
      "169.254.169.254.sslip.io",
    ];
    const schemes = ["http://", "https://", "file://", "ftp://", "gopher://", "javascript:"];
    for (let i = 0; i < 2500; i++) {
      const scheme = schemes[Math.floor(rng() * schemes.length)]!;
      const host = badHosts[Math.floor(rng() * badHosts.length)]!;
      const port = rng() < 0.3 ? `:${1 + Math.floor(rng() * 65535)}` : "";
      const creds = rng() < 0.2 ? "user:pass@" : "";
      const path = `/p/${Math.floor(rng() * 9999)}?q=${Math.floor(rng() * 9999)}`;
      const candidate = `${scheme}${creds}${host}${port}${path}`;
      const res = validateOutboundUrl(candidate);
      expect(res.ok).toBe(false);
    }
  });

  test("SSE Stream Scrubber: 250 randomized arbitrary chunk-split boundaries (1B..47B) leak 0 secrets & preserve UTF-16 emojis", async () => {
    const rng = mulberry32(0x5eed1702);
    const broker = new GhostBroker();
    const synthSecret = ["sk", "live", "51FuzzStreamKey9876543210abcd"].join("_");
    await broker.registerSecret(
      { name: "STRIPE_FUZZ", provider: "stripe_test", scopes: [{ host: "api.stripe.com", methods: ["POST"], pathPrefixes: ["/v1/"] }] },
      synthSecret
    );
    const stsToken = "FwoGZXIvYXdzEBYaD" + "Z".repeat(260);
    const enc = new TextEncoder();

    for (let run = 0; run < 250; run++) {
      const prefix = "🚀".repeat(1 + Math.floor(rng() * 5)) + "x".repeat(Math.floor(rng() * 31));
      const payload = `data: {"p":"${prefix}","SecretAccessKey":"${stsToken}","k":"${synthSecret}","end":"😀"}\n\n`;
      const bytes = enc.encode(payload);
      const src = new ReadableStream<Uint8Array>({
        start(ctrl) {
          let off = 0;
          while (off < bytes.byteLength) {
            const step = 1 + Math.floor(rng() * 47);
            ctrl.enqueue(bytes.subarray(off, Math.min(bytes.byteLength, off + step)));
            off += step;
          }
          ctrl.close();
        },
      });
      const out = src.pipeThrough(createSecretScrubbingTransformStream(broker));
      const reader = out.getReader();
      const chunks: Uint8Array[] = [];
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        chunks.push(value);
      }
      const total = chunks.reduce((s, c) => s + c.byteLength, 0);
      const merged = new Uint8Array(total);
      let pos = 0;
      for (const c of chunks) {
        merged.set(c, pos);
        pos += c.byteLength;
      }
      const text = new TextDecoder().decode(merged);
      expect(text.includes(synthSecret)).toBe(false);
      expect(text.includes(stsToken)).toBe(false);
      expect(text.includes("🚀")).toBe(true);
      expect(text.includes("😀")).toBe(true);
      expect(text.includes("\uFFFD")).toBe(false);
    }
  });

  test("TOML parser & leak scanner: 1,000 fuzzed malformed inputs never hang (>200ms) or leak raw ghost token", async () => {
    const rng = mulberry32(0x5eed1703);
    const broker = new GhostBroker();
    const tok = await broker.registerSecret(
      { name: "FUZZ_SECRET", provider: "generic", scopes: [{ host: "api.example.com", methods: ["GET"], pathPrefixes: ["/"] }] },
      "fuzz_real_secret_value_999999"
    );
    const recs = broker.listPublicRecords();
    const alphabet = "[]=\"'\n\r\t#.,:;/\\{}()0123456789abcdef_-$@!%";

    const t0 = performance.now();
    for (let i = 0; i < 1000; i++) {
      let s = "";
      const len = 10 + Math.floor(rng() * 140);
      for (let j = 0; j < len; j++) s += alphabet[Math.floor(rng() * alphabet.length)]!;
      try {
        parseShroudToml(s);
      } catch {
        // Expected validation error on malformed TOML
      }
      const withGhost = s + tok.ghostToken + s;
      expect(scanPayloadForLeaks(withGhost, recs, "body").length).toBeGreaterThan(0);
    }
    expect(performance.now() - t0).toBeLessThan(1500);
  });
});
