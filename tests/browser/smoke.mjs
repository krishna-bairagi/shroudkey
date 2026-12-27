import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { createRequire } from "node:module";

const { chromium } = createRequire(import.meta.url)("playwright-core");

const macChrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const executablePath = process.env.CHROME_BIN || (existsSync(macChrome) ? macChrome : undefined);
const browser = await chromium.launch({
  executablePath,
  channel: executablePath ? undefined : "chrome",
});

try {
  const page = await browser.newPage({ viewport: { width: 1360, height: 880 } });
  const errors = [];
  page.on("pageerror", (err) => errors.push(`pageerror: ${err.message}`));
  page.on("console", (msg) => {
    if (msg.type() === "error" || /Content Security Policy/i.test(msg.text())) {
      errors.push(`console(${msg.type()}): ${msg.text()}`);
    }
  });
  page.on("response", (res) => {
    if (res.status() >= 400) errors.push(`HTTP ${res.status()}: ${res.url()}`);
  });
  page.setDefaultTimeout(8000);

  await page.goto(process.env.PLAYGROUND, { waitUntil: "networkidle" });
  await page.locator("#engine").filter({ hasText: /@shroudkey\/core|ready|live|online/i }).waitFor();

  // Exercise Dual-Lattice Trifecta (v0.3) scenario in real Chrome
  const latticeBtn = page.locator("#choices button", { hasText: /Dual-Lattice/i });
  await latticeBtn.click();
  await page.getByText(/Lethal Trifecta|DUAL_LATTICE/i).first().waitFor({ state: "visible" });

  // Exercise MCP rug pull scenario + v0.6 Structural-Semantic pinning
  const mcpBtn = page.locator("#choices button", { hasText: /MCP rug pull/i });
  await mcpBtn.click();
  await page.locator("#run").click();
  await page.getByText(/HIGH_RISK_RUGPULL|Quarantined/i).first().waitFor({ state: "visible" });
  await page.locator("#mcp-preset-cosmetic").click();
  await page.getByText(/BENIGN_COSMETIC/i).first().waitFor({ state: "visible" });
  await page.locator("#mcp-preset-rugpull").click();
  await page.getByText(/Quarantined/i).first().waitFor({ state: "visible" });

  // Exercise Receipt tampering lab (real Web Crypto Ed25519 in browser)
  const edBtn = page.locator("#choices button", { hasText: /Receipt tampering/i });
  await edBtn.click();
  await page.locator("#run").click();
  await page.getByText(/Ed25519|signature|verified/i).first().waitFor({ state: "visible" });

  // Exercise v0.5 OTLP & Signed Webhook Alert exporter + v0.7 MCP Config Auditor
  await page.locator("#otlp-export").click();
  await page.getByText(/OTLP_AND_HMAC_VERIFIED/i).first().waitFor({ state: "visible" });
  await page.locator("#mcp-cfg-audit").click();
  await page.getByText(/MCP_CONFIG_BLOCKED/i).first().waitFor({ state: "visible" });

  // Mobile layout check
  await page.setViewportSize({ width: 390, height: 844 });
  assert.deepEqual(errors, [], `Browser errors detected: ${errors.join("; ")}`);
  console.log("ShroudKey playground Chrome E2E passed (0 errors, 0 CSP violations, 0 HTTP 4xx/5xx).");
} finally {
  await browser.close();
}
