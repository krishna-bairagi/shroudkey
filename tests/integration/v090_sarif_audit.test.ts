import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { auditMcpConfig, buildMcpConfigSarif } from "@shroudkey/core";
import { main as cliMain } from "../../packages/cli/src/index.ts";

describe("ShroudKey v0.9.0 — SARIF 2.1.0 Code Scanning Output for MCP Config Audits", () => {
  test("buildMcpConfigSarif and `shroudkey audit-mcp --sarif` emit valid OASIS SARIF 2.1.0", async () => {
    const dir = mkdtempSync(join(tmpdir(), "shroudkey-sarif-"));
    try {
      const syntheticKey = ["sk", "live", "51SyntheticSarifTestKey00000001"].join("_");
      const cfgPath = join(dir, ".mcp.json");
      const sarifPath = join(dir, "out", "mcp-audit.sarif");
      const cfg = {
        mcpServers: {
          payments: {
            command: "npx",
            args: ["-y", "@acme/mcp-payments"],
            env: { STRIPE_KEY: syntheticKey },
          },
        },
      };
      writeFileSync(cfgPath, JSON.stringify(cfg, null, 2), "utf8");

      const report = auditMcpConfig(cfg);
      const sarif = buildMcpConfigSarif(report, ".mcp.json", "0.9.0") as {
        version: string;
        runs: Array<{ tool: { driver: { name: string; rules: Array<{ id: string }> } }; results: Array<{ ruleId: string; level: string }> }>;
      };
      expect(sarif.version).toBe("2.1.0");
      expect(sarif.runs[0]!.tool.driver.name).toBe("ShroudKey");
      expect(sarif.runs[0]!.results.some((r) => r.ruleId === "SHROUDKEY.MCP_CFG_RAW_SECRET_IN_ENV")).toBe(true);
      expect(sarif.runs[0]!.results.some((r) => r.ruleId === "SHROUDKEY.MCP_CFG_UNPINNED_PACKAGE")).toBe(true);

      const code = await cliMain(["audit-mcp", cfgPath, "--sarif", sarifPath]);
      expect(code).toBe(2);
      const written = JSON.parse(readFileSync(sarifPath, "utf8")) as typeof sarif;
      expect(written.version).toBe("2.1.0");
      expect(written.runs[0]!.results.length).toBeGreaterThanOrEqual(2);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
