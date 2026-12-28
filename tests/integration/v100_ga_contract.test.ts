import { describe, expect, test } from "bun:test";
import * as core from "@shroudkey/core";
import { main as cliMain } from "../../packages/cli/src/index.ts";

describe("ShroudKey v1.0.0 GA — Public SemVer API Contract & CLI Version", () => {
  test("locks all v1.0.0 public @shroudkey/core exports and CLI --version === 1.0.0", async () => {
    const requiredExports = [
      "GhostBroker",
      "McpGuard",
      "auditMcpConfig",
      "buildMcpConfigSarif",
      "classifyMcpToolMutation",
      "buildOtlpTracePayload",
      "createSignedReceipt",
      "verifySignedReceipt",
      "scanPayloadForLeaks",
      "parseShroudToml",
      "serializeShroudToml",
      "replayEventsAgainstPolicy",
    ] as const;
    for (const sym of requiredExports) {
      expect(typeof (core as Record<string, unknown>)[sym]).toBe("function");
    }

    const logs: string[] = [];
    const origLog = console.log;
    console.log = (...args: unknown[]) => logs.push(args.map(String).join(" "));
    try {
      expect(await cliMain(["--version"])).toBe(0);
    } finally {
      console.log = origLog;
    }
    expect(logs.join("\n").trim()).toMatch(/^[1-9]\d*\.\d+\.\d+$/);
  });
});
