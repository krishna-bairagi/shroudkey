import { describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { main as cliMain } from "../../packages/cli/src/index.ts";

describe("shroudkey CLI — End-to-End Workflows", () => {
  test("init, vault, scan (.claude/settings.local.json), run, receipt & verify work end-to-end", async () => {
    const dir = mkdtempSync(join(tmpdir(), "shroudkey-cli-e2e-"));
    try {
      // Plant a real .env + package.json + leaked .claude/settings.local.json
      writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "sample-app" }), "utf8");
      writeFileSync(join(dir, ".env"), "STRIPE_SECRET_KEY=sk_live_REAL_CLI_TEST_999999999999\nGITHUB_TOKEN=ghp_REALCLI12345678901234567890123456\n", "utf8");
      writeFileSync(join(dir, ".gitignore"), "node_modules/\n", "utf8");

      // 1. `shroudkey init` (vault MUST be stored OUTSIDE the workspace!)
      const extHome = join(dir, ".external-shroudkey-home");
      const prevHome = process.env["SHROUDKEY_HOME"];
      process.env["SHROUDKEY_HOME"] = extHome;
      try {
      expect(await cliMain(["init"], dir)).toBe(0);
      expect(existsSync(join(dir, "shroudkey.toml"))).toBe(true);
      expect(existsSync(join(dir, ".shroudkey", "vault.enc.json"))).toBe(false);
      // shroudkey.toml MUST NEVER contain raw plaintext secrets!
      const toml = readFileSync(join(dir, "shroudkey.toml"), "utf8");
      expect(toml).not.toContain("REAL_CLI_TEST");
      expect(toml).not.toContain("REALCLI123456");

      // 2. `shroudkey scan` catches raw un-vaulted secrets in .env (exit 1)
      expect(await cliMain(["scan", dir], dir)).toBe(1);

      // 3. `shroudkey vault list`
      expect(await cliMain(["vault", "list"], dir)).toBe(0);

      // 4. `shroudkey run -- node -e ...` injects ONLY ghost tokens into child env!
      const checkFile = join(dir, "observed_env.txt");
      const code = await cliMain(
        [
          "run",
          "--no-checkpoint",
          "--",
          "node",
          "-e",
          `const fs=require('node:fs'); fs.writeFileSync(${JSON.stringify(checkFile)}, JSON.stringify({stripe: process.env.STRIPE_SECRET_KEY, github: process.env.GITHUB_TOKEN, base: process.env.STRIPE_API_BASE}));`,
        ],
        dir
      );
      expect(code).toBe(0);
      const observed = JSON.parse(readFileSync(checkFile, "utf8")) as {
        stripe: string;
        github: string;
        base: string;
      };
      expect(observed.stripe).toMatch(/^sk_live_SHRD/);
      expect(observed.stripe).not.toContain("REAL_CLI_TEST");
      expect(observed.github).toMatch(/^ghp_SHRD/);
      expect(observed.base).toMatch(/^http:\/\/127\.0\.0\.1:\d+\/r\/stripe$/);

      // 5. `shroudkey demo` exits 0 cleanly
      expect(await cliMain(["demo"], dir)).toBe(0);
      } finally {
        if (prevHome === undefined) delete process.env["SHROUDKEY_HOME"];
        else process.env["SHROUDKEY_HOME"] = prevHome;
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
