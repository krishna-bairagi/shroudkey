/**
 * Coding Agent Hook Installer & PreToolUse Secret/Bypass Firewall (`shroudkey hook`).
 *
 * Supports:
 *   - Claude Code: merges a non-destructive `PreToolUse` hook into `.claude/settings.json`
 *   - Codex CLI:   generates an executable `.shroudkey/codex-wrapper.sh`
 *   - OpenCode:    generates `.opencode/shroudkey-hook.json`
 *   - `shroudkey hook check --stdin`: deterministic PreToolUse policy check (exit 2 blocks tool!)
 */

import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { scanPayloadForLeaks, type GhostTokenRecord } from "@shroudkey/core";

export type HookTarget = "claude" | "codex" | "opencode";

export interface PreToolUsePayload {
  tool_name?: string;
  tool_input?: Record<string, unknown>;
}

export interface HookCheckDecision {
  decision: "allow" | "block";
  reason?: string;
  ruleId?: string;
  enforced_by: "shroudkey";
}

const DANGEROUS_BASH_PATTERNS: Array<{ id: string; re: RegExp; reason: string }> = [
  {
    id: "hook.proxy_bypass",
    re: /(?:--noproxy\b|--proxy\s+["']?["']|unset\s+(?:HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|http_proxy|https_proxy)|\b(?:HTTPS?|ALL|NO)_PROXY=|\benv\s+-u\s+(?:HTTPS?|ALL|NO)_PROXY|\/dev\/tcp\/|\/dev\/udp\/|\bnc\s+-[a-z]*\s|\bncat\b)/i,
    reason: "Blocked attempt to bypass ShroudKey egress proxy or open raw socket",
  },
  {
    id: "hook.credential_file_read",
    re: /(?:^|[\s"'`;&|(/])(?:(?:~|\$\{?HOME\}?|\/[^\s"'`;&|)]*)\/\.(?:ssh|aws|gnupg|shroudkey)\/|\.master\.key\b|vault\.enc\.json\b|\.env(?:\.[a-z0-9_-]+)?(?=$|[\s"'`;&|)]))/i,
    reason: "Blocked direct read/access to protected credential or ShroudKey vault file",
  },
  {
    id: "hook.env_exfil_pipe",
    re: /\b(?:printenv|env)\b[^|\n]*\|\s*(?:curl|wget|nc|base64|python|node)\b/i,
    reason: "Blocked piping environment variables into network or encoding command",
  },
  {
    id: "hook.policy_tamper",
    re: /(?:>|tee\s+|sed\s+-i|cp\s+|mv\s+|rm\s+|git\s+checkout)[^\n]*(?:\bshroudkey\.toml\b|\.claude\/settings(?:\.local)?\.json|\.opencode\/|\.shroudkey\/)/i,
    reason: "Blocked modifying ShroudKey policy or agent hook configuration from inside a tool call",
  },
];

const PROTECTED_FILE_RE =
  /(?:^|\/)(?:\.env(?:\.[^/]+)?|\.master\.key|vault\.enc\.json|id_rsa|id_ed25519|credentials|hosts\.yml)$|\/(?:\.ssh|\.aws|\.gnupg|\.shroudkey)\//i;

const PROTECTED_WRITE_CONFIG_RE =
  /(?:^|\/)(?:shroudkey\.toml|\.claude\/settings(?:\.local)?\.json|\.opencode\/|\.shroudkey\/)/i;

/**
 * Deterministically evaluate a Claude Code / agent `PreToolUse` JSON payload.
 */
export function evaluatePreToolUseHook(
  payload: PreToolUsePayload,
  ghostRecords: GhostTokenRecord[] = []
): HookCheckDecision {
  const toolName = String(payload.tool_name ?? "").trim();
  const toolInput = payload.tool_input ?? {};
  const serializedInput = JSON.stringify(toolInput);

  // 1. Scan all tool inputs for raw secrets or ghost-token exfiltration across 6 encodings
  const leaks = scanPayloadForLeaks(serializedInput, ghostRecords, "mcp_arg");
  if (leaks.length > 0) {
    const first = leaks[0]!;
    return {
      decision: "block",
      ruleId: "hook.secret_leak",
      reason: `Blocked ${toolName || "tool"} call containing ${first.secretName} (${first.encoding})`,
      enforced_by: "shroudkey",
    };
  }

  // 2. Inspect file/search-targeting tools (Read / Grep / Glob / Edit / Write / MultiEdit / NotebookEdit)
  const filePath = String(toolInput["file_path"] ?? toolInput["path"] ?? toolInput["notebook_path"] ?? "");
  if (filePath) {
    if (PROTECTED_FILE_RE.test(filePath)) {
      return {
        decision: "block",
        ruleId: "hook.protected_file",
        reason: `Blocked ${toolName || "file"} access to protected secret/vault path: ${filePath}`,
        enforced_by: "shroudkey",
      };
    }
    if (
      ["Write", "Edit", "MultiEdit", "NotebookEdit"].includes(toolName) &&
      PROTECTED_WRITE_CONFIG_RE.test(filePath)
    ) {
      return {
        decision: "block",
        ruleId: "hook.policy_tamper",
        reason: `Blocked ${toolName} modifying protected ShroudKey/hook config: ${filePath}`,
        enforced_by: "shroudkey",
      };
    }
  }

  // 3. Inspect Bash / shell commands for proxy bypass & credential reads
  const command = String(toolInput["command"] ?? "");
  if (command) {
    for (const pat of DANGEROUS_BASH_PATTERNS) {
      if (pat.re.test(command)) {
        return {
          decision: "block",
          ruleId: pat.id,
          reason: pat.reason,
          enforced_by: "shroudkey",
        };
      }
    }
  }

  return { decision: "allow", enforced_by: "shroudkey" };
}

export interface HookInstallResult {
  target: HookTarget;
  filePath: string;
  created: boolean;
  alreadyInstalled: boolean;
  instructions: string;
}

/**
 * Safely install ShroudKey integration hooks for Claude Code, Codex CLI, or OpenCode.
 * Never clobbers existing hooks or user configuration!
 */
export function installHarnessHook(target: HookTarget, cwd: string): HookInstallResult {
  const root = resolve(cwd);

  if (target === "claude") {
    const claudeDir = join(root, ".claude");
    const settingsPath = join(claudeDir, "settings.json");
    mkdirSync(claudeDir, { recursive: true });

    const created = !existsSync(settingsPath);
    let settings: Record<string, unknown> = {};
    if (!created) {
      settings = JSON.parse(readFileSync(settingsPath, "utf8")) as Record<string, unknown>;
    }

    const hooksObj = (typeof settings["hooks"] === "object" && settings["hooks"] !== null
      ? settings["hooks"]
      : {}) as Record<string, unknown>;
    const preToolUse = Array.isArray(hooksObj["PreToolUse"])
      ? ([...hooksObj["PreToolUse"]] as Array<Record<string, unknown>>)
      : [];

    const hookCommand = "shroudkey hook check --stdin";
    const alreadyInstalled = preToolUse.some((entry) => {
      const inner = entry["hooks"];
      return (
        Array.isArray(inner) &&
        inner.some((h) => typeof h === "object" && h !== null && (h as Record<string, unknown>)["command"] === hookCommand)
      );
    });

    if (!alreadyInstalled) {
      preToolUse.push({
        matcher: "*",
        hooks: [
          {
            type: "command",
            command: hookCommand,
          },
        ],
      });
      hooksObj["PreToolUse"] = preToolUse;
      settings["hooks"] = hooksObj;
      writeFileSync(settingsPath, JSON.stringify(settings, null, 2) + "\n", "utf8");
    }

    return {
      target,
      filePath: settingsPath,
      created,
      alreadyInstalled,
      instructions: `Claude Code PreToolUse hook active in ${settingsPath}. Run Claude inside \`shroudkey run -- claude\` for full OS kernel + ghost-token containment.`,
    };
  }

  if (target === "codex") {
    const shroudLocal = join(root, ".shroudkey");
    mkdirSync(shroudLocal, { recursive: true });
    const wrapperPath = join(shroudLocal, "codex-wrapper.sh");
    const created = !existsSync(wrapperPath);
    if (created) {
      const script = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        'exec shroudkey run -- codex "$@"',
        "",
      ].join("\n");
      writeFileSync(wrapperPath, script, { encoding: "utf8", mode: 0o755, flag: "wx" });
      chmodSync(wrapperPath, 0o755);
    }
    return {
      target,
      filePath: wrapperPath,
      created,
      alreadyInstalled: !created,
      instructions: created
        ? `Generated Codex wrapper at ${wrapperPath}. Alias \`alias codex="${wrapperPath}"\` or run \`${wrapperPath} ...\` directly.`
        : `Codex wrapper already exists at ${wrapperPath} (left untouched to preserve user customizations).`,
    };
  }

  // OpenCode integration manifest
  const ocDir = join(root, ".opencode");
  mkdirSync(ocDir, { recursive: true });
  const ocPath = join(ocDir, "shroudkey-hook.json");
  const created = !existsSync(ocPath);
  if (created) {
    const manifest = {
      name: "shroudkey-airlock",
      version: "0.2.0",
      preToolUse: {
        command: "shroudkey hook check --stdin",
        matchTools: ["bash", "read", "edit", "write", "webfetch"],
        blockExitCode: 2,
      },
      launchWrapper: "shroudkey run -- opencode",
    };
    writeFileSync(ocPath, JSON.stringify(manifest, null, 2) + "\n", { encoding: "utf8", flag: "wx" });
  }
  return {
    target,
    filePath: ocPath,
    created,
    alreadyInstalled: !created,
    instructions: created
      ? `Generated OpenCode integration manifest at ${ocPath}. Run OpenCode via \`shroudkey run -- opencode\`.`
      : `OpenCode manifest already exists at ${ocPath} (left untouched to preserve user customizations).`,
  };
}
