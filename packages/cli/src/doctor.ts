/**
 * `shroudkey doctor` — 7-Point Zero-Credential Host & Workspace Security Diagnostics.
 */

import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, statSync } from "node:fs";
import { platform } from "node:os";
import { join, resolve } from "node:path";
import { parseShroudToml, scanPayloadForLeaks } from "@shroudkey/core";
import {
  ProjectCaAuthority,
  isBwrapAvailable,
  isSandboxExecAvailable,
  resolveExternalStateDir,
} from "@shroudkey/daemon";

export type CheckStatus = "pass" | "warn" | "fail";

export interface DoctorCheck {
  id: string;
  label: string;
  status: CheckStatus;
  detail: string;
}

export interface DoctorReport {
  ok: boolean;
  platform: string;
  cwd: string;
  stateDir: string;
  checks: DoctorCheck[];
}

function hasBinary(name: string): boolean {
  try {
    execFileSync("which", [name], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

export function runShroudDoctor(cwd: string): DoctorReport {
  const absCwd = resolve(cwd);
  const stateDir = resolveExternalStateDir(absCwd);
  const checks: DoctorCheck[] = [];

  // 1. OS Kernel Containment backend
  const os = platform();
  if (isSandboxExecAvailable()) {
    checks.push({
      id: "kernel_sandbox",
      label: "OS Kernel Containment",
      status: "pass",
      detail: "macOS Seatbelt (/usr/bin/sandbox-exec) available — network, read & write isolation ready",
    });
  } else if (isBwrapAvailable()) {
    checks.push({
      id: "kernel_sandbox",
      label: "OS Kernel Containment",
      status: "pass",
      detail: "Linux bubblewrap (bwrap) available — net/pid namespace & /dev/null secret masking ready",
    });
  } else {
    checks.push({
      id: "kernel_sandbox",
      label: "OS Kernel Containment",
      status: "fail",
      detail: `No supported OS kernel sandbox found on ${os} (install bubblewrap on Linux or run on macOS)`,
    });
  }

  // 2. External Vault Isolation & Permissions
  const vaultOutside = !stateDir.startsWith(absCwd + "/") && stateDir !== absCwd;
  const masterKeyPath = join(stateDir, ".master.key");
  if (!existsSync(stateDir)) {
    checks.push({
      id: "vault_isolation",
      label: "External Encrypted Vault",
      status: "warn",
      detail: `Not initialized yet (${stateDir}) — run \`shroudkey init\``,
    });
  } else if (!vaultOutside) {
    checks.push({
      id: "vault_isolation",
      label: "External Encrypted Vault",
      status: "warn",
      detail: `State directory ${stateDir} is inside workspace (SHROUDKEY_HOME override active)`,
    });
  } else {
    let keyModeOk = true;
    if (existsSync(masterKeyPath)) {
      const mode = statSync(masterKeyPath).mode & 0o777;
      keyModeOk = (mode & 0o077) === 0;
    }
    checks.push({
      id: "vault_isolation",
      label: "External Encrypted Vault",
      status: keyModeOk ? "pass" : "fail",
      detail: keyModeOk
        ? `External vault isolated outside workspace (${stateDir})`
        : `Master key ${masterKeyPath} has overly permissive permissions (expected 0600)`,
    });
  }

  // 3. shroudkey.toml validity & zero-secret check
  const tomlPath = join(absCwd, "shroudkey.toml");
  if (!existsSync(tomlPath)) {
    checks.push({
      id: "policy_toml",
      label: "Policy File (shroudkey.toml)",
      status: "warn",
      detail: "No shroudkey.toml found in workspace — run `shroudkey init`",
    });
  } else {
    try {
      const raw = readFileSync(tomlPath, "utf8");
      const cfg = parseShroudToml(raw);
      const leaks = scanPayloadForLeaks(raw, [], "file");
      if (leaks.length > 0) {
        checks.push({
          id: "policy_toml",
          label: "Policy File (shroudkey.toml)",
          status: "fail",
          detail: `Detected ${leaks.length} raw secret(s) inside shroudkey.toml — move them into the vault!`,
        });
      } else {
        checks.push({
          id: "policy_toml",
          label: "Policy File (shroudkey.toml)",
          status: "pass",
          detail: `Valid v${cfg.version} policy (mode=${cfg.mode}, allowHosts=${cfg.egress.allowHosts.length}, tlsInspect=${cfg.egress.tlsInspectHosts?.length ?? 0}, secrets=${cfg.secrets.length})`,
        });
      }
    } catch (err) {
      checks.push({
        id: "policy_toml",
        label: "Policy File (shroudkey.toml)",
        status: "fail",
        detail: `Invalid shroudkey.toml: ${err instanceof Error ? err.message : String(err)}`,
      });
    }
  }

  // 4. Plaintext .env / .claude/settings.local.json hygiene
  const exposedFiles: string[] = [];
  for (const rel of [".env", ".env.local", ".claude/settings.local.json"]) {
    const full = join(absCwd, rel);
    if (existsSync(full)) {
      const leaks = scanPayloadForLeaks(readFileSync(full, "utf8"), [], "file");
      if (leaks.length > 0) exposedFiles.push(`${rel} (${leaks.length})`);
    }
  }
  checks.push({
    id: "workspace_hygiene",
    label: "Workspace Secret Hygiene",
    status: exposedFiles.length === 0 ? "pass" : "warn",
    detail:
      exposedFiles.length === 0
        ? "No raw secrets detected in .env / .claude/settings.local.json"
        : `Raw secrets present on disk in ${exposedFiles.join(", ")} — run \`shroudkey init\` to vault them`,
  });

  // 5. Coding Agent PreToolUse Hooks
  const installedHooks: string[] = [];
  if (existsSync(join(absCwd, ".claude", "settings.json"))) {
    const txt = readFileSync(join(absCwd, ".claude", "settings.json"), "utf8");
    if (txt.includes("shroudkey hook check")) installedHooks.push("claude");
  }
  if (existsSync(join(absCwd, ".shroudkey", "codex-wrapper.sh"))) installedHooks.push("codex");
  if (existsSync(join(absCwd, ".opencode", "shroudkey-hook.json"))) installedHooks.push("opencode");
  checks.push({
    id: "agent_hooks",
    label: "Coding Agent Hooks",
    status: installedHooks.length > 0 ? "pass" : "warn",
    detail:
      installedHooks.length > 0
        ? `Installed hooks: ${installedHooks.join(", ")}`
        : "No PreToolUse hooks installed yet — run `shroudkey hook install claude|codex|opencode`",
  });

  // 6. Tier-2 Ephemeral Project CA
  const ca = new ProjectCaAuthority(stateDir).status();
  checks.push({
    id: "tier2_ca",
    label: "Tier-2 Ephemeral Project CA",
    status: "pass",
    detail: ca.initialized
      ? `Active (fingerprint=${ca.fingerprintSha256?.slice(0, 16)}…, expires=${ca.validTo ?? "unknown"}, zero OS Keychain touch)`
      : "Not initialized (only created on demand when `shroudkey trust-ca --enable <host>` is used)",
  });

  // 7. System Dependencies & Harnesses
  const deps = ["openssl", "git"].filter(hasBinary);
  const harnesses = ["claude", "codex", "opencode", "agy"].filter(hasBinary);
  checks.push({
    id: "toolchain",
    label: "System Toolchain & Harnesses",
    status: deps.length === 2 ? "pass" : "warn",
    detail: `Deps: [${deps.join(", ") || "none"}] · Detected harnesses: [${harnesses.join(", ") || "none"}]`,
  });

  const ok = checks.every((c) => c.status !== "fail");
  return { ok, platform: os, cwd: absCwd, stateDir, checks };
}
