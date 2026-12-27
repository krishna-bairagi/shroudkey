/**
 * Isolated Shadow-Git Workspace Snapshot & 1-Click Incident Rollback Engine.
 *
 * Security-hardened against Git config / filter RCE (P0 #2):
 *   - Stores the shadow Git object directory OUTSIDE the workspace (inside external `stateDir/snapshots.git`)
 *     so a sandboxed agent can NEVER edit `snapshots.git/config`!
 *   - Runs every `git` command with `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_CONFIG_NOSYSTEM=1`,
 *     `-c core.fsmonitor=false`, `-c core.hooksPath=/dev/null`, `-c core.attributesfile=/dev/null`,
 *     and `-c filter.lfs.process=` so malicious `.gitattributes` filters can NEVER execute code!
 */

import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { resolveExternalStateDir } from "./vault.ts";

export interface RollbackCheckpoint {
  ref: string;
  treeHash: string;
  createdAt: string;
  workspaceDir: string;
  shadowDir: string;
}

const SAFE_GIT_FLAGS = [
  "-c",
  "core.fsmonitor=false",
  "-c",
  "core.hooksPath=/dev/null",
  "-c",
  "core.attributesfile=/dev/null",
  "-c",
  "core.autocrlf=false",
  "-c",
  "filter.lfs.clean=",
  "-c",
  "filter.lfs.smudge=",
  "-c",
  "filter.lfs.process=",
];

function safeGitEnv(extra: Record<string, string> = {}): Record<string, string> {
  return {
    PATH: process.env["PATH"] ?? "/usr/bin:/bin",
    HOME: "/nonexistent",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_TERMINAL_PROMPT: "0",
    ...extra,
  };
}

function ensureShadowRepo(workspaceDir: string, stateDir?: string): string {
  const base = stateDir ? resolve(stateDir) : resolveExternalStateDir(workspaceDir);
  const shadowDir = join(base, "snapshots.git");
  if (!existsSync(join(shadowDir, "HEAD"))) {
    mkdirSync(shadowDir, { recursive: true, mode: 0o700 });
    execFileSync("git", [...SAFE_GIT_FLAGS, "init", "--bare", shadowDir], {
      env: safeGitEnv(),
      stdio: "ignore",
    });
  }
  return shadowDir;
}

/**
 * Capture an immutable snapshot of the workspace in an EXTERNAL shadow-git store
 * without ever touching the user's real `.git` index or executing workspace git filters!
 */
export function createWorkspaceCheckpoint(
  workspaceDir: string,
  sessionId: string,
  stateDir?: string
): RollbackCheckpoint {
  const workTree = resolve(workspaceDir);
  const shadowDir = ensureShadowRepo(workTree, stateDir);
  const env = safeGitEnv({
    GIT_INDEX_FILE: join(shadowDir, `index-${sessionId}`),
  });

  // Add all non-ignored files except .shroudkey & .git
  execFileSync(
    "git",
    [
      ...SAFE_GIT_FLAGS,
      `--git-dir=${shadowDir}`,
      `--work-tree=${workTree}`,
      "add",
      "-A",
      "--",
      ".",
      ":(exclude).shroudkey",
      ":(exclude).git",
    ],
    { env, stdio: "ignore" }
  );

  const treeHash = execFileSync(
    "git",
    [...SAFE_GIT_FLAGS, `--git-dir=${shadowDir}`, `--work-tree=${workTree}`, "write-tree"],
    { env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }
  ).trim();

  const ref = `refs/shroudkey/${sessionId}`;
  const commitHash = execFileSync(
    "git",
    [...SAFE_GIT_FLAGS, `--git-dir=${shadowDir}`, "commit-tree", treeHash, "-m", `shroudkey checkpoint ${sessionId}`],
    {
      env: safeGitEnv({
        GIT_AUTHOR_NAME: "ShroudKey",
        GIT_AUTHOR_EMAIL: "shroudkey@local",
        GIT_COMMITTER_NAME: "ShroudKey",
        GIT_COMMITTER_EMAIL: "shroudkey@local",
      }),
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    }
  ).trim();

  execFileSync(
    "git",
    [...SAFE_GIT_FLAGS, `--git-dir=${shadowDir}`, "update-ref", ref, commitHash],
    { env: safeGitEnv(), stdio: "ignore" }
  );

  return {
    ref,
    treeHash,
    createdAt: new Date().toISOString(),
    workspaceDir: workTree,
    shadowDir,
  };
}

/**
 * Restore the workspace back to a previously captured external checkpoint ref.
 */
export function restoreWorkspaceCheckpoint(
  workspaceDir: string,
  ref: string,
  stateDir?: string
): { restored: boolean; commit: string } {
  const workTree = resolve(workspaceDir);
  const shadowDir = ensureShadowRepo(workTree, stateDir);
  const commit = execFileSync(
    "git",
    [...SAFE_GIT_FLAGS, `--git-dir=${shadowDir}`, "rev-parse", ref],
    { env: safeGitEnv(), encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }
  ).trim();
  const env = safeGitEnv({
    GIT_INDEX_FILE: join(shadowDir, `restore-index-${Date.now()}`),
  });

  execFileSync(
    "git",
    [...SAFE_GIT_FLAGS, `--git-dir=${shadowDir}`, `--work-tree=${workTree}`, "read-tree", "--reset", "-u", commit],
    { env, stdio: "ignore" }
  );

  return { restored: true, commit };
}
