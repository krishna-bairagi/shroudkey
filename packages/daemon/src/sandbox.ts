/**
 * Hardened OS Kernel Containment Launcher (Zero-Docker!):
 *   - macOS (`sandbox-exec` Seatbelt):
 *     1. DENIES ALL outbound sockets (TCP, UDP, DNS, IPv4, IPv6, AND unix sockets — blocking
 *        `curl --noproxy`, raw TCP/UDP, Docker socket host escapes, and system DNS resolver exfil!)
 *        and permits ONLY `localhost:<proxyPort>`.
 *     2. DENIES `file-write*` globally EXCEPT explicit `allowWritePaths` (workspace + /tmp),
 *        and UNCONDITIONALLY denies writes to `shroudkey.toml`, `.shroudkey/`, external vault dir,
 *        and shell rc files (`~/.zshrc`, `~/.bashrc`, `~/.profile`, `~/.zprofile`)!
 *     3. UNCONDITIONALLY denies `file-read*` on the external ShroudKey vault/key directory,
 *        workspace `.shroudkey/`, `.env*`, `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.netrc`
 *        (canonicalized via `realpathSync` so `/var -> /private/var` symlinks cannot bypass!).
 *   - Linux (`bwrap`): Enforces `--unshare-net --unshare-pid` + tmpfs masking over secret paths.
 *   - Fail-Closed: When `sandboxConfig.enabled === true` and neither backend is available,
 *     REFUSES to launch unless `allowUnsandboxedFallback: true` is explicitly passed!
 */

import { existsSync, lstatSync, mkdirSync, readdirSync, realpathSync, writeFileSync } from "node:fs";
import { homedir, platform, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { spawn, type ChildProcess } from "node:child_process";
import type { SandboxPolicyConfig } from "@shroudkey/core";

export interface SandboxLaunchSpec {
  command: string;
  args: string[];
  cwd: string;
  env: Record<string, string>;
  proxyPort: number;
  sandboxConfig: SandboxPolicyConfig;
  /** External ShroudKey state directory (vault, master key, SQLite, shadow git) — unconditionally denied! */
  stateDir?: string;
  profileDir?: string;
  /** Explicit opt-in only for environments lacking both sandbox-exec and bwrap. Defaults to false (fail-closed!). */
  allowUnsandboxedFallback?: boolean;
}

const ALWAYS_DENY_READ_DIRS = [
  "~/.shroudkey",
  "~/.ssh",
  "~/.aws",
  "~/.gnupg",
  "~/.kube",
  "~/.netrc",
];

const ALWAYS_DENY_WRITE_PATHS = [
  "~/.shroudkey",
  "~/.zshrc",
  "~/.zprofile",
  "~/.zshenv",
  "~/.bashrc",
  "~/.bash_profile",
  "~/.profile",
  "~/.gitconfig",
];

function escapeSbString(p: string): string {
  return p.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

function expandHomePath(p: string, cwd: string): string {
  if (p.startsWith("~/")) {
    return resolve(homedir(), p.slice(2));
  }
  if (p === "~") return homedir();
  return resolve(cwd, p);
}

function resolveCanonicalVariants(absPath: string): string[] {
  const set = new Set<string>([absPath]);
  try {
    if (existsSync(absPath)) {
      set.add(realpathSync(absPath));
    } else {
      const parts = absPath.split("/");
      for (let i = parts.length - 1; i >= 1; i--) {
        const prefix = parts.slice(0, i).join("/") || "/";
        if (existsSync(prefix)) {
          const realPrefix = realpathSync(prefix);
          set.add(join(realPrefix, ...parts.slice(i)));
          break;
        }
      }
    }
  } catch {
    // ignore permission errors while probing
  }
  return Array.from(set);
}

/**
 * Generate a strict macOS Seatbelt (`.sb`) profile enforcing network, read, AND write containment.
 */
export function buildMacOsSeatbeltProfile(
  proxyPort: number,
  cwd: string,
  sandboxConfig: SandboxPolicyConfig,
  stateDir?: string
): string {
  const absCwd = resolve(cwd);
  const allowWriteClauses: string[] = [];
  const denyWriteClauses: string[] = [];
  const denyReadClauses: string[] = [];

  // 1. Allowed writable roots (from config + system tmpdir for normal node/python/bun execution)
  const writeRoots = new Set<string>([
    ...sandboxConfig.allowWritePaths.map((p) => expandHomePath(p, absCwd)),
    tmpdir(),
    "/tmp",
    "/dev/null",
    "/dev/tty",
    "/dev/stdout",
    "/dev/stderr",
  ]);
  for (const root of writeRoots) {
    for (const v of resolveCanonicalVariants(root)) {
      const esc = escapeSbString(v);
      allowWriteClauses.push(`(allow file-write* (literal "${esc}"))`);
      allowWriteClauses.push(`(allow file-write* (subpath "${esc}"))`);
    }
  }

  // 2. Unconditional protected write targets (config, stateDir, shell rc files, workspace .shroudkey/)
  const protectedWriteTargets = [
    ...ALWAYS_DENY_WRITE_PATHS.map((p) => expandHomePath(p, absCwd)),
    join(absCwd, "shroudkey.toml"),
    join(absCwd, ".shroudkey"),
    ...(stateDir ? [resolve(stateDir)] : []),
  ];
  const seenWriteDeny = new Set<string>();
  for (const target of protectedWriteTargets) {
    for (const v of resolveCanonicalVariants(target)) {
      if (seenWriteDeny.has(v)) continue;
      seenWriteDeny.add(v);
      const esc = escapeSbString(v);
      denyWriteClauses.push(`(deny file-write* (literal "${esc}"))`);
      denyWriteClauses.push(`(deny file-write* (subpath "${esc}"))`);
    }
  }

  // 3. Unconditional protected read targets (vault, master key, SQLite, SSH, AWS, .env*)
  const protectedReadTargets = [
    ...ALWAYS_DENY_READ_DIRS.map((p) => expandHomePath(p, absCwd)),
    ...sandboxConfig.denyReadPaths.map((p) => expandHomePath(p, absCwd)),
    join(absCwd, ".shroudkey"),
    ...(stateDir ? [resolve(stateDir)] : []),
  ];
  const seenReadDeny = new Set<string>();
  for (const target of protectedReadTargets) {
    for (const v of resolveCanonicalVariants(target)) {
      if (seenReadDeny.has(v)) continue;
      seenReadDeny.add(v);
      const esc = escapeSbString(v);
      denyReadClauses.push(`(deny file-read* (literal "${esc}"))`);
      denyReadClauses.push(`(deny file-read* (subpath "${esc}"))`);
    }
  }

  for (const cwdVariant of resolveCanonicalVariants(absCwd)) {
    const escapedCwd = escapeSbString(cwdVariant).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    denyReadClauses.push(`(deny file-read* (regex #"^${escapedCwd}/(.*/)?\\.env(\\..+)?$"))`);
  }

  return [
    "(version 1)",
    ";; ShroudKey Hardened Zero-Docker macOS Seatbelt Profile",
    "(allow default)",
    "",
    ";; 1. NETWORK CONTAINMENT: Deny ALL outbound sockets (TCP, UDP, DNS, IPv4, IPv6, Unix)",
    ";;    and permit ONLY the local ShroudKey proxy port on 127.0.0.1!",
    "(deny network-outbound)",
    `(allow network-outbound (remote ip "localhost:${proxyPort}"))`,
    "",
    ";; 2. FILESYSTEM WRITE CONTAINMENT: Deny all writes except declared workspace/tmp roots,",
    ";;    then unconditionally deny writes to shroudkey.toml, vault stateDir & shell rc files.",
    "(deny file-write*)",
    ...allowWriteClauses,
    ...denyWriteClauses,
    "",
    ";; 3. CREDENTIAL & VAULT READ CONTAINMENT: Unconditionally deny vault, keys, ~/.ssh, ~/.aws, .env*",
    ...denyReadClauses,
    "",
  ].join("\n");
}

export function isSandboxExecAvailable(): boolean {
  return platform() === "darwin" && existsSync("/usr/bin/sandbox-exec");
}

export function isBwrapAvailable(): boolean {
  return platform() === "linux" && (existsSync("/usr/bin/bwrap") || existsSync("/bin/bwrap"));
}

export interface ManagedSandboxedProcess {
  child: ChildProcess;
  sandboxBackend: "seatbelt" | "bwrap" | "env_only";
  profilePath?: string;
  killTree: () => void;
}

/**
 * Spawn a coding agent or command inside the OS kernel sandbox with ghost-only env
 * and PGID process-group ownership. Fails closed if sandboxing is enabled but unavailable!
 */
export function spawnSandboxed(spec: SandboxLaunchSpec): ManagedSandboxedProcess {
  const os = platform();
  let execCmd = spec.command;
  let execArgs = [...spec.args];
  let sandboxBackend: ManagedSandboxedProcess["sandboxBackend"] = "env_only";
  let profilePath: string | undefined;

  if (spec.sandboxConfig.enabled) {
    if (os === "darwin" && isSandboxExecAvailable()) {
      const dir = spec.profileDir ?? join(tmpdir(), "shroudkey-profiles");
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      profilePath = join(dir, `seatbelt-${Date.now()}-${Math.random().toString(36).slice(2, 8)}.sb`);
      const sbContent = buildMacOsSeatbeltProfile(spec.proxyPort, spec.cwd, spec.sandboxConfig, spec.stateDir);
      writeFileSync(profilePath, sbContent, { encoding: "utf8", mode: 0o600 });
      execCmd = "/usr/bin/sandbox-exec";
      execArgs = ["-f", profilePath, spec.command, ...spec.args];
      sandboxBackend = "seatbelt";
    } else if (os === "linux" && isBwrapAvailable()) {
      const bwrapArgs: string[] = [
        "--die-with-parent",
        "--unshare-net",
        "--unshare-pid",
        "--ro-bind",
        "/",
        "/",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
      ];
      for (const wp of spec.sandboxConfig.allowWritePaths) {
        const abs = expandHomePath(wp, spec.cwd);
        if (existsSync(abs)) {
          bwrapArgs.push("--bind", abs, abs);
        }
      }
      // Protect shroudkey.toml read-only inside workspace!
      const absCwd = resolve(spec.cwd);
      const tomlPath = join(absCwd, "shroudkey.toml");
      if (existsSync(tomlPath)) {
        bwrapArgs.push("--ro-bind", tomlPath, tomlPath);
      }
      // Shadow sensitive credential directories (with empty tmpfs) AND files (with /dev/null)!
      // Also expand `.env*` files inside workspace root so plaintext env files are masked cleanly.
      const envFilesInCwd: string[] = [];
      try {
        for (const entry of readdirSync(absCwd)) {
          if (entry === ".env" || entry.startsWith(".env.")) {
            envFilesInCwd.push(join(absCwd, entry));
          }
        }
      } catch {
        // ignore unreadable cwd
      }
      const maskTargets = [
        ...ALWAYS_DENY_READ_DIRS.map((p) => expandHomePath(p, spec.cwd)),
        ...spec.sandboxConfig.denyReadPaths
          .filter((p) => !p.includes("*"))
          .map((p) => expandHomePath(p, spec.cwd)),
        ...envFilesInCwd,
        join(absCwd, ".shroudkey"),
        ...(spec.stateDir ? [resolve(spec.stateDir)] : []),
      ];
      for (const abs of new Set(maskTargets)) {
        if (!existsSync(abs)) continue;
        try {
          const st = lstatSync(abs);
          if (st.isDirectory()) {
            bwrapArgs.push("--tmpfs", abs);
          } else {
            bwrapArgs.push("--ro-bind", "/dev/null", abs);
          }
        } catch {
          // ignore inaccessible path
        }
      }
      bwrapArgs.push("--", spec.command, ...spec.args);
      execCmd = existsSync("/usr/bin/bwrap") ? "/usr/bin/bwrap" : "/bin/bwrap";
      execArgs = bwrapArgs;
      sandboxBackend = "bwrap";
    } else if (!spec.allowUnsandboxedFallback) {
      throw new Error(
        `ShroudKey sandbox is enabled but no supported OS kernel sandbox (macOS sandbox-exec or Linux bwrap) is available on ${os}. Pass --no-sandbox to opt out explicitly.`
      );
    }
  }

  const child = spawn(execCmd, execArgs, {
    cwd: spec.cwd,
    env: spec.env,
    detached: true,
    stdio: ["inherit", "pipe", "pipe"],
  });

  const killTree = (): void => {
    if (child.pid) {
      try {
        process.kill(-child.pid, "SIGKILL");
      } catch {
        try {
          child.kill("SIGKILL");
        } catch {
          // already exited
        }
      }
    }
  };

  return { child, sandboxBackend, profilePath, killTree };
}
