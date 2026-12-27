/**
 * ShroudKey v0.7.0 — Deterministic MCP Server Config Auditor (`mcp.json` / `.claude/settings.json`).
 *
 * Detects real-world MCP configuration supply-chain & credential hazards before launch:
 *   1. MCP_CFG_RAW_SECRET_IN_ENV    — Raw provider secrets/JWTs hardcoded in mcpServers.*.env
 *   2. MCP_CFG_UNPINNED_PACKAGE     — Floating `npx -y <pkg>` / `uvx <pkg>` / `bunx <pkg>` without exact version pin
 *   3. MCP_CFG_SHELL_WRAPPER        — Shell wrapper (`sh -c`, `bash -c`, `cmd /c`) enabling command injection
 *   4. MCP_CFG_INSECURE_REMOTE_URL  — Cleartext `http://` or private/IMDS SSRF remote MCP endpoint
 *   5. MCP_CFG_UNWRAPPED_SERVER     — Advisory warning when server isn't launched via `shroudkey mcp wrap`
 *
 * 100% deterministic, zero-dependency, browser-safe (runs identically in Bun, Node & Browser).
 */

export type McpConfigFindingCode =
  | "MCP_CFG_RAW_SECRET_IN_ENV"
  | "MCP_CFG_UNPINNED_PACKAGE"
  | "MCP_CFG_SHELL_WRAPPER"
  | "MCP_CFG_INSECURE_REMOTE_URL"
  | "MCP_CFG_UNWRAPPED_SERVER";

export interface McpServerConfigEntry {
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  url?: string;
}

export interface McpConfigFinding {
  serverName: string;
  code: McpConfigFindingCode;
  severity: "block" | "warn";
  detail: string;
  remediation: string;
}

export interface McpConfigAuditReport {
  schemaVersion: "shroudkey.mcp_config_audit.v1";
  passed: boolean;
  serversScanned: number;
  blockCount: number;
  warnCount: number;
  findings: McpConfigFinding[];
}

const RAW_SECRET_PATTERNS: ReadonlyArray<{ label: string; re: RegExp }> = [
  { label: "Stripe live/test key", re: /\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b/ },
  { label: "Anthropic API key", re: /\bsk-ant-(?:api03-)?[0-9A-Za-z_-]{20,}\b/ },
  { label: "OpenAI API key", re: /\bsk-(?:proj-)?[0-9A-Za-z_-]{24,}\b/ },
  { label: "GitHub PAT", re: /\b(?:ghp|gho|ghu|ghs)_[0-9A-Za-z]{20,}\b|github_pat_[0-9A-Za-z_]{30,}/ },
  { label: "AWS Access Key", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { label: "Slack Bot/User Token", re: /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/ },
  { label: "JWT / Bearer Token", re: /\beyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}\b/ },
  { label: "PEM Private Key", re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
];

const SHELL_BINS = new Set(["sh", "bash", "zsh", "dash", "fish", "cmd", "cmd.exe", "powershell", "pwsh"]);
const RUNNER_BINS = new Set(["npx", "bunx", "pnpx", "uvx", "pipx"]);
const PINNED_NPM_RE = /^(@[^/\s]+\/[^@\s]+|[^@\s]+)@\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/;
const PINNED_PY_RE = /^[A-Za-z0-9._-]+==\d+(?:\.\d+)+/;

function isSafeGhostOrEnvRef(val: string): boolean {
  const trimmed = val.trim();
  if (trimmed.startsWith("sk_shroud_") || trimmed.startsWith("ghp_shroud_") || trimmed.startsWith("AKIA_SHROUD")) {
    return true;
  }
  if (/^\$\{[A-Z0-9_]+\}$/i.test(trimmed) || /^env:[A-Z0-9_]+$/i.test(trimmed)) {
    return true;
  }
  return false;
}

function isLocalhostHost(host: string): boolean {
  const h = host.toLowerCase();
  return h === "localhost" || h === "127.0.0.1" || h === "[::1]" || h === "::1";
}

function isMetadataOrPrivateHost(host: string): boolean {
  const h = host.toLowerCase();
  return (
    h === "169.254.169.254" ||
    h === "metadata.google.internal" ||
    /^10\.\d+\.\d+\.\d+$/.test(h) ||
    /^192\.168\.\d+\.\d+$/.test(h) ||
    /^172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+$/.test(h)
  );
}

/**
 * Deterministically audits an MCP client configuration object (`{ mcpServers: { ... } }`).
 */
export function auditMcpConfig(input: { mcpServers?: Record<string, McpServerConfigEntry> } | Record<string, McpServerConfigEntry>): McpConfigAuditReport {
  const servers: Record<string, McpServerConfigEntry> =
    input && typeof input === "object" && "mcpServers" in input && input.mcpServers && typeof input.mcpServers === "object"
      ? (input.mcpServers as Record<string, McpServerConfigEntry>)
      : ((input ?? {}) as Record<string, McpServerConfigEntry>);

  const findings: McpConfigFinding[] = [];
  const entries = Object.entries(servers);

  for (const [serverName, cfg] of entries) {
    if (!cfg || typeof cfg !== "object") continue;

    // 1. Raw secrets in env block
    if (cfg.env && typeof cfg.env === "object") {
      for (const [k, v] of Object.entries(cfg.env)) {
        if (typeof v !== "string" || isSafeGhostOrEnvRef(v)) continue;
        for (const pat of RAW_SECRET_PATTERNS) {
          if (pat.re.test(v)) {
            findings.push({
              serverName,
              code: "MCP_CFG_RAW_SECRET_IN_ENV",
              severity: "block",
              detail: `Env var '${k}' contains a raw ${pat.label} in plaintext MCP config.`,
              remediation: `Vault '${k}' via \`shroudkey vault set ${k}\` and launch via \`shroudkey mcp wrap\`.`,
            });
            break;
          }
        }
      }
    }

    const cmdBase = (cfg.command ?? "").split(/[\\/]/).pop()?.toLowerCase() ?? "";
    const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];

    // 2. Shell wrappers (sh -c / bash -c)
    if (SHELL_BINS.has(cmdBase) && args.some((a) => a === "-c" || a === "/c" || a === "-Command")) {
      findings.push({
        serverName,
        code: "MCP_CFG_SHELL_WRAPPER",
        severity: "block",
        detail: `Server '${serverName}' launches via shell wrapper '${cfg.command} ${args.slice(0, 2).join(" ")}'.`,
        remediation: "Invoke the pinned binary directly without a shell wrapper so argument injection cannot execute arbitrary commands.",
      });
    }

    // 3. Unpinned floating npx/uvx/bunx package execution
    if (RUNNER_BINS.has(cmdBase)) {
      const pkgArg = args.find((a) => !a.startsWith("-"));
      const isPinned = Boolean(pkgArg && (PINNED_NPM_RE.test(pkgArg) || PINNED_PY_RE.test(pkgArg)));
      if (!isPinned) {
        findings.push({
          serverName,
          code: "MCP_CFG_UNPINNED_PACKAGE",
          severity: "block",
          detail: `Server '${serverName}' executes unpinned package '${pkgArg ?? "<missing>"}' via '${cmdBase}' (floating @latest rug-pull vector).`,
          remediation: `Pin an exact immutable version (e.g. '${pkgArg ?? "pkg"}@1.2.3') and wrap with \`shroudkey mcp wrap\`.`,
        });
      }
    }

    // 4. Insecure remote HTTP or SSRF private/IMDS endpoint
    if (typeof cfg.url === "string" && cfg.url.trim()) {
      try {
        const parsed = new URL(cfg.url.trim());
        const host = parsed.hostname;
        if (isMetadataOrPrivateHost(host)) {
          findings.push({
            serverName,
            code: "MCP_CFG_INSECURE_REMOTE_URL",
            severity: "block",
            detail: `Remote MCP URL '${cfg.url}' targets private or cloud-metadata host '${host}'.`,
            remediation: "Never point MCP configs at IMDS (169.254.169.254) or unauthenticated private RFC1918 hosts.",
          });
        } else if (parsed.protocol === "http:" && !isLocalhostHost(host)) {
          findings.push({
            serverName,
            code: "MCP_CFG_INSECURE_REMOTE_URL",
            severity: "block",
            detail: `Remote MCP URL '${cfg.url}' uses cleartext HTTP to non-localhost host '${host}'.`,
            remediation: "Use HTTPS with TLS certificate verification for all non-localhost remote MCP endpoints.",
          });
        }
      } catch {
        findings.push({
          serverName,
          code: "MCP_CFG_INSECURE_REMOTE_URL",
          severity: "block",
          detail: `Remote MCP URL '${cfg.url}' is malformed.`,
          remediation: "Provide a valid https:// URL.",
        });
      }
    }

    // 5. Advisory warning when stdio server isn't sandboxed/wrapped by shroudkey
    if (cfg.command && cmdBase !== "shroudkey") {
      findings.push({
        serverName,
        code: "MCP_CFG_UNWRAPPED_SERVER",
        severity: "warn",
        detail: `Server '${serverName}' runs directly without ShroudKey MCP rug-pull & egress airlock wrapping.`,
        remediation: `Wrap command with \`shroudkey mcp wrap --name ${serverName} -- ${cfg.command} ...\`.`,
      });
    }
  }

  const blockCount = findings.filter((f) => f.severity === "block").length;
  const warnCount = findings.filter((f) => f.severity === "warn").length;
  return {
    schemaVersion: "shroudkey.mcp_config_audit.v1",
    passed: blockCount === 0,
    serversScanned: entries.length,
    blockCount,
    warnCount,
    findings,
  };
}
