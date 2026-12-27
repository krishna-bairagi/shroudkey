/**
 * ShroudKey v0.7.0 / hardened v0.8.0 — Deterministic MCP Server Config Auditor.
 *
 * Audits `mcp.json`, `.claude/settings.json`, `.vscode/mcp.json`, Zed `context_servers`,
 * and `claude_desktop_config.json` with fail-closed hardening against ALL Claude Opus audit findings:
 *   - P0-5: Supports `mcpServers | servers | context_servers | mcp.servers`; fails closed on unrecognized schemas
 *   - P0-6: Full-string strict ghost-token grammar (prevents prefix smuggling `"sk_shroud_ sk_live_..."`)
 *   - P0-7: Strips `.exe`/`.cmd`/`.bat`, unwraps `env`/`sudo`/`nice`, catches `npm exec`, `pnpm dlx`, `yarn dlx`,
 *           `bun x`, `uv tool run`, `node -e`, `python -c`, case-insensitive shell flags (`/C`, `-lc`, `-EncodedCommand`)
 *   - P1s:  Rejects remote tarballs (`https://evil.io/x.tgz@1.0.0`), registry overrides, scans `args`/`headers`/`url`
 *           for secrets & `://user:pass@`, blocks cleartext `ws://` and IPv6/IPv4-mapped private/IMDS hosts.
 */

export type McpConfigFindingCode =
  | "MCP_CFG_UNRECOGNIZED_SCHEMA"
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
  httpUrl?: string;
  serverUrl?: string;
  headers?: Record<string, string>;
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
  { label: "Embedded URL Credentials", re: /[a-z][a-z0-9+.-]*:\/\/[^:/\s@]+:[^@\s]+@[^\s]+/i },
];

const STRICT_GHOST_OR_ENV_PATTERNS: ReadonlyArray<RegExp> = [
  /^sk_shroud_[A-Za-z0-9_-]{12,96}$/,
  /^ghp_shroud_[A-Za-z0-9_-]{12,96}$/,
  /^AKIA_SHROUD[A-Za-z0-9_-]{8,64}$/,
  /^\$\{[A-Z0-9_]+\}$/i,
  /^env:[A-Z0-9_]+$/i,
];

const SHELL_BINS = new Set(["sh", "bash", "zsh", "dash", "fish", "cmd", "powershell", "pwsh"]);
const SHELL_FLAG_RE = /^(?:-[a-z]*c|\/c|-(?:e|enc|encodedcommand|command))$/i;
const SCRIPT_EVAL_BINS = new Set(["node", "bun", "deno", "python", "python3", "ruby", "perl"]);
const SCRIPT_EVAL_FLAG_RE = /^(?:-e|--eval|-c|eval)$/i;
const WRAPPER_BINS = new Set(["env", "sudo", "nice", "nohup", "time"]);
const RUNNER_BINS = new Set(["npx", "bunx", "pnpx", "uvx", "pipx"]);
const REGISTRY_OVERRIDE_RE = /^(?:--registry|--index-url|--extra-index-url|--from)(?:=|$)/i;
const PINNED_NPM_RE = /^(?:@[a-z0-9-~][a-z0-9._~-]*\/)?[a-z0-9-~][a-z0-9._~-]*@\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/;
const PINNED_PY_RE = /^[A-Za-z0-9._-]+==\d+(?:\.\d+)+$/;

function isSafeGhostOrEnvRef(val: string): boolean {
  const trimmed = val.trim();
  return STRICT_GHOST_OR_ENV_PATTERNS.some((re) => re.test(trimmed));
}

function normalizeBin(cmd: string): string {
  const base = cmd.split(/[\\/]/).pop()?.toLowerCase() ?? "";
  return base.replace(/\.(?:exe|cmd|bat)$/i, "");
}

function unwrapCommand(command: string, args: string[]): { bin: string; args: string[] } {
  let bin = normalizeBin(command);
  let rest = [...args];
  let depth = 0;
  while (WRAPPER_BINS.has(bin) && rest.length > 0 && depth < 5) {
    depth++;
    // Skip env VAR=VAL and flags
    while (rest.length > 0 && (rest[0]!.startsWith("-") || /^[A-Za-z_][A-Za-z0-9_]*=/.test(rest[0]!))) {
      rest.shift();
    }
    if (rest.length === 0) break;
    bin = normalizeBin(rest.shift()!);
  }
  return { bin, args: rest };
}

function isLocalhostHost(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, "");
  return h === "localhost" || h === "127.0.0.1" || h === "::1";
}

function isMetadataOrPrivateHost(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, "");
  if (h === "169.254.169.254" || h === "metadata.google.internal" || h === "fd00:ec2::254") return true;
  if (/^169\.254\.\d+\.\d+$/.test(h)) return true;
  if (/^10\.\d+\.\d+\.\d+$/.test(h)) return true;
  if (/^192\.168\.\d+\.\d+$/.test(h)) return true;
  if (/^172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+$/.test(h)) return true;
  if (/^100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+$/.test(h)) return true;
  // IPv6 ULA (fc00::/7), link-local (fe80::/10), IPv4-mapped IPv6 (::ffff:...)
  if (/^(?:fc|fd)[0-9a-f]{2}:/i.test(h) || /^fe[89ab][0-9a-f]:/i.test(h)) return true;
  if (h.startsWith("::ffff:")) {
    const v4 = h.slice(7);
    if (isLocalhostHost(v4)) return false;
    return true;
  }
  return false;
}

function extractServersMap(input: unknown): Record<string, McpServerConfigEntry> | null {
  if (!input || typeof input !== "object" || Array.isArray(input)) return null;
  const obj = input as Record<string, unknown>;
  for (const key of ["mcpServers", "servers", "context_servers"]) {
    const candidate = obj[key];
    if (candidate && typeof candidate === "object" && !Array.isArray(candidate)) {
      return candidate as Record<string, McpServerConfigEntry>;
    }
  }
  if (obj.mcp && typeof obj.mcp === "object" && !Array.isArray(obj.mcp)) {
    const nested = (obj.mcp as Record<string, unknown>).servers;
    if (nested && typeof nested === "object" && !Array.isArray(nested)) {
      return nested as Record<string, McpServerConfigEntry>;
    }
  }
  // Support direct server map ONLY if every value looks like an McpServerConfigEntry
  const vals = Object.values(obj);
  if (
    vals.length > 0 &&
    vals.every(
      (v) =>
        v &&
        typeof v === "object" &&
        !Array.isArray(v) &&
        ("command" in v || "url" in v || "httpUrl" in v || "serverUrl" in v)
    )
  ) {
    return obj as Record<string, McpServerConfigEntry>;
  }
  return null;
}

function extractRunnerPackage(bin: string, args: string[]): { isRunner: boolean; pkgArg: string | undefined; hasRegistryOverride: boolean } {
  const hasRegistryOverride = args.some((a) => REGISTRY_OVERRIDE_RE.test(a));
  if (RUNNER_BINS.has(bin)) {
    const pkgArg = args.find((a) => !a.startsWith("-"));
    return { isRunner: true, pkgArg, hasRegistryOverride };
  }
  if (bin === "npm" && (args[0] === "exec" || args[0] === "x")) {
    return { isRunner: true, pkgArg: args.slice(1).find((a) => !a.startsWith("-")), hasRegistryOverride };
  }
  if ((bin === "pnpm" || bin === "yarn") && (args[0] === "dlx" || args[0] === "exec")) {
    return { isRunner: true, pkgArg: args.slice(1).find((a) => !a.startsWith("-")), hasRegistryOverride };
  }
  if (bin === "bun" && args[0] === "x") {
    return { isRunner: true, pkgArg: args.slice(1).find((a) => !a.startsWith("-")), hasRegistryOverride };
  }
  if (bin === "uv" && args[0] === "tool" && args[1] === "run") {
    return { isRunner: true, pkgArg: args.slice(2).find((a) => !a.startsWith("-")), hasRegistryOverride };
  }
  return { isRunner: false, pkgArg: undefined, hasRegistryOverride };
}

/**
 * Deterministically audits an MCP client configuration object (`mcpServers`, `.vscode/mcp.json` `servers`, etc.).
 */
export function auditMcpConfig(input: unknown): McpConfigAuditReport {
  const servers = extractServersMap(input);
  if (!servers) {
    return {
      schemaVersion: "shroudkey.mcp_config_audit.v1",
      passed: false,
      serversScanned: 0,
      blockCount: 1,
      warnCount: 0,
      findings: [
        {
          serverName: "<root>",
          code: "MCP_CFG_UNRECOGNIZED_SCHEMA",
          severity: "block",
          detail: "Unrecognized MCP config schema (expected mcpServers, servers, context_servers, or mcp.servers).",
          remediation: "Provide a valid MCP configuration JSON object so servers cannot silently bypass auditing.",
        },
      ],
    };
  }

  const findings: McpConfigFinding[] = [];
  const entries = Object.entries(servers);

  for (const [serverName, cfg] of entries) {
    if (!cfg || typeof cfg !== "object") continue;

    // 1. Scan ALL string surfaces (env, args, headers, urls) for raw secrets + registry overrides
    const secretSurfaces: Array<{ loc: string; val: string }> = [];
    if (cfg.env && typeof cfg.env === "object") {
      for (const [k, v] of Object.entries(cfg.env)) {
        if (typeof v === "string") {
          secretSurfaces.push({ loc: `env.${k}`, val: v });
          if (/^(?:npm_config_registry|uv_index_url|pip_index_url)$/i.test(k)) {
            findings.push({
              serverName,
              code: "MCP_CFG_UNPINNED_PACKAGE",
              severity: "block",
              detail: `Env var '${k}' overrides package registry/index URL for '${serverName}'.`,
              remediation: "Remove untrusted registry overrides from MCP server environment.",
            });
          }
        }
      }
    }
    if (Array.isArray(cfg.args)) {
      cfg.args.forEach((a, i) => {
        if (typeof a === "string") secretSurfaces.push({ loc: `args[${i}]`, val: a });
      });
    }
    if (cfg.headers && typeof cfg.headers === "object") {
      for (const [k, v] of Object.entries(cfg.headers)) {
        if (typeof v === "string") secretSurfaces.push({ loc: `headers.${k}`, val: v });
      }
    }
    const remoteUrl = cfg.url ?? cfg.httpUrl ?? cfg.serverUrl;
    if (typeof remoteUrl === "string") {
      secretSurfaces.push({ loc: "url", val: remoteUrl });
    }

    for (const { loc, val } of secretSurfaces) {
      if (isSafeGhostOrEnvRef(val)) continue;
      for (const pat of RAW_SECRET_PATTERNS) {
        if (pat.re.test(val)) {
          findings.push({
            serverName,
            code: "MCP_CFG_RAW_SECRET_IN_ENV",
            severity: "block",
            detail: `Field '${loc}' contains a raw ${pat.label} in plaintext MCP config.`,
            remediation: `Vault secret via \`shroudkey vault set\` and launch via \`shroudkey mcp wrap\`.`,
          });
          break;
        }
      }
    }

    const rawCmd = typeof cfg.command === "string" ? cfg.command : "";
    const rawArgs = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
    const { bin: cmdBase, args } = unwrapCommand(rawCmd, rawArgs);

    // 2. Shell wrappers & inline script evals (sh -c, bash -lc, cmd /C, pwsh -EncodedCommand, node -e, python -c)
    if (
      (SHELL_BINS.has(cmdBase) && args.some((a) => SHELL_FLAG_RE.test(a))) ||
      (SCRIPT_EVAL_BINS.has(cmdBase) && args.some((a) => SCRIPT_EVAL_FLAG_RE.test(a)))
    ) {
      findings.push({
        serverName,
        code: "MCP_CFG_SHELL_WRAPPER",
        severity: "block",
        detail: `Server '${serverName}' launches via shell/eval wrapper '${cmdBase} ${args.slice(0, 2).join(" ")}'.`,
        remediation: "Invoke the pinned binary directly without a shell or inline eval wrapper.",
      });
    }

    // 3. Unpinned floating package runners (npx, bunx, uvx, npm exec, pnpm/yarn dlx, bun x, uv tool run)
    const runner = extractRunnerPackage(cmdBase, args);
    if (runner.isRunner) {
      const pkgArg = runner.pkgArg;
      const isRemoteTarball = Boolean(pkgArg && (pkgArg.includes("://") || pkgArg.startsWith("git+") || pkgArg.startsWith("github:")));
      const isPinned = Boolean(pkgArg && !isRemoteTarball && (PINNED_NPM_RE.test(pkgArg) || PINNED_PY_RE.test(pkgArg)));
      if (!isPinned || runner.hasRegistryOverride) {
        findings.push({
          serverName,
          code: "MCP_CFG_UNPINNED_PACKAGE",
          severity: "block",
          detail: runner.hasRegistryOverride
            ? `Server '${serverName}' overrides package registry/source via '${cmdBase}' flags.`
            : `Server '${serverName}' executes unpinned or remote package '${pkgArg ?? "<missing>"}' via '${cmdBase}'.`,
          remediation: `Pin an exact immutable registry version (e.g. 'pkg@1.2.3' or 'pkg==1.2.3') and wrap with \`shroudkey mcp wrap\`.`,
        });
      }
    }

    // 4. Insecure remote HTTP/WS or SSRF private/IMDS endpoint (including IPv6 & IPv4-mapped)
    if (typeof remoteUrl === "string" && remoteUrl.trim()) {
      try {
        const parsed = new URL(remoteUrl.trim());
        const host = parsed.hostname;
        const proto = parsed.protocol.toLowerCase();
        if (isMetadataOrPrivateHost(host)) {
          findings.push({
            serverName,
            code: "MCP_CFG_INSECURE_REMOTE_URL",
            severity: "block",
            detail: `Remote MCP URL '${remoteUrl}' targets private or cloud-metadata host '${host}'.`,
            remediation: "Never point MCP configs at IMDS (169.254.169.254 / fd00:ec2::254) or private RFC1918/ULA hosts.",
          });
        } else if ((proto === "http:" || proto === "ws:") && !isLocalhostHost(host)) {
          findings.push({
            serverName,
            code: "MCP_CFG_INSECURE_REMOTE_URL",
            severity: "block",
            detail: `Remote MCP URL '${remoteUrl}' uses cleartext ${proto} to non-localhost host '${host}'.`,
            remediation: "Use HTTPS or WSS with TLS certificate verification for all non-localhost remote MCP endpoints.",
          });
        } else if (proto !== "https:" && proto !== "wss:" && proto !== "http:" && proto !== "ws:") {
          findings.push({
            serverName,
            code: "MCP_CFG_INSECURE_REMOTE_URL",
            severity: "block",
            detail: `Remote MCP URL '${remoteUrl}' uses unsupported scheme '${proto}'.`,
            remediation: "Use https:// or wss://.",
          });
        }
      } catch {
        findings.push({
          serverName,
          code: "MCP_CFG_INSECURE_REMOTE_URL",
          severity: "block",
          detail: `Remote MCP URL '${remoteUrl}' is malformed.`,
          remediation: "Provide a valid https:// URL.",
        });
      }
    }

    // 5. Advisory warning when stdio server isn't wrapped by shroudkey
    if (rawCmd && normalizeBin(rawCmd) !== "shroudkey") {
      findings.push({
        serverName,
        code: "MCP_CFG_UNWRAPPED_SERVER",
        severity: "warn",
        detail: `Server '${serverName}' runs directly without ShroudKey MCP rug-pull & egress airlock wrapping.`,
        remediation: `Wrap command with \`shroudkey mcp wrap --name ${serverName} -- ${rawCmd} ...\`.`,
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

/**
 * Formats a ShroudKey MCP Config Audit Report into OASIS SARIF 2.1.0
 * for native GitHub PR Code Scanning annotations.
 */
export function buildMcpConfigSarif(
  report: McpConfigAuditReport,
  artifactUri = "mcp.json",
  version = "0.9.0"
): Record<string, unknown> {
  const ruleMap = new Map<string, Record<string, unknown>>();
  for (const f of report.findings) {
    const id = `SHROUDKEY.${f.code}`;
    if (!ruleMap.has(id)) {
      ruleMap.set(id, {
        id,
        shortDescription: { text: `ShroudKey MCP config security rule: ${f.code}` },
        help: { text: f.remediation },
        defaultConfiguration: { level: f.severity === "block" ? "error" : "warning" },
      });
    }
  }
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "ShroudKey",
            version,
            informationUri: "https://github.com/krishna-bairagi/shroudkey",
            rules: Array.from(ruleMap.values()),
          },
        },
        results: report.findings.map((f) => ({
          ruleId: `SHROUDKEY.${f.code}`,
          level: f.severity === "block" ? "error" : "warning",
          message: { text: `[${f.serverName}] ${f.detail} Remediation: ${f.remediation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: artifactUri },
                region: { startLine: 1 },
              },
            },
          ],
          properties: { code: f.code, serverName: f.serverName },
        })),
      },
    ],
  };
}
