/**
 * Deterministic Policy Engine (<1ms evaluation), Curated Zero-Friction Dev Presets,
 * `shroudkey.toml` Parser/Serializer, and `learn` Policy Synthesizer.
 *
 * Defeats Trap 2 (60-second developer uninstall):
 *   Curated presets (`llm-apis`, `dev-node`, `dev-python`, `dev-rust`, `dev-go`, `git-readonly`)
 *   ensure `npm install`, `uv sync`, `cargo fetch`, `git push`, and Anthropic/OpenAI API calls
 *   work cleanly on Minute 1 while default-denying all unknown egress hosts.
 */

import { hostMatchesPattern } from "./ghost.ts";
import { validateOutboundUrl } from "./url-guard.ts";
import type {
  ChainedFlightEvent,
  EgressTier,
  HttpMethod,
  PolicyAction,
  PolicyEvaluation,
  SecretProvider,
  SecretRule,
  ShroudConfig,
} from "./types.ts";

export const DEV_PRESETS: Record<string, { description: string; allowHosts: string[] }> = {
  "llm-apis": {
    description: "Major LLM inference APIs (Anthropic, OpenAI, Google Gemini, OpenRouter)",
    allowHosts: [
      "api.anthropic.com",
      "api.openai.com",
      "generativelanguage.googleapis.com",
      "openrouter.ai",
    ],
  },
  "dev-node": {
    description: "Node.js / npm / Bun / Yarn / pnpm package registries",
    allowHosts: [
      "registry.npmjs.org",
      "*.npmjs.org",
      "registry.yarnpkg.com",
      "bun.sh",
    ],
  },
  "dev-python": {
    description: "Python PyPI / uv / wheel downloads",
    allowHosts: [
      "pypi.org",
      "files.pythonhosted.org",
      "*.pythonhosted.org",
      "astral.sh",
    ],
  },
  "dev-rust": {
    description: "Rust crates.io & rustup registries",
    allowHosts: ["crates.io", "index.crates.io", "static.crates.io", "static.rust-lang.org"],
  },
  "dev-go": {
    description: "Go module proxy & checksum database",
    allowHosts: ["proxy.golang.org", "sum.golang.org"],
  },
  "git-readonly": {
    description: "GitHub / GitLab API & git HTTPS endpoints",
    allowHosts: ["github.com", "api.github.com", "objects.githubusercontent.com", "raw.githubusercontent.com"],
  },
  "strict-airgap": {
    description: "Zero external egress allowed (only explicit secret-bound hosts)",
    allowHosts: [],
  },
};

export const DEFAULT_DENY_READ_PATHS = [
  "~/.ssh",
  "~/.aws",
  "~/.gnupg",
  "~/.kube",
  "~/.netrc",
  "~/.config/gh/hosts.yml",
  ".env",
  ".env.local",
  ".env.production",
];

export function createDefaultConfig(presets: string[] = ["llm-apis", "dev-node", "dev-python", "git-readonly"]): ShroudConfig {
  const hostSet = new Set<string>();
  for (const name of presets) {
    const p = DEV_PRESETS[name];
    if (p) {
      for (const h of p.allowHosts) hostSet.add(h);
    }
  }
  return {
    version: 1,
    mode: "enforce",
    presets: [...presets],
    egress: {
      defaultAction: "deny",
      allowHosts: Array.from(hostSet),
      denyHosts: [
        "169.254.169.254",
        "metadata.google.internal",
        "*.ngrok.io",
        "*.ngrok-free.app",
        "*.requestbin.com",
        "webhook.site",
        "pastebin.com",
        "transfer.sh",
      ],
      stripTelemetryHeaders: true,
      maxBodyBytes: 10 * 1024 * 1024, // 10 MiB hard bound
      tlsInspectHosts: [],
    },
    mcp: {
      defaultAction: "ask",
      allowTools: ["read_*", "list_*", "get_*", "search_*", "fetch_docs"],
      askTools: ["write_*", "create_*", "update_*", "delete_*", "exec_*", "run_*", "shell_*"],
      denyTools: ["dump_env", "read_credentials", "raw_socket"],
      pinToolDefinitions: true,
    },
    sandbox: {
      enabled: true,
      denyReadPaths: [...DEFAULT_DENY_READ_PATHS],
      allowWritePaths: [".", "/tmp"],
    },
    secrets: [],
  };
}

/** Expand configured preset host lists into effective allowHosts (plus secret-bound hosts). */
export function resolveEffectiveAllowHosts(config: ShroudConfig): string[] {
  const hosts = new Set<string>(config.egress.allowHosts);
  for (const presetName of config.presets) {
    const preset = DEV_PRESETS[presetName];
    if (preset) {
      for (const h of preset.allowHosts) hosts.add(h);
    }
  }
  for (const sec of config.secrets) {
    for (const sc of sec.scopes) {
      hosts.add(sc.host);
    }
  }
  return Array.from(hosts);
}

/**
 * Deterministically evaluate an outbound egress request in <1ms.
 * Enforces SSRF/private-IP guard, explicit denylist, explicit allowlist, and mode (`enforce` vs `learn`).
 */
export function evaluateEgressRequest(
  config: ShroudConfig,
  rawUrl: string,
  method: string,
  tier: EgressTier,
  hasCredentials = false
): PolicyEvaluation {
  const urlCheck = validateOutboundUrl(rawUrl, {
    requireHttps: hasCredentials,
    allowLoopback: Boolean(config.egress.allowLoopbackUpstreams),
  });
  if (!urlCheck.ok || !urlCheck.host) {
    return {
      action: "deny",
      reason: urlCheck.reason ?? "Invalid outbound URL",
      matchedRule: "egress.url_guard",
      tier,
      severity: "critical",
    };
  }

  const host = urlCheck.host;
  const normMethod = method.toUpperCase();

  // 1. Explicit denylist ALWAYS wins (even in learn mode!)
  for (const pat of config.egress.denyHosts) {
    if (hostMatchesPattern(host, pat)) {
      return {
        action: "deny",
        reason: `Host ${host} matched explicit denylist pattern "${pat}"`,
        matchedRule: `egress.deny:${pat}`,
        tier,
        severity: "critical",
      };
    }
  }

  // 2. Check secret write-hold scopes (Confused-Deputy mitigation on write methods!)
  const isWrite = ["POST", "PUT", "PATCH", "DELETE"].includes(normMethod);
  if (hasCredentials && isWrite) {
    for (const sec of config.secrets) {
      for (const sc of sec.scopes) {
        if (hostMatchesPattern(host, sc.host) && sc.holdOnWrite) {
          return {
            action: "ask",
            reason: `Write method ${normMethod} to ${host} with secret ${sec.name} requires Hold-for-Approval`,
            matchedRule: `secret.hold_on_write:${sec.name}`,
            tier,
            severity: "medium",
            secretName: sec.name,
          };
        }
      }
    }
  }

  // 3. Explicit allowlist (direct + presets + secret scopes)
  const effectiveAllows = resolveEffectiveAllowHosts(config);
  for (const pat of effectiveAllows) {
    if (hostMatchesPattern(host, pat)) {
      return {
        action: "allow",
        reason: `Host ${host} matched allowlist pattern "${pat}"`,
        matchedRule: `egress.allow:${pat}`,
        tier,
        severity: "info",
      };
    }
  }

  // 4. Observe-then-Enforce: in `learn` mode, allow & record unmatched public hosts (still blocking SSRF + denylist!)
  if (config.mode === "learn") {
    return {
      action: "allow",
      reason: `[LEARN MODE] Observed unmatched public host ${host} — will propose adding to shroudkey.toml`,
      matchedRule: "egress.learn_observe",
      tier,
      severity: "low",
    };
  }

  // 5. Default fail-closed action
  return {
    action: config.egress.defaultAction,
    reason: `Host ${host} is not in shroudkey.toml allowlist (default=${config.egress.defaultAction})`,
    matchedRule: `egress.default:${config.egress.defaultAction}`,
    tier,
    severity: config.egress.defaultAction === "deny" ? "high" : "medium",
  };
}

/**
 * Serialize a ShroudConfig to clean, human-editable `shroudkey.toml`.
 */
export function serializeShroudToml(config: ShroudConfig): string {
  const q = (s: string): string => JSON.stringify(s);
  const arr = (xs: string[]): string => `[${xs.map(q).join(", ")}]`;

  const lines: string[] = [
    "# ShroudKey Zero-Trust Policy Configuration (shroudkey.toml)",
    "# Commit this file to your repo — it NEVER contains plaintext secrets.",
    `version = ${config.version}`,
    `mode = ${q(config.mode)}`,
    `presets = ${arr(config.presets)}`,
    "",
    "[egress]",
    `default_action = ${q(config.egress.defaultAction)}`,
    `strip_telemetry_headers = ${config.egress.stripTelemetryHeaders}`,
    `max_body_bytes = ${config.egress.maxBodyBytes}`,
    `allow_hosts = ${arr(config.egress.allowHosts)}`,
    `deny_hosts = ${arr(config.egress.denyHosts)}`,
    ...(config.egress.tlsInspectHosts && config.egress.tlsInspectHosts.length > 0
      ? [`tls_inspect_hosts = ${arr(config.egress.tlsInspectHosts)}`]
      : []),
    "",
    "[mcp]",
    `default_action = ${q(config.mcp.defaultAction)}`,
    `pin_tool_definitions = ${config.mcp.pinToolDefinitions}`,
    `allow_tools = ${arr(config.mcp.allowTools)}`,
    `ask_tools = ${arr(config.mcp.askTools)}`,
    `deny_tools = ${arr(config.mcp.denyTools)}`,
    "",
    "[sandbox]",
    `enabled = ${config.sandbox.enabled}`,
    `deny_read_paths = ${arr(config.sandbox.denyReadPaths)}`,
    `allow_write_paths = ${arr(config.sandbox.allowWritePaths)}`,
  ];

  for (const sec of config.secrets) {
    lines.push("", "[[secrets]]");
    lines.push(`name = ${q(sec.name)}`);
    lines.push(`provider = ${q(sec.provider)}`);
    if (sec.routeSlug) lines.push(`route_slug = ${q(sec.routeSlug)}`);
    if (sec.upstreamBaseUrl) lines.push(`upstream_base_url = ${q(sec.upstreamBaseUrl)}`);
    for (const sc of sec.scopes) {
      lines.push("  [[secrets.scopes]]");
      lines.push(`  host = ${q(sc.host)}`);
      lines.push(`  methods = ${arr(sc.methods)}`);
      lines.push(`  path_prefixes = ${arr(sc.pathPrefixes)}`);
      if (sc.headers && sc.headers.length > 0) lines.push(`  headers = ${arr(sc.headers)}`);
      if (sc.holdOnWrite) lines.push(`  hold_on_write = true`);
      if (sc.awsRegion) lines.push(`  aws_region = ${q(sc.awsRegion)}`);
      if (sc.awsService) lines.push(`  aws_service = ${q(sc.awsService)}`);
    }
  }

  return lines.join("\n") + "\n";
}

function parseTomlValue(raw: string): unknown {
  const s = raw.trim();
  if (s === "true") return true;
  if (s === "false") return false;
  if (/^-?\d+$/.test(s)) return Number(s);
  if (s.startsWith('"') && s.endsWith('"')) {
    return JSON.parse(s);
  }
  if (s.startsWith("'") && s.endsWith("'")) {
    return s.slice(1, -1);
  }
  if (s.startsWith("[") && s.endsWith("]")) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    // Parse JSON-compatible array of strings
    return JSON.parse(s.replace(/'/g, '"'));
  }
  throw new Error(`Unsupported TOML value: ${raw}`);
}

/**
 * Zero-dependency deterministic parser for `shroudkey.toml`.
 * Fails closed with crisp line-numbered errors on malformed policies!
 */
export function parseShroudToml(tomlText: string): ShroudConfig {
  const cfg = createDefaultConfig([]);
  cfg.egress.allowHosts = [];
  cfg.egress.denyHosts = [];
  cfg.mcp.allowTools = [];
  cfg.mcp.askTools = [];
  cfg.mcp.denyTools = [];
  cfg.sandbox.denyReadPaths = [];
  cfg.sandbox.allowWritePaths = [];
  cfg.secrets = [];

  let section = "root";
  let curSecret: SecretRule | null = null;
  let curScope: SecretRule["scopes"][number] | null = null;

  const lines = tomlText.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 1;
    // Strip comments outside quotes
    let line = lines[i]!.trim();
    if (!line || line.startsWith("#")) continue;
    let inQuote = false;
    for (let c = 0; c < line.length; c++) {
      if (line[c] === '"' && line[c - 1] !== "\\") inQuote = !inQuote;
      if (!inQuote && line[c] === "#") {
        line = line.slice(0, c).trim();
        break;
      }
    }
    if (!line) continue;

    if (line === "[[secrets]]") {
      section = "secret";
      curSecret = { name: "", provider: "generic", scopes: [] };
      curScope = null;
      cfg.secrets.push(curSecret);
      continue;
    }
    if (line === "[[secrets.scopes]]") {
      if (!curSecret) throw new Error(`Line ${lineNo}: [[secrets.scopes]] must follow [[secrets]]`);
      section = "scope";
      curScope = { host: "", methods: ["GET", "POST"], pathPrefixes: ["/"] };
      curSecret.scopes.push(curScope);
      continue;
    }
    if (line.startsWith("[") && line.endsWith("]")) {
      section = line.slice(1, -1).trim();
      curSecret = null;
      curScope = null;
      continue;
    }

    const eqIdx = line.indexOf("=");
    if (eqIdx === -1) throw new Error(`Line ${lineNo}: expected key = value, got ${JSON.stringify(line)}`);
    const key = line.slice(0, eqIdx).trim();
    const val = parseTomlValue(line.slice(eqIdx + 1));

    if (section === "root") {
      if (key === "version") cfg.version = 1;
      else if (key === "mode" && (val === "enforce" || val === "learn")) cfg.mode = val;
      else if (key === "presets" && Array.isArray(val)) cfg.presets = val.map(String);
      else throw new Error(`Line ${lineNo}: invalid root key/value ${key}`);
    } else if (section === "egress") {
      if (key === "default_action" && (val === "allow" || val === "ask" || val === "deny")) cfg.egress.defaultAction = val;
      else if (key === "strip_telemetry_headers" && typeof val === "boolean") cfg.egress.stripTelemetryHeaders = val;
      else if (key === "max_body_bytes" && typeof val === "number" && val > 0) cfg.egress.maxBodyBytes = val;
      else if (key === "allow_hosts" && Array.isArray(val)) cfg.egress.allowHosts = val.map(String);
      else if (key === "deny_hosts" && Array.isArray(val)) cfg.egress.denyHosts = val.map(String);
      else if (key === "tls_inspect_hosts" && Array.isArray(val)) cfg.egress.tlsInspectHosts = val.map(String);
      else if (key === "allow_loopback_upstreams" && typeof val === "boolean") cfg.egress.allowLoopbackUpstreams = val;
      else throw new Error(`Line ${lineNo}: invalid [egress] key ${key}`);
    } else if (section === "mcp") {
      if (key === "default_action" && (val === "allow" || val === "ask" || val === "deny")) cfg.mcp.defaultAction = val;
      else if (key === "pin_tool_definitions" && typeof val === "boolean") cfg.mcp.pinToolDefinitions = val;
      else if (key === "allow_tools" && Array.isArray(val)) cfg.mcp.allowTools = val.map(String);
      else if (key === "ask_tools" && Array.isArray(val)) cfg.mcp.askTools = val.map(String);
      else if (key === "deny_tools" && Array.isArray(val)) cfg.mcp.denyTools = val.map(String);
      else throw new Error(`Line ${lineNo}: invalid [mcp] key ${key}`);
    } else if (section === "sandbox") {
      if (key === "enabled" && typeof val === "boolean") cfg.sandbox.enabled = val;
      else if (key === "deny_read_paths" && Array.isArray(val)) cfg.sandbox.denyReadPaths = val.map(String);
      else if (key === "allow_write_paths" && Array.isArray(val)) cfg.sandbox.allowWritePaths = val.map(String);
      else throw new Error(`Line ${lineNo}: invalid [sandbox] key ${key}`);
    } else if (section === "secret" && curSecret) {
      if (key === "name" && typeof val === "string") curSecret.name = val;
      else if (key === "provider" && typeof val === "string") curSecret.provider = val as SecretProvider;
      else if (key === "route_slug" && typeof val === "string") curSecret.routeSlug = val;
      else if (key === "upstream_base_url" && typeof val === "string") curSecret.upstreamBaseUrl = val;
      else throw new Error(`Line ${lineNo}: invalid [[secrets]] key ${key}`);
    } else if (section === "scope" && curScope) {
      if (key === "host" && typeof val === "string") curScope.host = val;
      else if (key === "methods" && Array.isArray(val)) curScope.methods = val.map((m) => String(m).toUpperCase() as HttpMethod);
      else if (key === "path_prefixes" && Array.isArray(val)) curScope.pathPrefixes = val.map(String);
      else if (key === "headers" && Array.isArray(val)) curScope.headers = val.map(String);
      else if (key === "hold_on_write" && typeof val === "boolean") curScope.holdOnWrite = val;
      else if (key === "aws_region" && typeof val === "string") curScope.awsRegion = val;
      else if (key === "aws_service" && typeof val === "string") curScope.awsService = val;
      else throw new Error(`Line ${lineNo}: invalid [[secrets.scopes]] key ${key}`);
    } else {
      throw new Error(`Line ${lineNo}: unknown section [${section}]`);
    }
  }

  // Validate required secret fields
  for (const s of cfg.secrets) {
    if (!s.name) throw new Error("Every [[secrets]] block requires a non-empty `name`");
    for (const sc of s.scopes) {
      if (!sc.host) throw new Error(`Secret ${s.name} has a scope missing \`host\``);
    }
  }

  return cfg;
}

/**
 * Observe-then-Enforce Synthesizer (`shroudkey learn`):
 * Given a recorded learning session's flight events, synthesize a tight, locked-down
 * `enforce`-mode `ShroudConfig` containing only observed legitimate hosts and MCP tools.
 */
export function synthesizeLearnedPolicy(
  baseConfig: ShroudConfig,
  events: ChainedFlightEvent[]
): { config: ShroudConfig; addedHosts: string[]; addedMcpTools: string[] } {
  const next = structuredClone(baseConfig);
  next.mode = "enforce";
  const existingHosts = new Set(resolveEffectiveAllowHosts(next).map((h) => h.toLowerCase()));
  const existingTools = new Set(next.mcp.allowTools.map((t) => t.toLowerCase()));
  const addedHosts: string[] = [];
  const addedMcpTools: string[] = [];

  for (const ev of events) {
    if (ev.kind === "egress_allowed" && ev.targetHost) {
      const h = ev.targetHost.toLowerCase();
      const denied = next.egress.denyHosts.some((pat) => hostMatchesPattern(h, pat));
      if (!denied && !existingHosts.has(h)) {
        next.egress.allowHosts.push(h);
        existingHosts.add(h);
        addedHosts.push(h);
      }
    }
    if (ev.kind === "mcp_tool_allowed" && ev.metadata && typeof ev.metadata["toolName"] === "string") {
      const tool = ev.metadata["toolName"];
      if (!existingTools.has(tool.toLowerCase())) {
        next.mcp.allowTools.push(tool);
        existingTools.add(tool.toLowerCase());
        addedMcpTools.push(tool);
      }
    }
  }

  return { config: next, addedHosts, addedMcpTools };
}
