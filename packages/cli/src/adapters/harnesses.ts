/**
 * Native coding-agent harness adapters (`claude`, `codex`, `opencode`, `agy`, `openclaw`).
 *
 * Security-hardened environment isolation (P1 #8):
 *   - Strips ALL vaulted secrets PLUS ambient host credential/socket variables
 *     (`SSH_AUTH_SOCK`, `AWS_SESSION_TOKEN`, `DATABASE_URL`, `PGPASSWORD`, `NPM_TOKEN`,
 *     and any un-vaulted `*_SECRET`, `*_TOKEN`, `*_API_KEY`, `*_PASSWORD`, `*_PRIVATE_KEY`).
 *   - Injects ONLY format-preserving ghost tokens + Tier-1 localhost BASE_URL routes.
 */

import type { GhostBroker } from "@shroudkey/core";

export type KnownHarness = "claude" | "codex" | "opencode" | "agy" | "openclaw" | "custom";

const ALWAYS_STRIP_EXACT = new Set([
  "SSH_AUTH_SOCK",
  "SSH_AGENT_PID",
  "AWS_ACCESS_KEY_ID",
  "AWS_SECRET_ACCESS_KEY",
  "AWS_SESSION_TOKEN",
  "AWS_SECURITY_TOKEN",
  "DATABASE_URL",
  "PGPASSWORD",
  "NPM_TOKEN",
  "GITHUB_TOKEN",
  "GH_TOKEN",
  "VERCEL_TOKEN",
  "OPENAI_API_KEY",
  "ANTHROPIC_API_KEY",
  "GEMINI_API_KEY",
  "STRIPE_SECRET_KEY",
]);

const SENSITIVE_SUFFIX_RE = /(?:_SECRET|_TOKEN|_API_KEY|_PASSWORD|_PASSWD|_PRIVATE_KEY|_CREDENTIAL|_CREDENTIALS)$/i;

export function detectHarnessName(command: string): KnownHarness {
  const base = command.split("/").pop()?.toLowerCase() ?? "";
  if (base.includes("claude")) return "claude";
  if (base.includes("codex")) return "codex";
  if (base.includes("opencode")) return "opencode";
  if (base === "agy" || base.includes("antigravity")) return "agy";
  if (base.includes("openclaw")) return "openclaw";
  return "custom";
}

export function buildSandboxedAgentEnv(
  baseEnv: NodeJS.ProcessEnv,
  broker: GhostBroker,
  proxyPort: number,
  options?: { publicCaCertPath?: string; publicCombinedCaBundlePath?: string }
): Record<string, string> {
  const clean: Record<string, string> = {};
  const vaultedNames = new Set(broker.listPublicRecords().map((r) => r.name));

  for (const [k, v] of Object.entries(baseEnv)) {
    if (v === undefined) continue;
    if (vaultedNames.has(k)) continue;
    if (ALWAYS_STRIP_EXACT.has(k) || SENSITIVE_SUFFIX_RE.test(k)) continue;
    clean[k] = v;
  }

  // Inject format-preserving GHOST tokens ONLY!
  const ghostEnv = broker.buildGhostEnv();
  for (const [k, v] of Object.entries(ghostEnv)) {
    clean[k] = v;
  }

  const proxyUrl = `http://127.0.0.1:${proxyPort}`;
  clean["HTTP_PROXY"] = proxyUrl;
  clean["HTTPS_PROXY"] = proxyUrl;
  clean["ALL_PROXY"] = proxyUrl;
  clean["http_proxy"] = proxyUrl;
  clean["https_proxy"] = proxyUrl;
  clean["NO_PROXY"] = "127.0.0.1,localhost";
  clean["no_proxy"] = "127.0.0.1,localhost";

  const publicRecords = broker.listPublicRecords();
  const hasProvider = (p: string): boolean => publicRecords.some((r) => r.provider === p);

  if (hasProvider("anthropic")) {
    clean["ANTHROPIC_BASE_URL"] = `${proxyUrl}/r/anthropic`;
  }
  if (hasProvider("openai")) {
    clean["OPENAI_BASE_URL"] = `${proxyUrl}/r/openai`;
  }
  if (hasProvider("stripe_live") || hasProvider("stripe_test")) {
    clean["STRIPE_API_BASE"] = `${proxyUrl}/r/stripe`;
  }
  if (hasProvider("github")) {
    clean["GITHUB_API_URL"] = `${proxyUrl}/r/github`;
  }

  if (options?.publicCaCertPath) {
    // NODE_EXTRA_CA_CERTS appends to system roots; SSL_CERT_FILE / CURL_CA_BUNDLE / REQUESTS_CA_BUNDLE
    // use the combined (system roots + project CA) bundle so non-inspected HTTPS hosts verify cleanly!
    clean["NODE_EXTRA_CA_CERTS"] = options.publicCaCertPath;
    const bundlePath = options.publicCombinedCaBundlePath ?? options.publicCaCertPath;
    clean["SSL_CERT_FILE"] = bundlePath;
    clean["REQUESTS_CA_BUNDLE"] = bundlePath;
    clean["CURL_CA_BUNDLE"] = bundlePath;
  }

  clean["SHROUDKEY_ACTIVE"] = "1";
  clean["SHROUDKEY_PROXY_PORT"] = String(proxyPort);

  return clean;
}
