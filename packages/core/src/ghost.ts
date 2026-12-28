/**
 * Format-preserving Ghost-Token synthesizer, vault registry, outbound hydration,
 * and bidirectional response secret scrubber.
 *
 * Core security invariant:
 *   The agent process, its child shells, its MCP servers, and its LLM prompt context
 *   NEVER hold a real secret. They only hold format-valid ghost tokens (`sk-ant-api03-SHRD...`,
 *   `sk_test_SHRD...`, `ghp_SHRD...`, `AKIA...`) that pass client SDK regex checks cleanly
 *   and are hydrated strictly at the outbound proxy boundary for explicitly bound routes.
 */

import type { GhostTokenRecord, SecretProvider, SecretRouteScope, SecretRule } from "./types.ts";

const ALPHANUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const UPPER_ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const URLSAFE = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";

function randomChars(length: number, alphabet: string): string {
  const out: string[] = [];
  const limit = Math.floor(256 / alphabet.length) * alphabet.length;
  const buf = new Uint8Array(length * 2);
  while (out.length < length) {
    crypto.getRandomValues(buf);
    for (let i = 0; i < buf.length && out.length < length; i++) {
      const byte = buf[i]!;
      if (byte < limit) {
        out.push(alphabet[byte % alphabet.length]!);
      }
    }
  }
  return out.join("");
}

/** Infer the secret provider format from env var name and/or raw value prefix. */
export function detectSecretProvider(name: string, realValue?: string): SecretProvider {
  const upper = name.toUpperCase();
  const val = realValue ?? "";
  if (val.startsWith("sk-ant-") || upper.includes("ANTHROPIC")) return "anthropic";
  if (val.startsWith("sk-proj-") || val.startsWith("sk-svcacct-") || upper.includes("OPENAI")) return "openai";
  if (val.startsWith("sk_live_") || val.startsWith("rk_live_")) return "stripe_live";
  if (val.startsWith("sk_test_") || val.startsWith("rk_test_") || upper.includes("STRIPE")) return "stripe_test";
  if (
    val.startsWith("ghp_") ||
    val.startsWith("gho_") ||
    val.startsWith("github_pat_") ||
    upper.includes("GITHUB") ||
    upper === "GH_TOKEN"
  ) {
    return "github";
  }
  if (/^AKIA[0-9A-Z]{16}$/.test(val) || upper === "AWS_ACCESS_KEY_ID") return "aws_access_key";
  if (upper === "AWS_SECRET_ACCESS_KEY") return "aws_secret_key";
  return "generic";
}

/**
 * Mint a cryptographically random, format-preserving ghost token that passes SDK format
 * validation while carrying a recognizable ShroudKey marker (`SHRD`) for fast scanning.
 */
export function mintGhostToken(provider: SecretProvider, realValueLength?: number): string {
  switch (provider) {
    case "anthropic": {
      const targetLen = Math.max(48, Math.min(realValueLength ?? 96, 120));
      const prefix = "sk-ant-api03-SHRD";
      return prefix + randomChars(Math.max(24, targetLen - prefix.length), URLSAFE);
    }
    case "openai": {
      const targetLen = Math.max(48, Math.min(realValueLength ?? 64, 120));
      const prefix = "sk-proj-SHRD";
      return prefix + randomChars(Math.max(24, targetLen - prefix.length), URLSAFE);
    }
    case "stripe_live": {
      const prefix = "sk_live_SHRD";
      return prefix + randomChars(24, ALPHANUM);
    }
    case "stripe_test": {
      const prefix = "sk_test_SHRD";
      return prefix + randomChars(24, ALPHANUM);
    }
    case "github": {
      // Standard classic GitHub PAT length is 40 chars: ghp_ + 36 alnum
      return "ghp_SHRD" + randomChars(32, ALPHANUM);
    }
    case "aws_access_key": {
      // Exact 20-char AWS Access Key ID shape: AKIA + 16 upper-alnum
      return "AKIASHRD" + randomChars(12, UPPER_ALNUM);
    }
    case "aws_secret_key": {
      // Exact 40-char AWS Secret Access Key shape
      return "SHRD" + randomChars(36, ALPHANUM);
    }
    case "generic":
    default: {
      return "shrd_ghost_" + randomChars(32, ALPHANUM);
    }
  }
}

export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await crypto.subtle.digest("SHA-256", copy);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export interface SecretBindingEntry {
  record: GhostTokenRecord;
  /** Stored ONLY inside the trusted broker memory; NEVER exposed to child processes. */
  realValue: string;
}

/**
 * In-memory trusted Ghost-Token Broker Registry.
 * Maps ghost tokens -> real secrets + strict route scopes, and scrubs real secrets from responses.
 */
export class GhostBroker {
  private readonly byName = new Map<string, SecretBindingEntry>();
  private readonly byGhost = new Map<string, SecretBindingEntry>();

  async registerSecret(rule: SecretRule, realValue: string, explicitGhost?: string): Promise<GhostTokenRecord> {
    if (!rule.name || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(rule.name)) {
      throw new Error(`Invalid secret environment variable name: ${JSON.stringify(rule.name)}`);
    }
    if (!realValue || !realValue.trim()) {
      throw new Error(`Secret ${rule.name} cannot be empty or whitespace`);
    }
    const ghostToken = explicitGhost ?? mintGhostToken(rule.provider, realValue.length);
    const ghostFingerprint = (await sha256Hex(ghostToken)).slice(0, 16);
    const record: GhostTokenRecord = {
      name: rule.name,
      provider: rule.provider,
      ghostToken,
      ghostFingerprint,
      scopes: rule.scopes,
      routeSlug: rule.routeSlug,
      upstreamBaseUrl: rule.upstreamBaseUrl,
      createdAt: new Date().toISOString(),
    };
    const entry: SecretBindingEntry = { record, realValue };
    // Clean up any previous ghost mapping if re-registering the same name
    const prev = this.byName.get(rule.name);
    if (prev) {
      this.byGhost.delete(prev.record.ghostToken);
    }
    this.byName.set(rule.name, entry);
    this.byGhost.set(ghostToken, entry);
    return record;
  }

  getByName(name: string): SecretBindingEntry | undefined {
    return this.byName.get(name);
  }

  getByGhost(ghostToken: string): SecretBindingEntry | undefined {
    return this.byGhost.get(ghostToken);
  }

  listPublicRecords(): GhostTokenRecord[] {
    return Array.from(this.byName.values()).map((e) => e.record);
  }

  listAllEntries(): SecretBindingEntry[] {
    return Array.from(this.byName.values());
  }

  /** Build the sanitized environment overlay containing ONLY ghost tokens (never real values). */
  buildGhostEnv(): Record<string, string> {
    const env: Record<string, string> = {};
    for (const [name, entry] of this.byName.entries()) {
      env[name] = entry.record.ghostToken;
    }
    return env;
  }

  /**
   * Check whether a specific secret is authorized to be hydrated for `(host, method, path, headerName?)`.
   *
   * Security invariants:
   *   - Rejects encoded slashes (`%2f`), backslashes, and `..` traversal in `path`.
   *   - Enforces strict segment boundaries on `pathPrefixes` (`/user` NEVER matches `/users`).
   *   - AWS secrets (`aws_access_key` / `aws_secret_key`) are NEVER string-hydrated (SigV4 re-signing only!).
   *   - Body hydration (`forBody=true`) is DENIED unless `scope.allowBodyHydration === true`.
   */
  isAuthorizedForRoute(
    entry: SecretBindingEntry,
    host: string,
    method: string,
    path: string,
    headerName?: string,
    options: { forBody?: boolean; forSigV4?: boolean } = {}
  ): { authorized: boolean; matchedScope?: SecretRouteScope; reason: string } {
    const normHost = host.toLowerCase();
    const normMethod = method.toUpperCase();
    const normPath = path.startsWith("/") ? path : `/${path}`;
    const normHeader = headerName?.toLowerCase();

    // Reject path traversal, encoded dots (%2e), and encoded slash/backslash tricks
    if (/(%2f|%5c|%2e|\\|\.\.)/i.test(normPath)) {
      return {
        authorized: false,
        reason: `Path ${normPath} contains forbidden traversal or encoded-slash sequence`,
      };
    }

    // AWS credentials MUST ONLY be used via SigV4 request re-signing, NEVER string-hydrated into headers/bodies!
    if (
      !options.forSigV4 &&
      (entry.record.provider === "aws_access_key" || entry.record.provider === "aws_secret_key")
    ) {
      return {
        authorized: false,
        reason: `AWS secret ${entry.record.name} cannot be string-hydrated (SigV4 re-signing only)`,
      };
    }

    for (const scope of entry.record.scopes) {
      if (!hostMatchesPattern(normHost, scope.host.toLowerCase())) continue;
      if (!scope.methods.map((m) => m.toUpperCase()).includes(normMethod)) {
        return {
          authorized: false,
          reason: `Method ${normMethod} is not permitted for secret ${entry.record.name} on ${normHost}`,
        };
      }
      const prefixes = scope.pathPrefixes.length > 0 ? scope.pathPrefixes : ["/"];
      const pathOk = prefixes.some((p) => {
        const clean = p.startsWith("/") ? p : `/${p}`;
        if (clean === "/") return true;
        if (normPath === clean) return true;
        const withSlash = clean.endsWith("/") ? clean : `${clean}/`;
        return normPath.startsWith(withSlash);
      });
      if (!pathOk) {
        return {
          authorized: false,
          reason: `Path ${normPath} is outside bound prefixes [${prefixes.join(", ")}] for ${entry.record.name}`,
        };
      }
      if (options.forBody) {
        if (!scope.allowBodyHydration) {
          return {
            authorized: false,
            reason: `Body hydration is disabled for ${entry.record.name} on ${normHost} (prevents prompt-echo exfiltration)`,
          };
        }
      } else if (!options.forSigV4) {
        if (!scope.headers || scope.headers.length === 0) {
          return {
            authorized: false,
            reason: `Secret ${entry.record.name} has no explicit allowed headers for ${normHost}`,
          };
        }
        if (!normHeader) {
          return {
            authorized: false,
            reason: `Header name is required to hydrate ${entry.record.name}`,
          };
        }
        const allowedHeaders = scope.headers.map((h) => h.toLowerCase());
        if (!allowedHeaders.includes(normHeader)) {
          return {
            authorized: false,
            reason: `Header ${normHeader} is not permitted for ${entry.record.name} on ${normHost}`,
          };
        }
      }
      return { authorized: true, matchedScope: scope, reason: `Matched scope ${scope.host}` };
    }
    return {
      authorized: false,
      reason: `Host ${normHost} is NOT in allowed scopes for secret ${entry.record.name}`,
    };
  }

  /**
   * Hydrate authorized ghost tokens inside a string (header or opt-in body) for a validated target route.
   * Refuses hydration and reports violations if ANY ghost token is NOT authorized for the target route!
   */
  hydrateString(
    text: string,
    host: string,
    method: string,
    path: string,
    headerName?: string,
    options: { forBody?: boolean } = {}
  ): {
    hydrated: string;
    hydratedSecrets: string[];
    blockedSecrets: Array<{ secretName: string; reason: string }>;
  } {
    let out = text;
    const hydratedSecrets: string[] = [];
    const blockedSecrets: Array<{ secretName: string; reason: string }> = [];

    for (const entry of this.byName.values()) {
      const ghost = entry.record.ghostToken;
      if (!out.includes(ghost)) continue;
      const auth = this.isAuthorizedForRoute(entry, host, method, path, headerName, {
        forBody: options.forBody,
      });
      if (!auth.authorized) {
        blockedSecrets.push({ secretName: entry.record.name, reason: auth.reason });
        continue;
      }
      out = out.split(ghost).join(entry.realValue);
      hydratedSecrets.push(entry.record.name);
    }

    return { hydrated: out, hydratedSecrets, blockedSecrets };
  }

  /**
   * Scrub any reflected real secrets AND freshly minted temporary AWS STS credentials out of
   * upstream HTTP responses / error traces before returning them to the sandboxed agent.
   */
  scrubResponseString(text: string): { scrubbed: string; scrubbedSecrets: string[] } {
    let out = text;
    const scrubbedSecrets: string[] = [];

    for (const entry of this.byName.values()) {
      const real = entry.realValue;
      const ghost = entry.record.ghostToken;
      let touched = false;

      if (out.includes(real)) {
        out = out.split(real).join(ghost);
        touched = true;
      }
      const urlEnc = encodeURIComponent(real);
      if (urlEnc !== real && out.includes(urlEnc)) {
        out = out.split(urlEnc).join(encodeURIComponent(ghost));
        touched = true;
      }
      const b64 = toBase64(real);
      if (b64.length >= 12 && out.includes(b64)) {
        out = out.split(b64).join(`[SHROUDKEY_SCRUBBED_B64:${entry.record.name}]`);
        touched = true;
      }
      if (touched) {
        scrubbedSecrets.push(entry.record.name);
      }
    }

    // Also scrub newly minted temporary STS credentials (ASIA..., SecretAccessKey, SessionToken), skipping already-scrubbed placeholders!
    const stsPatterns: Array<[RegExp, string, string]> = [
      [/\bASIA[0-9A-Z]{16}\b/g, "[SHROUDKEY_SCRUBBED_STS_KEY]", "AWS_STS_TEMP_KEY"],
      [/(<SecretAccessKey>)(?!\[SHROUDKEY_SCRUBBED\])([^<]+)(<\/SecretAccessKey>)/gi, "$1[SHROUDKEY_SCRUBBED]$3", "AWS_STS_SECRET"],
      [/(<SessionToken>)(?!\[SHROUDKEY_SCRUBBED\])([^<]+)(<\/SessionToken>)/gi, "$1[SHROUDKEY_SCRUBBED]$3", "AWS_STS_TOKEN"],
      [/("SecretAccessKey"\s*:\s*")(?!\[SHROUDKEY_SCRUBBED\])([^"]+)(")/g, "$1[SHROUDKEY_SCRUBBED]$3", "AWS_STS_SECRET"],
      [/("SessionToken"\s*:\s*")(?!\[SHROUDKEY_SCRUBBED\])([^"]+)(")/g, "$1[SHROUDKEY_SCRUBBED]$3", "AWS_STS_TOKEN"],
    ];
    for (const [re, repl, label] of stsPatterns) {
      if (re.test(out)) {
        out = out.replace(re, repl);
        if (!scrubbedSecrets.includes(label)) scrubbedSecrets.push(label);
      }
    }

    return { scrubbed: out, scrubbedSecrets };
  }
}

export function hostMatchesPattern(host: string, pattern: string): boolean {
  const h = host.toLowerCase().replace(/\.$/, "");
  const p = pattern.toLowerCase().replace(/\.$/, "");
  if (p === h) return true;
  if (p.startsWith("*.")) {
    const suffix = p.slice(1); // ".example.com"
    return h.endsWith(suffix) && h.length > suffix.length;
  }
  return false;
}

function toBase64(str: string): string {
  const bytes = new TextEncoder().encode(str);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]!);
  }
  return btoa(bin);
}
