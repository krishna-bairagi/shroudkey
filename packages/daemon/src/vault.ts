/**
 * AES-256-GCM + scrypt encrypted local secret vault with 0o600 permissions,
 * `.env` importer, provider auto-scope defaults, and persistent Ed25519 receipt keys.
 */

import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { createCipheriv, createDecipheriv, createHash, randomBytes, scryptSync } from "node:crypto";
import {
  GhostBroker,
  detectSecretProvider,
  generateEd25519KeyPair,
  type Ed25519KeyPairPem,
  type SecretProvider,
  type SecretRouteScope,
  type SecretRule,
} from "@shroudkey/core";

export interface VaultSecretPayload {
  rule: SecretRule;
  realValue: string;
}

interface VaultEnvelopeV1 {
  version: 1;
  kdf: "scrypt";
  saltHex: string;
  ivHex: string;
  authTagHex: string;
  ciphertextBase64: string;
}

interface DecryptedVaultState {
  secrets: Record<string, VaultSecretPayload>;
  signingKeys: Ed25519KeyPairPem;
}

/**
 * Resolve an isolated per-project ShroudKey state directory OUTSIDE the agent's workspace
 * (e.g. `~/.shroudkey/projects/<sha256(cwd)[:16]>`) so the vault, master key, SQLite flight DB,
 * and Shadow-Git checkpoints can NEVER be read or tampered with inside the workspace!
 */
export function resolveExternalStateDir(workspaceDir: string): string {
  const override = process.env["SHROUDKEY_HOME"];
  const root = override ? resolve(override) : join(homedir(), ".shroudkey");
  const slug = createHash("sha256").update(resolve(workspaceDir)).digest("hex").slice(0, 16);
  const dir = join(root, "projects", slug);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

export function defaultScopesForProvider(provider: SecretProvider): {
  scopes: SecretRouteScope[];
  routeSlug?: string;
  upstreamBaseUrl?: string;
} {
  switch (provider) {
    case "anthropic":
      return {
        routeSlug: "anthropic",
        upstreamBaseUrl: "https://api.anthropic.com",
        scopes: [
          {
            host: "api.anthropic.com",
            methods: ["GET", "POST"],
            pathPrefixes: ["/v1/"],
            headers: ["x-api-key", "authorization"],
          },
        ],
      };
    case "openai":
      return {
        routeSlug: "openai",
        upstreamBaseUrl: "https://api.openai.com",
        scopes: [
          {
            host: "api.openai.com",
            methods: ["GET", "POST"],
            pathPrefixes: ["/v1/"],
            headers: ["authorization"],
          },
        ],
      };
    case "stripe_live":
    case "stripe_test":
      return {
        routeSlug: "stripe",
        upstreamBaseUrl: "https://api.stripe.com",
        scopes: [
          {
            host: "api.stripe.com",
            methods: ["GET", "POST"],
            pathPrefixes: ["/v1/"],
            headers: ["authorization"],
            holdOnWrite: provider === "stripe_live",
          },
        ],
      };
    case "github":
      return {
        routeSlug: "github",
        upstreamBaseUrl: "https://api.github.com",
        scopes: [
          {
            host: "api.github.com",
            methods: ["GET", "POST", "PATCH"],
            pathPrefixes: ["/repos/", "/user", "/graphql"],
            headers: ["authorization"],
            holdOnWrite: true,
          },
        ],
      };
    case "aws_access_key":
    case "aws_secret_key":
      // Pinned to exact service host (NOT *.amazonaws.com!), headers=[] so AWS keys are NEVER string-hydrated (SigV4 only!)
      return {
        routeSlug: "aws",
        upstreamBaseUrl: "https://sts.amazonaws.com",
        scopes: [
          {
            host: "sts.amazonaws.com",
            methods: ["GET", "POST"],
            pathPrefixes: ["/"],
            headers: [],
            awsRegion: "us-east-1",
            awsService: "sts",
            holdOnWrite: true,
          },
        ],
      };
    default:
      return { scopes: [] };
  }
}

export function parseDotEnv(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const stripped = line.startsWith("export ") ? line.slice(7).trim() : line;
    const eq = stripped.indexOf("=");
    if (eq <= 0) continue;
    const key = stripped.slice(0, eq).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
    let val = stripped.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    if (val) out[key] = val;
  }
  return out;
}

export class LocalVault {
  private readonly vaultPath: string;
  private readonly passphrase: string;
  private state: DecryptedVaultState | null = null;

  constructor(baseDir: string, passphrase?: string) {
    this.vaultPath = join(baseDir, "vault.enc.json");
    // In local dev without interactive TTY, derive or read machine-local key file (0o600)
    if (passphrase && passphrase.length > 0) {
      this.passphrase = passphrase;
    } else {
      const keyFile = join(baseDir, ".master.key");
      mkdirSync(baseDir, { recursive: true, mode: 0o700 });
      if (existsSync(keyFile)) {
        this.passphrase = readFileSync(keyFile, "utf8").trim();
      } else {
        const generated = randomBytes(32).toString("hex");
        writeFileSync(keyFile, generated + "\n", { encoding: "utf8", mode: 0o600 });
        try {
          chmodSync(keyFile, 0o600);
        } catch {
          // ignore on non-POSIX
        }
        this.passphrase = generated;
      }
    }
  }

  get path(): string {
    return this.vaultPath;
  }

  async load(): Promise<DecryptedVaultState> {
    if (this.state) return this.state;
    if (!existsSync(this.vaultPath)) {
      const signingKeys = await generateEd25519KeyPair();
      this.state = { secrets: {}, signingKeys };
      this.save();
      return this.state;
    }

    const raw = JSON.parse(readFileSync(this.vaultPath, "utf8")) as VaultEnvelopeV1;
    if (raw.version !== 1 || raw.kdf !== "scrypt") {
      throw new Error(`Unsupported vault format in ${this.vaultPath}`);
    }
    const key = scryptSync(this.passphrase, Buffer.from(raw.saltHex, "hex"), 32);
    const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(raw.ivHex, "hex"));
    decipher.setAuthTag(Buffer.from(raw.authTagHex, "hex"));
    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(raw.ciphertextBase64, "base64")),
      decipher.final(),
    ]).toString("utf8");
    this.state = JSON.parse(decrypted) as DecryptedVaultState;
    return this.state;
  }

  save(): void {
    if (!this.state) return;
    mkdirSync(dirname(this.vaultPath), { recursive: true, mode: 0o700 });
    const salt = randomBytes(16);
    const iv = randomBytes(12);
    const key = scryptSync(this.passphrase, salt, 32);
    const cipher = createCipheriv("aes-256-gcm", key, iv);
    const ciphertext = Buffer.concat([
      cipher.update(JSON.stringify(this.state), "utf8"),
      cipher.final(),
    ]);
    const envelope: VaultEnvelopeV1 = {
      version: 1,
      kdf: "scrypt",
      saltHex: salt.toString("hex"),
      ivHex: iv.toString("hex"),
      authTagHex: cipher.getAuthTag().toString("hex"),
      ciphertextBase64: ciphertext.toString("base64"),
    };
    // Atomic temp-file write + renameSync with 0o600 permissions so crashes NEVER corrupt the vault!
    const tmpPath = `${this.vaultPath}.tmp.${process.pid}.${Date.now()}`;
    writeFileSync(tmpPath, JSON.stringify(envelope, null, 2) + "\n", {
      encoding: "utf8",
      mode: 0o600,
    });
    try {
      chmodSync(tmpPath, 0o600);
    } catch {
      // ignore
    }
    renameSync(tmpPath, this.vaultPath);
    try {
      chmodSync(this.vaultPath, 0o600);
    } catch {
      // ignore
    }
  }

  async setSecret(name: string, realValue: string, customRule?: Partial<SecretRule>): Promise<SecretRule> {
    const st = await this.load();
    const provider = customRule?.provider ?? detectSecretProvider(name, realValue);
    const defaults = defaultScopesForProvider(provider);
    const rule: SecretRule = {
      name,
      provider,
      scopes: customRule?.scopes ?? defaults.scopes,
      routeSlug: customRule?.routeSlug ?? defaults.routeSlug,
      upstreamBaseUrl: customRule?.upstreamBaseUrl ?? defaults.upstreamBaseUrl,
    };
    st.secrets[name] = { rule, realValue };
    this.save();
    return rule;
  }

  async importDotEnvFile(envFilePath: string): Promise<SecretRule[]> {
    const parsed = parseDotEnv(readFileSync(envFilePath, "utf8"));
    const rules: SecretRule[] = [];
    for (const [k, v] of Object.entries(parsed)) {
      rules.push(await this.setSecret(k, v));
    }
    return rules;
  }

  async removeSecret(name: string): Promise<boolean> {
    const st = await this.load();
    if (!(name in st.secrets)) return false;
    delete st.secrets[name];
    this.save();
    return true;
  }

  async listRules(): Promise<SecretRule[]> {
    const st = await this.load();
    return Object.values(st.secrets).map((s) => s.rule);
  }

  async getSigningKeys(): Promise<Ed25519KeyPairPem> {
    const st = await this.load();
    return st.signingKeys;
  }

  /** Hydrate an in-memory GhostBroker from the encrypted vault (merging optional policy scope overrides). */
  async hydrateBroker(policyRules: SecretRule[] = []): Promise<GhostBroker> {
    const st = await this.load();
    const policyMap = new Map(policyRules.map((r) => [r.name, r]));
    const broker = new GhostBroker();
    for (const [name, payload] of Object.entries(st.secrets)) {
      const mergedRule = policyMap.get(name) ?? payload.rule;
      await broker.registerSecret(mergedRule, payload.realValue);
    }
    return broker;
  }
}
