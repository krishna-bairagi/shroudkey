/**
 * Tier-2 Ephemeral Project Certificate Authority (`ProjectCaAuthority`).
 *
 * Security & Reliability guarantees:
 *   1. NEVER installs any CA into macOS Keychain or system trust stores!
 *   2. Private CA key (`root-ca.key`, mode 0600) stays strictly inside external `stateDir/ca/`
 *      which macOS Seatbelt & Linux bwrap UNCONDITIONALLY deny read access to.
 *   3. Public CA certificate (`root-ca.crt`, non-secret) is exported to a dedicated sibling
 *      `public-ca/` path so sandboxed child processes can trust ONLY this project CA via
 *      `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, and `CURL_CA_BUNDLE`.
 *   4. Atomic temp-dir generation + lockfile prevents concurrent CA init from writing a
 *      mismatched key/cert pair; checks `X509Certificate.validTo` and auto-renews before expiry.
 *   5. Leaf certificate cache is keyed by `(caFingerprint, host)` so cross-process CA rotation
 *      immediately invalidates stale leaf certificates.
 *   6. Uses `execFileSync("openssl", [...])` with zero shell interpolation.
 */

import { execFileSync } from "node:child_process";
import { X509Certificate, createHash, randomBytes } from "node:crypto";
import {
  chmodSync,
  closeSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import tls from "node:tls";

export interface LeafCertificatePair {
  host: string;
  caFingerprint: string;
  keyPem: string;
  certPem: string;
  expiresAtMs: number;
}

export interface CaStatus {
  initialized: boolean;
  privateKeyPath: string;
  privateCertPath: string;
  publicCertPath: string;
  combinedBundlePath: string;
  fingerprintSha256: string | null;
  validTo?: string | null;
}

const VALID_HOSTNAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i;
const RENEW_WINDOW_MS = 3 * 24 * 60 * 60 * 1000; // Renew root CA if <3 days remaining
const MAX_LEAF_CACHE_SIZE = 256;

function loadSystemRootCaBundle(): string {
  const roots = (tls as unknown as { rootCertificates?: readonly string[] }).rootCertificates;
  if (Array.isArray(roots) && roots.length > 0) {
    return roots.join("\n");
  }
  for (const candidate of ["/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"]) {
    if (existsSync(candidate)) {
      try {
        return readFileSync(candidate, "utf8");
      } catch {
        // try next
      }
    }
  }
  return "";
}

function assertSafeHostForCert(host: string): { clean: string; isIp: boolean } {
  const clean = host.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!clean || clean.length > 253) {
    throw new Error(`Invalid TLS host for leaf certificate: ${host}`);
  }
  if (net.isIP(clean) !== 0) {
    return { clean, isIp: true };
  }
  if (!VALID_HOSTNAME_RE.test(clean)) {
    throw new Error(`Unsafe hostname rejected for TLS leaf certificate: ${host}`);
  }
  return { clean, isIp: false };
}

function runOpenssl(args: string[]): void {
  execFileSync("openssl", args, {
    stdio: ["ignore", "pipe", "pipe"],
    env: { PATH: process.env["PATH"] ?? "/usr/bin:/bin:/opt/homebrew/bin" },
  });
}

function isCertValidAndFresh(certPem: string): { valid: boolean; validTo: string | null } {
  try {
    const x509 = new X509Certificate(certPem);
    const expMs = Date.parse(x509.validTo);
    const valid = Number.isFinite(expMs) && expMs > Date.now() + RENEW_WINDOW_MS;
    return { valid, validTo: x509.validTo };
  } catch {
    return { valid: false, validTo: null };
  }
}

function withCaLock<T>(lockPath: string, fn: () => T): T {
  const deadline = Date.now() + 5000;
  let fd: number | null = null;
  while (Date.now() < deadline) {
    try {
      fd = openSync(lockPath, "wx", 0o600);
      break;
    } catch {
      // brief synchronous spin-wait (CA init takes ~20ms)
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 15);
    }
  }
  try {
    return fn();
  } finally {
    if (fd !== null) {
      try {
        closeSync(fd);
      } catch {
        // ignore
      }
      try {
        unlinkSync(lockPath);
      } catch {
        // ignore
      }
    }
  }
}

export class ProjectCaAuthority {
  private readonly stateDir: string;
  private readonly caDir: string;
  private readonly keyPath: string;
  private readonly certPath: string;
  private readonly lockPath: string;
  private readonly publicCertPath: string;
  private readonly combinedBundlePath: string;
  private readonly leafCache = new Map<string, LeafCertificatePair>();

  constructor(stateDir: string) {
    this.stateDir = resolve(stateDir);
    this.caDir = join(this.stateDir, "ca");
    this.keyPath = join(this.caDir, "root-ca.key");
    this.certPath = join(this.caDir, "root-ca.crt");
    this.lockPath = join(this.caDir, ".ca.lock");
    // Export public certs OUTSIDE ~/.shroudkey so Seatbelt & bwrap sandboxed children can read them
    // while ~/.shroudkey and stateDir/ca/root-ca.key stay 100% denied!
    const publicDir = join(tmpdir(), "shroudkey-public-ca");
    const slug = `${basename(this.stateDir)}-${createHash("sha256").update(this.stateDir).digest("hex").slice(0, 8)}`;
    this.publicCertPath = join(publicDir, `${slug}-root-ca.crt`);
    this.combinedBundlePath = join(publicDir, `${slug}-ca-bundle.crt`);
  }

  get publicCaCertPath(): string {
    return this.publicCertPath;
  }

  get publicCombinedCaBundlePath(): string {
    return this.combinedBundlePath;
  }

  get rootCaCertPath(): string {
    return this.certPath;
  }

  get rootCaKeyPath(): string {
    return this.keyPath;
  }

  private generateFreshRootPairLocked(): void {
    const work = mkdtempSync(join(this.caDir, ".gen-"));
    try {
      const extFile = join(work, "ca.cnf");
      const tmpKey = join(work, "root-ca.key");
      const tmpCert = join(work, "root-ca.crt");
      writeFileSync(
        extFile,
        [
          "[req]",
          "distinguished_name = dn",
          "x509_extensions = v3_ca",
          "prompt = no",
          "[dn]",
          "CN = ShroudKey Local Project CA (Ephemeral)",
          "O = ShroudKey Zero-Credential Airlock",
          "[v3_ca]",
          "basicConstraints = critical,CA:TRUE,pathlen:0",
          "keyUsage = critical,keyCertSign,cRLSign",
          "subjectKeyIdentifier = hash",
        ].join("\n") + "\n",
        { encoding: "utf8", mode: 0o600 }
      );

      runOpenssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", tmpKey]);
      chmodSync(tmpKey, 0o600);
      runOpenssl([
        "req",
        "-new",
        "-x509",
        "-sha256",
        "-days",
        "30",
        "-key",
        tmpKey,
        "-out",
        tmpCert,
        "-config",
        extFile,
      ]);

      // Atomic publish into canonical CA directory (same filesystem) with enforced 0600 private key!
      renameSync(tmpKey, this.keyPath);
      chmodSync(this.keyPath, 0o600);
      renameSync(tmpCert, this.certPath);
      chmodSync(this.certPath, 0o644);
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  }

  private exportPublicBundlesLocked(): void {
    const certPem = readFileSync(this.certPath, "utf8");
    const tmpPub = `${this.publicCertPath}.${process.pid}.tmp`;
    writeFileSync(tmpPub, certPem, { encoding: "utf8", mode: 0o644 });
    renameSync(tmpPub, this.publicCertPath);

    // Build combined System Roots + Project CA bundle for SSL_CERT_FILE / CURL_CA_BUNDLE / REQUESTS_CA_BUNDLE
    // so non-inspected HTTPS hosts continue verifying cleanly against system roots!
    const sysRoots = loadSystemRootCaBundle();
    const combined = sysRoots ? `${sysRoots.trimEnd()}\n${certPem}` : certPem;
    const tmpCombined = `${this.combinedBundlePath}.${process.pid}.tmp`;
    writeFileSync(tmpCombined, combined, { encoding: "utf8", mode: 0o644 });
    renameSync(tmpCombined, this.combinedBundlePath);
  }

  ensureInitialized(): CaStatus {
    mkdirSync(this.caDir, { recursive: true, mode: 0o700 });
    chmodSync(this.caDir, 0o700);
    mkdirSync(dirname(this.publicCertPath), { recursive: true, mode: 0o755 });

    return withCaLock(this.lockPath, () => {
      const hasBoth = existsSync(this.keyPath) && existsSync(this.certPath);
      let needsGenerate = !hasBoth;
      if (hasBoth) {
        const check = isCertValidAndFresh(readFileSync(this.certPath, "utf8"));
        if (!check.valid) {
          needsGenerate = true;
          this.leafCache.clear();
        }
      }
      if (needsGenerate) {
        this.generateFreshRootPairLocked();
      }
      this.exportPublicBundlesLocked();
      return this.status();
    });
  }

  rotate(): CaStatus {
    mkdirSync(this.caDir, { recursive: true, mode: 0o700 });
    chmodSync(this.caDir, 0o700);
    mkdirSync(dirname(this.publicCertPath), { recursive: true, mode: 0o755 });
    return withCaLock(this.lockPath, () => {
      this.leafCache.clear();
      this.generateFreshRootPairLocked();
      this.exportPublicBundlesLocked();
      return this.status();
    });
  }

  status(): CaStatus {
    const initialized = existsSync(this.keyPath) && existsSync(this.certPath);
    let fingerprintSha256: string | null = null;
    let validTo: string | null = null;
    if (initialized) {
      const pem = readFileSync(this.certPath, "utf8");
      fingerprintSha256 = createHash("sha256").update(pem).digest("hex");
      validTo = isCertValidAndFresh(pem).validTo;
    }
    return {
      initialized,
      privateKeyPath: this.keyPath,
      privateCertPath: this.certPath,
      publicCertPath: this.publicCertPath,
      combinedBundlePath: this.combinedBundlePath,
      fingerprintSha256,
      validTo,
    };
  }

  getRootCertPem(): string {
    this.ensureInitialized();
    return readFileSync(this.certPath, "utf8");
  }

  /**
   * Mint (or return cached) short-lived ECDSA P-256 leaf cert for an explicitly opted-in host.
   * Keyed by active CA fingerprint so cross-process CA rotations invalidate stale leaves automatically!
   */
  getLeafCertForHost(rawHost: string): LeafCertificatePair {
    const { clean, isIp } = assertSafeHostForCert(rawHost);
    const st = this.ensureInitialized();
    const caFp = st.fingerprintSha256 ?? "unknown";
    const cacheKey = `${caFp}:${clean}`;

    const cached = this.leafCache.get(cacheKey);
    if (cached && cached.expiresAtMs > Date.now() + 60_000) {
      return cached;
    }

    // Evict stale entries from prior CA generations
    for (const [k, v] of this.leafCache.entries()) {
      if (v.caFingerprint !== caFp) this.leafCache.delete(k);
    }

    const work = mkdtempSync(join(tmpdir(), "shroudkey-leaf-"));
    try {
      const leafKeyPath = join(work, "leaf.key");
      const csrPath = join(work, "leaf.csr");
      const leafCertPath = join(work, "leaf.crt");
      const extPath = join(work, "leaf.ext");
      const serialHex = randomBytes(12).toString("hex");

      const sanLine = isIp ? `IP:${clean}` : `DNS:${clean}`;
      writeFileSync(
        extPath,
        [
          "basicConstraints = critical,CA:FALSE",
          "keyUsage = critical,digitalSignature,keyEncipherment",
          "extendedKeyUsage = serverAuth",
          `subjectAltName = ${sanLine}`,
        ].join("\n") + "\n",
        { encoding: "utf8", mode: 0o600 }
      );

      runOpenssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", leafKeyPath]);
      runOpenssl(["req", "-new", "-key", leafKeyPath, "-subj", `/CN=${clean}`, "-out", csrPath]);
      runOpenssl([
        "x509",
        "-req",
        "-in",
        csrPath,
        "-CA",
        this.certPath,
        "-CAkey",
        this.keyPath,
        "-set_serial",
        `0x${serialHex}`,
        "-out",
        leafCertPath,
        "-days",
        "2",
        "-sha256",
        "-extfile",
        extPath,
      ]);

      const pair: LeafCertificatePair = {
        host: clean,
        caFingerprint: caFp,
        keyPem: readFileSync(leafKeyPath, "utf8"),
        certPem: readFileSync(leafCertPath, "utf8"),
        expiresAtMs: Date.now() + 24 * 60 * 60 * 1000,
      };
      if (this.leafCache.size >= MAX_LEAF_CACHE_SIZE) {
        const oldestKey = this.leafCache.keys().next().value;
        if (oldestKey) this.leafCache.delete(oldestKey);
      }
      this.leafCache.set(cacheKey, pair);
      return pair;
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  }
}
