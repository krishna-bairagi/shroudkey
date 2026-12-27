/**
 * ShroudKey v0.3.0 — Dual-Lattice (Confidentiality × Integrity) Lethal-Trifecta Breaker
 * & Offline Ed25519 Monotonic Capability-Ratchet Warrant Engine.
 *
 * Closes THREAT_MODEL.md §2.1 (Confused-Deputy Abuse Over Authorized Write Channels):
 *   1. Offline Ed25519 Attenuated Warrant Chains (`W_0 -> B_1 -> ... -> B_k`):
 *      Every delegation hop can ONLY narrow tools, canonical POSIX paths, allowed
 *      destinations, numeric caps, hop depth, and expiry — zero IdP round-trips.
 *   2. Dual-Lattice Session Automaton (`Confidentiality × Integrity`):
 *      Tracks monotonic high-water confidentiality (`PUBLIC < INTERNAL < PRIVATE < RESTRICTED`)
 *      and low-water integrity (`SYSTEM > VERIFIED > EXTERNAL > UNTRUSTED`).
 *      - Breaks the Lethal Trifecta mathematically (Bell-LaPadula × Biba): once a session
 *        reads PRIVATE/RESTRICTED data AND UNTRUSTED ingress, ALL lower-confidentiality
 *        sinks are blocked — EVEN pre-warranted public sinks — unless explicitly co-signed.
 *      - Pre-Taint Destination Closure: once UNTRUSTED ingress enters context, any mutate/exfil
 *        destination not pre-authorized in Root Warrant W_0 is blocked unless co-signed.
 *      - Session-Scoped Ed25519 Destination Co-Signatures prevent approval fatigue by letting
 *        an operator authorize one specific `(sessionId, toolName, destination)` once.
 */

import { canonicalJson } from "./mcp-guard.ts";

export type ConfidentialityLevel = "PUBLIC" | "INTERNAL" | "PRIVATE" | "RESTRICTED";
export type IntegrityLevel = "UNTRUSTED" | "EXTERNAL" | "VERIFIED" | "SYSTEM";

const CONF_RANK: Record<ConfidentialityLevel, number> = {
  PUBLIC: 0,
  INTERNAL: 1,
  PRIVATE: 2,
  RESTRICTED: 3,
};

const INTEG_RANK: Record<IntegrityLevel, number> = {
  UNTRUSTED: 0,
  EXTERNAL: 1,
  VERIFIED: 2,
  SYSTEM: 3,
};

export interface ToolSecurityLabel {
  toolPattern: string;
  kind: "read" | "mutate" | "exfil_sink";
  confidentiality: ConfidentialityLevel;
  integrity: IntegrityLevel;
  /** Minimum integrity required to invoke this tool (Biba control integrity). */
  requiredIntegrity?: IntegrityLevel;
  /** Argument keys identifying external destinations (e.g. ["to", "url", "repo", "channel"]). */
  destinationArgKeys?: string[];
  /** Argument keys identifying filesystem paths (e.g. ["path", "filePath"]). */
  pathArgKeys?: string[];
}

export interface CapabilityScope {
  allowedTools: string[];
  allowedPathPrefixes: string[];
  allowedDestinations: string[];
  maxNumericArgs: Record<string, number>;
  maxHops: number;
  expiresAt: string;
}

export interface Ed25519HexKeyPair {
  publicKeyHex: string;
  privateKeyPkcs8Hex: string;
  fingerprint: string;
}

export interface WarrantBlockPayload {
  schemaVersion: "shroudkey.warrant.v1";
  blockIndex: number;
  warrantId: string;
  sessionId: string;
  issuerAgentId: string;
  holderAgentId: string;
  holderPublicKeyHex: string;
  prevBlockSha256: string | null;
  scope: CapabilityScope;
  issuedAt: string;
}

export interface SignedWarrantBlock {
  payload: WarrantBlockPayload;
  payloadSha256: string;
  signerPublicKeyHex: string;
  signerFingerprint: string;
  signatureHex: string;
}

export interface DestinationCoSignPayload {
  schemaVersion: "shroudkey.cosign.v1";
  sessionId: string;
  toolName: string;
  destination: string;
  approver: string;
  issuedAt: string;
  expiresAt: string;
}

export interface SignedDestinationCoSign {
  payload: DestinationCoSignPayload;
  payloadSha256: string;
  publicKeyHex: string;
  keyFingerprint: string;
  signatureHex: string;
}

export type LatticeDenyReason =
  | "WARRANT_CHAIN_INVALID"
  | "TOOL_NOT_IN_WARRANT"
  | "PATH_OUTSIDE_WARRANT"
  | "NUMERIC_ARG_EXCEEDS_WARRANT"
  | "LETHAL_TRIFECTA_EXFIL_BLOCKED"
  | "PRE_TAINT_DESTINATION_UNWARRANTED"
  | "BIBA_INTEGRITY_VIOLATION";

export interface LatticeDecision {
  allowed: boolean;
  reasons: LatticeDenyReason[];
  message: string;
  sessionConfidentiality: ConfidentialityLevel;
  sessionIntegrity: IntegrityLevel;
  coSignUsed: boolean;
}

const WARRANT_DOMAIN = "shroudkey.warrant.v1:";
const COSIGN_DOMAIN = "shroudkey.cosign.v1:";

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function hexToBytes(hex: string): Uint8Array {
  if (!/^[0-9a-fA-F]*$/.test(hex) || hex.length % 2 !== 0) {
    throw new Error("Invalid hex encoding.");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

async function sha256BytesHex(data: Uint8Array): Promise<string> {
  const copy = new Uint8Array(data.byteLength);
  copy.set(data);
  const digest = await crypto.subtle.digest("SHA-256", copy);
  return bytesToHex(new Uint8Array(digest));
}

export async function generateLatticeKeyPair(): Promise<Ed25519HexKeyPair> {
  const kp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  const pkcs8Priv = new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey));
  return {
    publicKeyHex: bytesToHex(rawPub),
    privateKeyPkcs8Hex: bytesToHex(pkcs8Priv),
    fingerprint: await sha256BytesHex(rawPub),
  };
}

async function ed25519Sign(domain: string, payload: unknown, privPkcs8Hex: string): Promise<{ payloadSha256: string; signatureHex: string }> {
  const canonical = canonicalJson(payload);
  const payloadBytes = new TextEncoder().encode(canonical);
  const payloadSha256 = await sha256BytesHex(payloadBytes);
  const sigInput = new TextEncoder().encode(domain + canonical);

  const privBytes = hexToBytes(privPkcs8Hex);
  const privCopy = new Uint8Array(privBytes.byteLength);
  privCopy.set(privBytes);
  const key = await crypto.subtle.importKey("pkcs8", privCopy, { name: "Ed25519" }, false, ["sign"]);

  const dataCopy = new Uint8Array(sigInput.byteLength);
  dataCopy.set(sigInput);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, key, dataCopy));
  return { payloadSha256, signatureHex: bytesToHex(sig) };
}

async function ed25519Verify(
  domain: string,
  payload: unknown,
  expectedSha256: string,
  pubHex: string,
  expectedFp: string,
  sigHex: string
): Promise<{ valid: boolean; computedFp: string; error?: string }> {
  const canonical = canonicalJson(payload);
  const computedSha = await sha256BytesHex(new TextEncoder().encode(canonical));
  if (computedSha !== expectedSha256) {
    return { valid: false, computedFp: "", error: "Payload SHA-256 mismatch." };
  }
  try {
    const pubBytes = hexToBytes(pubHex);
    if (pubBytes.length !== 32) return { valid: false, computedFp: "", error: "Invalid Ed25519 public key length." };
    const computedFp = await sha256BytesHex(pubBytes);
    if (computedFp !== expectedFp) return { valid: false, computedFp, error: "Signer fingerprint mismatch." };
    const pubCopy = new Uint8Array(pubBytes.byteLength);
    pubCopy.set(pubBytes);
    const key = await crypto.subtle.importKey("raw", pubCopy, { name: "Ed25519" }, false, ["verify"]);
    const sigBytes = hexToBytes(sigHex);
    const sigCopy = new Uint8Array(sigBytes.byteLength);
    sigCopy.set(sigBytes);
    const sigInput = new TextEncoder().encode(domain + canonical);
    const dataCopy = new Uint8Array(sigInput.byteLength);
    dataCopy.set(sigInput);
    const ok = await crypto.subtle.verify({ name: "Ed25519" }, key, sigCopy, dataCopy);
    return ok ? { valid: true, computedFp } : { valid: false, computedFp, error: "Ed25519 signature verification failed." };
  } catch (err) {
    return { valid: false, computedFp: "", error: `Crypto error: ${(err as Error).message}` };
  }
}

/**
 * Canonicalizes a POSIX path, resolving `.` and `..` segments strictly so `/repo/docs/../../.env`
 * normalizes to `/.env` and can NEVER spoof prefix containment!
 */
export function canonicalizePosixPath(raw: string): string {
  const normalized = raw.replace(/\\/g, "/").trim();
  const isAbs = normalized.startsWith("/");
  const parts = normalized.split("/");
  const stack: string[] = [];
  for (const seg of parts) {
    if (!seg || seg === ".") continue;
    if (seg === "..") {
      if (stack.length > 0) stack.pop();
      else if (!isAbs) stack.push("..");
    } else {
      stack.push(seg);
    }
  }
  return (isAbs ? "/" : "") + stack.join("/");
}

export function isPathWithinPrefix(candidateRaw: string, prefixRaw: string): boolean {
  const cand = canonicalizePosixPath(candidateRaw);
  const pref = canonicalizePosixPath(prefixRaw);
  if (pref === "/") return cand.startsWith("/");
  return cand === pref || cand.startsWith(pref + "/");
}

function wildcardMatches(value: string, pattern: string): boolean {
  if (pattern === "*") return true;
  const esc = pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
  return new RegExp(`^${esc}$`, "i").test(value);
}

/** Mint a root Ed25519 Capability Warrant W_0. */
export async function mintRootWarrant(
  params: {
    warrantId: string;
    sessionId: string;
    issuerAgentId: string;
    holderAgentId: string;
    holderPublicKeyHex: string;
    scope: CapabilityScope;
    issuedAt?: string;
  },
  rootKeyPair: Ed25519HexKeyPair
): Promise<SignedWarrantBlock> {
  const payload: WarrantBlockPayload = {
    schemaVersion: "shroudkey.warrant.v1",
    blockIndex: 0,
    warrantId: params.warrantId,
    sessionId: params.sessionId,
    issuerAgentId: params.issuerAgentId,
    holderAgentId: params.holderAgentId,
    holderPublicKeyHex: params.holderPublicKeyHex,
    prevBlockSha256: null,
    scope: {
      ...params.scope,
      allowedPathPrefixes: params.scope.allowedPathPrefixes.map(canonicalizePosixPath),
    },
    issuedAt: params.issuedAt ?? new Date().toISOString(),
  };
  const { payloadSha256, signatureHex } = await ed25519Sign(WARRANT_DOMAIN, payload, rootKeyPair.privateKeyPkcs8Hex);
  return {
    payload,
    payloadSha256,
    signerPublicKeyHex: rootKeyPair.publicKeyHex,
    signerFingerprint: rootKeyPair.fingerprint,
    signatureHex,
  };
}

/** Offline attenuate an existing warrant chain for a child subagent / A2A peer. */
export async function attenuateWarrant(
  parentBlock: SignedWarrantBlock,
  params: {
    childAgentId: string;
    childPublicKeyHex: string;
    narrowedScope: CapabilityScope;
    issuedAt?: string;
  },
  parentHolderKeyPair: Ed25519HexKeyPair
): Promise<SignedWarrantBlock> {
  const payload: WarrantBlockPayload = {
    schemaVersion: "shroudkey.warrant.v1",
    blockIndex: parentBlock.payload.blockIndex + 1,
    warrantId: parentBlock.payload.warrantId,
    sessionId: parentBlock.payload.sessionId,
    issuerAgentId: parentBlock.payload.holderAgentId,
    holderAgentId: params.childAgentId,
    holderPublicKeyHex: params.childPublicKeyHex,
    prevBlockSha256: parentBlock.payloadSha256,
    scope: {
      ...params.narrowedScope,
      allowedPathPrefixes: params.narrowedScope.allowedPathPrefixes.map(canonicalizePosixPath),
    },
    issuedAt: params.issuedAt ?? new Date().toISOString(),
  };
  const { payloadSha256, signatureHex } = await ed25519Sign(WARRANT_DOMAIN, payload, parentHolderKeyPair.privateKeyPkcs8Hex);
  return {
    payload,
    payloadSha256,
    signerPublicKeyHex: parentHolderKeyPair.publicKeyHex,
    signerFingerprint: parentHolderKeyPair.fingerprint,
    signatureHex,
  };
}

/** Sign a session-scoped Destination Co-Signature (prevents approval fatigue across repeated calls to one approved destination). */
export async function signDestinationCoSign(
  payload: DestinationCoSignPayload,
  approverKeyPair: Ed25519HexKeyPair
): Promise<SignedDestinationCoSign> {
  const { payloadSha256, signatureHex } = await ed25519Sign(COSIGN_DOMAIN, payload, approverKeyPair.privateKeyPkcs8Hex);
  return {
    payload,
    payloadSha256,
    publicKeyHex: approverKeyPair.publicKeyHex,
    keyFingerprint: approverKeyPair.fingerprint,
    signatureHex,
  };
}

export async function verifyDestinationCoSign(
  coSign: SignedDestinationCoSign,
  opts: { pinnedApproverFingerprint: string; sessionId: string; toolName: string; destination: string; nowMs?: number }
): Promise<{ valid: boolean; error?: string }> {
  const v = await ed25519Verify(
    COSIGN_DOMAIN,
    coSign.payload,
    coSign.payloadSha256,
    coSign.publicKeyHex,
    coSign.keyFingerprint,
    coSign.signatureHex
  );
  if (!v.valid) return { valid: false, error: v.error };
  if (v.computedFp.toLowerCase() !== opts.pinnedApproverFingerprint.toLowerCase()) {
    return { valid: false, error: "Pinned approver fingerprint mismatch." };
  }
  if (coSign.payload.sessionId !== opts.sessionId) return { valid: false, error: "Co-sign sessionId mismatch." };
  if (coSign.payload.toolName !== opts.toolName) return { valid: false, error: "Co-sign toolName mismatch." };
  if (coSign.payload.destination !== opts.destination) return { valid: false, error: "Co-sign destination mismatch." };
  const now = opts.nowMs ?? Date.now();
  if (now > Date.parse(coSign.payload.expiresAt)) return { valid: false, error: "Co-sign expired." };
  return { valid: true };
}

/**
 * Offline verifies an Ed25519 Capability-Ratchet Warrant Chain:
 *  - Verifies pinned root Ed25519 key + each hop's holder signature
 *  - Proves strict monotonic narrowing (`Scope(B_i) ⊆ Scope(B_{i-1})`) across tools, canonical paths,
 *    destinations, numeric argument caps, hop counts, and expiration timestamps
 *  - Proves acyclicity (no delegation loops)
 */
export async function verifyWarrantChain(
  chain: SignedWarrantBlock[],
  opts: { pinnedRootFingerprint: string; nowMs?: number }
): Promise<{ valid: boolean; errors: string[]; effectiveScope: CapabilityScope | null }> {
  const errors: string[] = [];
  if (!Array.isArray(chain) || chain.length === 0) {
    return { valid: false, errors: ["Empty warrant chain."], effectiveScope: null };
  }
  if (!/^[0-9a-f]{64}$/i.test(opts.pinnedRootFingerprint)) {
    return { valid: false, errors: ["Invalid pinnedRootFingerprint (fail-closed)."], effectiveScope: null };
  }

  const nowMs = opts.nowMs ?? Date.now();
  const seenHolders = new Set<string>();
  const seenAgents = new Set<string>();

  for (let i = 0; i < chain.length; i++) {
    const blk = chain[i]!;
    const p = blk.payload;

    if (p.schemaVersion !== "shroudkey.warrant.v1") {
      errors.push(`Block ${i}: unsupported schemaVersion.`);
    }
    if (p.blockIndex !== i) {
      errors.push(`Block ${i}: expected blockIndex=${i}, got ${p.blockIndex}.`);
    }

    const sigRes = await ed25519Verify(
      WARRANT_DOMAIN,
      p,
      blk.payloadSha256,
      blk.signerPublicKeyHex,
      blk.signerFingerprint,
      blk.signatureHex
    );
    if (!sigRes.valid) {
      errors.push(`Block ${i}: ${sigRes.error}`);
    }

    const expMs = Date.parse(p.scope.expiresAt);
    if (!Number.isFinite(expMs) || nowMs > expMs) {
      errors.push(`Block ${i}: warrant expired (${p.scope.expiresAt}).`);
    }

    if (seenHolders.has(p.holderPublicKeyHex.toLowerCase()) || seenAgents.has(p.holderAgentId)) {
      errors.push(`Block ${i}: delegation cycle detected for agent '${p.holderAgentId}'.`);
    }
    seenHolders.add(p.holderPublicKeyHex.toLowerCase());
    seenAgents.add(p.holderAgentId);

    if (i === 0) {
      if (sigRes.computedFp.toLowerCase() !== opts.pinnedRootFingerprint.toLowerCase()) {
        errors.push("Block 0: root signer fingerprint does not match pinnedRootFingerprint.");
      }
      if (p.prevBlockSha256 !== null) {
        errors.push("Block 0: root prevBlockSha256 must be null.");
      }
    } else {
      const prev = chain[i - 1]!;
      const pp = prev.payload;

      if (p.warrantId !== pp.warrantId || p.sessionId !== pp.sessionId) {
        errors.push(`Block ${i}: warrantId/sessionId mismatch with parent.`);
      }
      if (p.prevBlockSha256 !== prev.payloadSha256) {
        errors.push(`Block ${i}: hash chain broken (prevBlockSha256 mismatch).`);
      }
      if (blk.signerPublicKeyHex.toLowerCase() !== pp.holderPublicKeyHex.toLowerCase()) {
        errors.push(`Block ${i}: signer must equal parent block's holderPublicKeyHex.`);
      }

      // 1. Strict hop budget monotonic decrease
      if (p.scope.maxHops < 0 || p.scope.maxHops >= pp.scope.maxHops) {
        errors.push(`Block ${i}: RATCHET_ESCALATION maxHops (${p.scope.maxHops}) must be strictly < parent (${pp.scope.maxHops}).`);
      }

      // 2. Strict expiry non-widening
      if (Date.parse(p.scope.expiresAt) > Date.parse(pp.scope.expiresAt)) {
        errors.push(`Block ${i}: RATCHET_ESCALATION expiresAt widens parent expiry.`);
      }

      // 3. Strict tool allowlist subset
      for (const tool of p.scope.allowedTools) {
        if (!pp.scope.allowedTools.some((pt) => wildcardMatches(tool, pt))) {
          errors.push(`Block ${i}: RATCHET_ESCALATION tool '${tool}' not permitted by parent.`);
        }
      }

      // 4. Strict canonical POSIX path prefix subset
      for (const pathPref of p.scope.allowedPathPrefixes) {
        const canon = canonicalizePosixPath(pathPref);
        if (pp.scope.allowedPathPrefixes.length > 0 && !pp.scope.allowedPathPrefixes.some((parentPref) => isPathWithinPrefix(canon, parentPref))) {
          errors.push(`Block ${i}: RATCHET_ESCALATION path '${pathPref}' (canonical '${canon}') escapes parent prefixes.`);
        }
      }

      // 5. Strict destination allowlist subset
      for (const dest of p.scope.allowedDestinations) {
        if (pp.scope.allowedDestinations.length > 0 && !pp.scope.allowedDestinations.some((pd) => wildcardMatches(dest, pd))) {
          errors.push(`Block ${i}: RATCHET_ESCALATION destination '${dest}' not permitted by parent.`);
        }
      }

      // 6. Strict numeric argument caps (every parent cap must remain bounded <= parent!)
      for (const [argKey, parentMax] of Object.entries(pp.scope.maxNumericArgs)) {
        const childMax = p.scope.maxNumericArgs[argKey];
        if (typeof childMax !== "number" || !Number.isFinite(childMax) || childMax > parentMax) {
          errors.push(`Block ${i}: RATCHET_ESCALATION numeric cap '${argKey}' (${String(childMax)}) exceeds parent (${parentMax}).`);
        }
      }
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    effectiveScope: errors.length === 0 ? chain[chain.length - 1]!.payload.scope : null,
  };
}

/**
 * Stateful Dual-Lattice (`Confidentiality × Integrity`) Lethal-Trifecta Session Controller.
 * Works both in transparent zero-client-change MCP mode (session-level root scope) AND with
 * full offline Ed25519 attenuated multi-agent warrant chains.
 */
export class DualLatticeController {
  private confidentiality: ConfidentialityLevel = "PUBLIC";
  private integrity: IntegrityLevel = "SYSTEM";
  private readonly confidentialSources: string[] = [];
  private readonly untrustedSources: string[] = [];
  private readonly approvedCoSigns = new Map<string, SignedDestinationCoSign>();

  constructor(
    readonly sessionId: string,
    private readonly toolLabels: ToolSecurityLabel[],
    private readonly opts: {
      pinnedRootFingerprint?: string;
      pinnedApproverFingerprint?: string;
      transparentPreTaintDestinations?: string[];
    } = {}
  ) {}

  getState() {
    return {
      sessionId: this.sessionId,
      confidentiality: this.confidentiality,
      integrity: this.integrity,
      lethalTrifectaArmed: CONF_RANK[this.confidentiality] >= CONF_RANK.PRIVATE && INTEG_RANK[this.integrity] <= INTEG_RANK.UNTRUSTED,
      confidentialSources: [...this.confidentialSources],
      untrustedSources: [...this.untrustedSources],
    };
  }

  private resolveLabel(toolName: string): ToolSecurityLabel | null {
    return this.toolLabels.find((l) => wildcardMatches(toolName, l.toolPattern)) ?? null;
  }

  /** Registers an operator-signed destination co-signature (valid for the rest of this session until expiry). */
  async registerDestinationCoSign(coSign: SignedDestinationCoSign, nowMs = Date.now()): Promise<{ valid: boolean; error?: string }> {
    if (!this.opts.pinnedApproverFingerprint) {
      return { valid: false, error: "No pinnedApproverFingerprint configured (fail-closed)." };
    }
    const res = await verifyDestinationCoSign(coSign, {
      pinnedApproverFingerprint: this.opts.pinnedApproverFingerprint,
      sessionId: this.sessionId,
      toolName: coSign.payload.toolName,
      destination: coSign.payload.destination,
      nowMs,
    });
    if (!res.valid) return res;
    this.approvedCoSigns.set(`${coSign.payload.toolName}::${coSign.payload.destination}`, coSign);
    return { valid: true };
  }

  /** Monotonically updates session watermarks whenever a tool response enters context. */
  recordToolIngress(toolName: string, sourceDetail?: string): void {
    const label = this.resolveLabel(toolName);
    if (!label) return;
    if (CONF_RANK[label.confidentiality] > CONF_RANK[this.confidentiality]) {
      this.confidentiality = label.confidentiality;
    }
    if (CONF_RANK[label.confidentiality] >= CONF_RANK.PRIVATE) {
      this.confidentialSources.push(sourceDetail ? `${toolName}(${sourceDetail})` : toolName);
    }
    if (INTEG_RANK[label.integrity] < INTEG_RANK[this.integrity]) {
      this.integrity = label.integrity;
    }
    if (INTEG_RANK[label.integrity] <= INTEG_RANK.UNTRUSTED) {
      this.untrustedSources.push(sourceDetail ? `${toolName}(${sourceDetail})` : toolName);
    }
  }

  /** Evaluates a tool invocation against optional Ed25519 warrant chain + Dual-Lattice Lethal-Trifecta invariants. */
  async evaluateToolCall(
    toolName: string,
    args: Record<string, unknown>,
    opts: { warrantChain?: SignedWarrantBlock[]; nowMs?: number } = {}
  ): Promise<LatticeDecision> {
    const nowMs = opts.nowMs ?? Date.now();
    const reasons: LatticeDenyReason[] = [];
    let effectiveScope: CapabilityScope | null = null;

    if (opts.warrantChain) {
      if (!this.opts.pinnedRootFingerprint) {
        return {
          allowed: false,
          reasons: ["WARRANT_CHAIN_INVALID"],
          message: "Warrant chain supplied but no pinnedRootFingerprint configured.",
          sessionConfidentiality: this.confidentiality,
          sessionIntegrity: this.integrity,
          coSignUsed: false,
        };
      }
      const wRes = await verifyWarrantChain(opts.warrantChain, {
        pinnedRootFingerprint: this.opts.pinnedRootFingerprint,
        nowMs,
      });
      if (!wRes.valid || !wRes.effectiveScope) {
        return {
          allowed: false,
          reasons: ["WARRANT_CHAIN_INVALID"],
          message: `Warrant chain rejected: ${wRes.errors.join("; ")}`,
          sessionConfidentiality: this.confidentiality,
          sessionIntegrity: this.integrity,
          coSignUsed: false,
        };
      }
      effectiveScope = wRes.effectiveScope;

      // Enforce warrant tool allowlist
      if (!effectiveScope.allowedTools.some((pat) => wildcardMatches(toolName, pat))) {
        reasons.push("TOOL_NOT_IN_WARRANT");
      }

      // Enforce warrant numeric caps
      for (const [k, maxVal] of Object.entries(effectiveScope.maxNumericArgs)) {
        const raw = args[k];
        if (raw !== undefined) {
          const num = typeof raw === "number" ? raw : Number.NaN;
          if (!Number.isFinite(num) || num > maxVal) {
            reasons.push("NUMERIC_ARG_EXCEEDS_WARRANT");
          }
        }
      }
    }

    const label = this.resolveLabel(toolName);
    const pathKeys = label?.pathArgKeys ?? ["path", "filePath", "file"];
    if (effectiveScope && effectiveScope.allowedPathPrefixes.length > 0) {
      for (const pk of pathKeys) {
        const pv = args[pk];
        if (typeof pv === "string" && pv.trim().length > 0) {
          if (!effectiveScope.allowedPathPrefixes.some((pref) => isPathWithinPrefix(pv, pref))) {
            reasons.push("PATH_OUTSIDE_WARRANT");
          }
        }
      }
    }

    const destKeys = label?.destinationArgKeys ?? ["to", "url", "repo", "channel", "recipient", "webhook"];
    const destinations: string[] = [];
    for (const dk of destKeys) {
      const dv = args[dk];
      if (typeof dv === "string" && dv.trim().length > 0) {
        destinations.push(dv.trim());
      }
    }

    const hasValidCoSignForAll = async (): Promise<boolean> => {
      if (destinations.length === 0 || !this.opts.pinnedApproverFingerprint) return false;
      for (const dest of destinations) {
        const saved = this.approvedCoSigns.get(`${toolName}::${dest}`);
        if (!saved) return false;
        const v = await verifyDestinationCoSign(saved, {
          pinnedApproverFingerprint: this.opts.pinnedApproverFingerprint,
          sessionId: this.sessionId,
          toolName,
          destination: dest,
          nowMs,
        });
        if (!v.valid) return false;
      }
      return true;
    };

    let coSignUsed = false;
    const isMutateOrSink = label ? label.kind === "mutate" || label.kind === "exfil_sink" : false;
    const isTainted = INTEG_RANK[this.integrity] <= INTEG_RANK.UNTRUSTED;
    const hasPrivateData = CONF_RANK[this.confidentiality] >= CONF_RANK.PRIVATE;

    // 1. Biba Control Integrity
    if (label?.requiredIntegrity && INTEG_RANK[this.integrity] < INTEG_RANK[label.requiredIntegrity]) {
      if (await hasValidCoSignForAll()) {
        coSignUsed = true;
      } else {
        reasons.push("BIBA_INTEGRITY_VIOLATION");
      }
    }

    // 2. Dual-Lattice Lethal Trifecta Lock (Bell-LaPadula Confidentiality × Untrusted Integrity)
    // Blocks lower-confidentiality sinks EVEN IF pre-warranted in W_0!
    if (label && isMutateOrSink && hasPrivateData && isTainted && CONF_RANK[label.confidentiality] < CONF_RANK[this.confidentiality]) {
      if (await hasValidCoSignForAll()) {
        coSignUsed = true;
      } else {
        reasons.push("LETHAL_TRIFECTA_EXFIL_BLOCKED");
      }
    }

    // 3. Pre-Taint Destination Warrant Closure
    const preTaintDests = effectiveScope?.allowedDestinations ?? this.opts.transparentPreTaintDestinations ?? [];
    if (isMutateOrSink && isTainted && destinations.length > 0) {
      const allPreWarranted = destinations.every((d) => preTaintDests.some((pat) => wildcardMatches(d, pat)));
      if (!allPreWarranted) {
        if (await hasValidCoSignForAll()) {
          coSignUsed = true;
        } else {
          reasons.push("PRE_TAINT_DESTINATION_UNWARRANTED");
        }
      }
    }

    const deduped = Array.from(new Set(reasons));
    return {
      allowed: deduped.length === 0,
      reasons: deduped,
      message:
        deduped.length === 0
          ? coSignUsed
            ? `Allowed via session-scoped Ed25519 destination co-signature (${toolName}).`
            : `Allowed under Dual-Lattice (C=${this.confidentiality}, I=${this.integrity}).`
          : `BLOCKED (${deduped.join(", ")}) under Dual-Lattice (C=${this.confidentiality}, I=${this.integrity}).`,
      sessionConfidentiality: this.confidentiality,
      sessionIntegrity: this.integrity,
      coSignUsed,
    };
  }
}
