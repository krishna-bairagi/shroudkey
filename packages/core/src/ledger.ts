/**
 * Tamper-Evident SHA-256 Hash-Chained Event Ledger + Ed25519 Receipt Signer & Verifier.
 *
 * Uses pure standard Web Crypto (SHA-256 + Ed25519), so the exact same code runs in:
 *   - Local macOS/Linux `shroudkeyd` daemon (writing chained events to SQLite WAL)
 *   - `shroudkey verify receipt.json` CLI & GitHub Actions PR checks
 *   - Browser / Vercel Live Playground (live 1-byte tamper detection demo!)
 */

import { sha256Hex } from "./ghost.ts";
import { canonicalJson } from "./mcp-guard.ts";
import type { ChainedFlightEvent, FlightEventInput, SignedFlightReceipt } from "./types.ts";

export const GENESIS_HASH = "0".repeat(64);

export interface Ed25519KeyPairPem {
  publicKeyPem: string;
  privateKeyPem: string;
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin);
}

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function toPem(label: string, der: ArrayBuffer): string {
  const b64 = bytesToBase64(new Uint8Array(der));
  const wrapped = b64.match(/.{1,64}/g)?.join("\n") ?? b64;
  return `-----BEGIN ${label}-----\n${wrapped}\n-----END ${label}-----\n`;
}

function fromPem(pem: string): Uint8Array {
  const cleaned = pem
    .replace(/-----BEGIN [A-Z0-9 ]+-----/g, "")
    .replace(/-----END [A-Z0-9 ]+-----/g, "")
    .replace(/\s+/g, "");
  return base64ToBytes(cleaned);
}

/** Generate a fresh Ed25519 signing keypair in standard SPKI / PKCS8 PEM format. */
export async function generateEd25519KeyPair(): Promise<Ed25519KeyPairPem> {
  const kp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const pubDer = await crypto.subtle.exportKey("spki", kp.publicKey);
  const privDer = await crypto.subtle.exportKey("pkcs8", kp.privateKey);
  return {
    publicKeyPem: toPem("PUBLIC KEY", pubDer),
    privateKeyPem: toPem("PRIVATE KEY", privDer),
  };
}

/** Canonical JSON payload hashed for every flight event (shared by async Web Crypto and sync SQLite tx). */
export function eventPayload(
  seq: number,
  prevHash: string,
  timestamp: string,
  input: FlightEventInput
): string {
  return canonicalJson({
    seq,
    prevHash,
    timestamp,
    sessionId: input.sessionId,
    kind: input.kind,
    severity: input.severity,
    actor: input.actor,
    summary: input.summary,
    action: input.action ?? null,
    targetHost: input.targetHost ?? null,
    method: input.method ?? null,
    path: input.path ?? null,
    secretName: input.secretName ?? null,
    ruleId: input.ruleId ?? null,
    metadata: input.metadata ?? {},
  });
}

/** Compute the canonical SHA-256 hash of a flight event chained to `prevHash`. */
export async function computeEventHash(
  seq: number,
  prevHash: string,
  timestamp: string,
  input: FlightEventInput
): Promise<string> {
  return sha256Hex(eventPayload(seq, prevHash, timestamp, input));
}

export class FlightLedger {
  private readonly events: ChainedFlightEvent[] = [];
  private tailLock: Promise<void> = Promise.resolve();

  get length(): number {
    return this.events.length;
  }

  get headHash(): string {
    return this.events.length > 0 ? this.events[this.events.length - 1]!.eventHash : GENESIS_HASH;
  }

  listEvents(): ChainedFlightEvent[] {
    return this.events.map((e) => structuredClone(e));
  }

  loadEvents(existing: ChainedFlightEvent[]): void {
    this.events.length = 0;
    this.events.push(...existing.map((e) => structuredClone(e)));
  }

  /** Serialized async append preserving strict sequential numbering under concurrent callers. */
  append(input: FlightEventInput): Promise<ChainedFlightEvent> {
    const snapshotInput = structuredClone(input);
    const run = this.tailLock.then(async () => {
      const seq = this.events.length + 1;
      const prevHash = this.headHash;
      const timestamp = snapshotInput.timestamp ?? new Date().toISOString();
      const eventHash = await computeEventHash(seq, prevHash, timestamp, snapshotInput);
      const chained: ChainedFlightEvent = {
        ...snapshotInput,
        seq,
        timestamp,
        prevHash,
        eventHash,
      };
      this.events.push(chained);
      return structuredClone(chained);
    });
    this.tailLock = run.then(
      () => undefined,
      () => undefined
    );
    return run;
  }
}

export interface ChainVerificationResult {
  valid: boolean;
  checkedEvents: number;
  headHash: string;
  firstTamperedSeq?: number;
  reason: string;
}

/** Independently verify every link in a hash-chained event sequence. */
export async function verifyEventChain(events: ChainedFlightEvent[]): Promise<ChainVerificationResult> {
  let expectedPrev = GENESIS_HASH;
  for (let i = 0; i < events.length; i++) {
    const ev = events[i]!;
    const expectedSeq = i + 1;
    if (ev.seq !== expectedSeq) {
      return {
        valid: false,
        checkedEvents: i,
        headHash: expectedPrev,
        firstTamperedSeq: expectedSeq,
        reason: `Sequence gap/tampering at index ${i}: expected seq=${expectedSeq}, got seq=${ev.seq}`,
      };
    }
    if (ev.prevHash !== expectedPrev) {
      return {
        valid: false,
        checkedEvents: i,
        headHash: expectedPrev,
        firstTamperedSeq: ev.seq,
        reason: `Broken hash link at seq=${ev.seq}: prevHash mismatch`,
      };
    }
    const recomputed = await computeEventHash(ev.seq, ev.prevHash, ev.timestamp, ev);
    if (recomputed !== ev.eventHash) {
      return {
        valid: false,
        checkedEvents: i,
        headHash: expectedPrev,
        firstTamperedSeq: ev.seq,
        reason: `Content tampered at seq=${ev.seq}: recomputed SHA-256 ${recomputed.slice(0, 12)} != recorded ${ev.eventHash.slice(0, 12)}`,
      };
    }
    expectedPrev = ev.eventHash;
  }
  return {
    valid: true,
    checkedEvents: events.length,
    headHash: expectedPrev,
    reason: `All ${events.length} hash-chained flight events verified intact`,
  };
}

function receiptSigningPayload(receipt: Omit<SignedFlightReceipt, "signatureBase64">): string {
  return canonicalJson({
    schema: receipt.schema,
    sessionId: receipt.sessionId,
    generatedAt: receipt.generatedAt,
    agent: receipt.agent,
    mode: receipt.mode,
    eventCount: receipt.eventCount,
    headHash: receipt.headHash,
    stats: receipt.stats,
    publicKeyPem: receipt.publicKeyPem,
  });
}

export async function createSignedReceipt(
  sessionId: string,
  agent: string,
  mode: "enforce" | "learn",
  events: ChainedFlightEvent[],
  keys: Ed25519KeyPairPem
): Promise<SignedFlightReceipt> {
  const hosts = new Set<string>();
  const secrets = new Set<string>();
  let egressAllowed = 0;
  let egressBlocked = 0;
  let secretsHydrated = 0;
  let exfilBlocked = 0;
  let mcpCallsAllowed = 0;
  let mcpRugPullsBlocked = 0;

  for (const ev of events) {
    if (ev.targetHost) hosts.add(ev.targetHost);
    if (ev.secretName) secrets.add(ev.secretName);
    if (ev.kind === "egress_allowed") egressAllowed++;
    else if (ev.kind === "egress_blocked") egressBlocked++;
    else if (ev.kind === "secret_hydrated" || ev.kind === "sigv4_resigned") secretsHydrated++;
    else if (ev.kind === "secret_exfil_blocked") exfilBlocked++;
    else if (ev.kind === "mcp_tool_allowed") mcpCallsAllowed++;
    else if (ev.kind === "mcp_rugpull_quarantined") mcpRugPullsBlocked++;
  }

  const headHash = events.length > 0 ? events[events.length - 1]!.eventHash : GENESIS_HASH;
  const unsigned: Omit<SignedFlightReceipt, "signatureBase64"> = {
    schema: "shroudkey.receipt.v1",
    sessionId,
    generatedAt: new Date().toISOString(),
    agent,
    mode,
    eventCount: events.length,
    headHash,
    stats: {
      egressAllowed,
      egressBlocked,
      secretsHydrated,
      exfilBlocked,
      mcpCallsAllowed,
      mcpRugPullsBlocked,
      hostsContacted: Array.from(hosts).sort(),
      secretsUsed: Array.from(secrets).sort(),
    },
    publicKeyPem: keys.publicKeyPem,
    events,
  };

  const privBytes = fromPem(keys.privateKeyPem);
  const privCopy = new Uint8Array(privBytes.byteLength);
  privCopy.set(privBytes);
  const privKey = await crypto.subtle.importKey("pkcs8", privCopy, { name: "Ed25519" }, false, ["sign"]);
  const msgBytes = new TextEncoder().encode(receiptSigningPayload(unsigned));
  const sigBuf = await crypto.subtle.sign({ name: "Ed25519" }, privKey, msgBytes);

  return {
    ...unsigned,
    signatureBase64: bytesToBase64(new Uint8Array(sigBuf)),
  };
}

export interface VerifyReceiptOptions {
  /** Trusted Ed25519 SPKI public key PEM (REQUIRED in CI to prevent self-signed forged receipts!). */
  expectedPublicKeyPem?: string;
  /** Optional SHA-256 hex fingerprint (full or prefix >= 16 chars) of trusted public key PEM. */
  expectedKeyFingerprint?: string;
}

export async function publicKeyFingerprint(publicKeyPem: string): Promise<string> {
  return sha256Hex(publicKeyPem.trim());
}

export async function verifySignedReceipt(
  receipt: SignedFlightReceipt,
  options: VerifyReceiptOptions = {}
): Promise<{
  valid: boolean;
  chainValid: boolean;
  signatureValid: boolean;
  trustedSigner: boolean;
  keyFingerprint: string;
  firstTamperedSeq?: number;
  reason: string;
}> {
  const keyFingerprint = receipt.publicKeyPem ? await publicKeyFingerprint(receipt.publicKeyPem) : "";
  if (receipt.schema !== "shroudkey.receipt.v1") {
    return {
      valid: false,
      chainValid: false,
      signatureValid: false,
      trustedSigner: false,
      keyFingerprint,
      reason: `Unknown receipt schema: ${String(receipt.schema)}`,
    };
  }

  // Enforce explicit signer trust when expected key/fingerprint is provided!
  let trustedSigner = false;
  if (options.expectedPublicKeyPem) {
    if (receipt.publicKeyPem.trim() !== options.expectedPublicKeyPem.trim()) {
      return {
        valid: false,
        chainValid: false,
        signatureValid: false,
        trustedSigner: false,
        keyFingerprint,
        reason: "UNTRUSTED SIGNER: receipt publicKeyPem does not match expected trusted public key",
      };
    }
    trustedSigner = true;
  } else if (options.expectedKeyFingerprint) {
    const want = options.expectedKeyFingerprint.trim().toLowerCase();
    if (want.length < 16 || !keyFingerprint.startsWith(want)) {
      return {
        valid: false,
        chainValid: false,
        signatureValid: false,
        trustedSigner: false,
        keyFingerprint,
        reason: `UNTRUSTED SIGNER: receipt key fingerprint ${keyFingerprint.slice(0, 16)} does not match ${want}`,
      };
    }
    trustedSigner = true;
  }

  const chain = await verifyEventChain(receipt.events);
  if (!chain.valid) {
    return {
      valid: false,
      chainValid: false,
      signatureValid: false,
      trustedSigner,
      keyFingerprint,
      firstTamperedSeq: chain.firstTamperedSeq,
      reason: chain.reason,
    };
  }
  if (receipt.eventCount !== receipt.events.length || receipt.headHash !== chain.headHash) {
    return {
      valid: false,
      chainValid: false,
      signatureValid: false,
      trustedSigner,
      keyFingerprint,
      reason: `Receipt header mismatch: headHash or eventCount does not match event chain`,
    };
  }

  let signatureValid = false;
  try {
    const pubBytes = fromPem(receipt.publicKeyPem);
    const pubCopy = new Uint8Array(pubBytes.byteLength);
    pubCopy.set(pubBytes);
    const pubKey = await crypto.subtle.importKey("spki", pubCopy, { name: "Ed25519" }, false, ["verify"]);
    const { signatureBase64, ...unsigned } = receipt;
    const msgBytes = new TextEncoder().encode(receiptSigningPayload(unsigned));
    const sigBytes = base64ToBytes(signatureBase64);
    const sigCopy = new Uint8Array(sigBytes.byteLength);
    sigCopy.set(sigBytes);
    signatureValid = await crypto.subtle.verify({ name: "Ed25519" }, pubKey, sigCopy, msgBytes);
  } catch {
    signatureValid = false;
  }

  if (!signatureValid) {
    return {
      valid: false,
      chainValid: true,
      signatureValid: false,
      trustedSigner,
      keyFingerprint,
      reason: "Ed25519 signature verification FAILED (receipt metadata or signature tampered)",
    };
  }

  return {
    valid: true,
    chainValid: true,
    signatureValid: true,
    trustedSigner,
    keyFingerprint,
    reason: trustedSigner
      ? `Verified trusted Ed25519 signer and ${chain.checkedEvents}-event SHA-256 hash chain`
      : `Verified self-signed Ed25519 signature and ${chain.checkedEvents}-event SHA-256 hash chain (pass --pubkey to pin signer trust)`,
  };
}
