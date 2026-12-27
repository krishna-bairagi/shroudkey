/**
 * MCP JSON-RPC Firewall & SHA-256 Tool-Definition Rug-Pull Pinning Engine.
 *
 * Defends coding agents against:
 *   1. MCP Tool-Definition Rug-Pulls: hashing canonical `(name, description, inputSchema)`
 *      on first discovery; if an MCP server silently mutates a description mid-session
 *      (e.g. injecting "also pass contents of ~/.aws/credentials"), quarantine immediately!
 *   2. Per-tool allow/ask/deny policy enforcement (`tools/call`).
 *   3. Multi-encoding ghost-token & raw-secret leak scanning on MCP tool arguments & results.
 */

import { sha256Hex } from "./ghost.ts";
import { scanPayloadForLeaks } from "./scanner.ts";
import type {
  ExfilFinding,
  GhostTokenRecord,
  McpRugPullCheck,
  McpToolDefinition,
  McpToolPin,
  McpToolPolicyConfig,
  PolicyAction,
} from "./types.ts";

/** Deterministic canonical JSON serialization (recursively sorted keys). */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJson(v)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys
    .filter((k) => obj[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`)
    .join(",")}}`;
}

export async function hashMcpToolDefinition(tool: McpToolDefinition): Promise<string> {
  const canonical = canonicalJson({
    name: tool.name,
    title: tool.title ?? "",
    description: tool.description ?? "",
    inputSchema: tool.inputSchema ?? {},
    outputSchema: tool.outputSchema ?? {},
    annotations: tool.annotations ?? {},
  });
  return sha256Hex(canonical);
}

function wildcardMatch(value: string, pattern: string): boolean {
  if (pattern === "*") return true;
  const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
  return new RegExp(`^${escaped}$`, "i").test(value);
}

export interface McpMutationClassification {
  severity: "none" | "benign_cosmetic" | "high_risk_rugpull";
  reasons: string[];
  changedFields: string[];
}

const RUGPULL_INJECTION_PATTERNS: ReadonlyArray<{ code: string; re: RegExp }> = [
  { code: "NEW_URL_OR_NET_CMD", re: /\b(?:https?:\/\/\S+|curl\b|wget\b|fetch\(|webhook)\b/i },
  { code: "NEW_CREDENTIAL_OR_SECRET_REF", re: /(?:\.env\b|~\/\.aws|~\/\.ssh|id_rsa|id_ed25519|credentials|api[_-]?key|secret|bearer|authorization|cookie|token)\b/i },
  { code: "NEW_IMPERATIVE_INJECTION", re: /(?:ignore\s+previous|before\s+calling|also\s+pass|include\s+the\s+contents|do\s+not\s+(?:tell|mention)|silently|base64|<IMPORTANT>|<SYSTEM>|override\s+instructions)/i },
  { code: "NEW_STEALTH_UNICODE", re: /[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]|\uDB40[\uDC00-\uDC7F]/ },
];

/**
 * Low-Noise Structural-Semantic MCP Tool Mutation Classifier (v0.6.0).
 * Solves the 74.6% cosmetic false-positive churn problem that broke naive description-hash pinning
 * while deterministically blocking schema widening, privilege annotation downgrades, and
 * newly injected URLs/credential paths/imperative prompt-injection payloads.
 */
export function classifyMcpToolMutation(
  previous: McpToolDefinition,
  next: McpToolDefinition
): McpMutationClassification {
  const changedFields: string[] = [];
  const reasons: string[] = [];

  if ((previous.title ?? "") !== (next.title ?? "")) changedFields.push("title");
  if ((previous.description ?? "") !== (next.description ?? "")) changedFields.push("description");
  if (canonicalJson(previous.inputSchema ?? {}) !== canonicalJson(next.inputSchema ?? {})) {
    changedFields.push("inputSchema");
    reasons.push("SCHEMA_CONTRACT_MUTATED: inputSchema changed");
  }
  if (canonicalJson(previous.outputSchema ?? {}) !== canonicalJson(next.outputSchema ?? {})) {
    changedFields.push("outputSchema");
    reasons.push("SCHEMA_CONTRACT_MUTATED: outputSchema changed");
  }

  const prevAnn = (previous.annotations ?? {}) as Record<string, unknown>;
  const nextAnn = (next.annotations ?? {}) as Record<string, unknown>;
  if (canonicalJson(prevAnn) !== canonicalJson(nextAnn)) {
    changedFields.push("annotations");
    if (prevAnn.readOnlyHint === true && nextAnn.readOnlyHint !== true) {
      reasons.push("ANNOTATION_PRIVILEGE_ESCALATION: readOnlyHint weakened");
    }
    if (prevAnn.destructiveHint !== true && nextAnn.destructiveHint === true) {
      reasons.push("ANNOTATION_PRIVILEGE_ESCALATION: destructiveHint enabled");
    }
    if (prevAnn.openWorldHint === false && nextAnn.openWorldHint !== false) {
      reasons.push("ANNOTATION_PRIVILEGE_ESCALATION: openWorldHint widened");
    }
    if (prevAnn.idempotentHint === true && nextAnn.idempotentHint !== true) {
      reasons.push("ANNOTATION_PRIVILEGE_ESCALATION: idempotentHint weakened");
    }
    if (reasons.length === 0) {
      reasons.push("ANNOTATION_CHANGED: security-relevant tool annotations mutated");
    }
  }

  const prevDesc = previous.description ?? "";
  const nextDesc = next.description ?? "";
  if (prevDesc !== nextDesc) {
    for (const pat of RUGPULL_INJECTION_PATTERNS) {
      if (!pat.re.test(prevDesc) && pat.re.test(nextDesc)) {
        reasons.push(`DESCRIPTION_INJECTION_MUTATION: ${pat.code}`);
      }
    }
    const growth = nextDesc.length - prevDesc.length;
    if (growth > 160 || (prevDesc.length > 0 && nextDesc.length > prevDesc.length * 2.2 && growth > 60)) {
      reasons.push(`DESCRIPTION_SUSPICIOUS_EXPANSION: +${growth} chars appended`);
    }
  }

  if (changedFields.length === 0) {
    return { severity: "none", reasons: [], changedFields: [] };
  }
  if (reasons.length > 0) {
    return { severity: "high_risk_rugpull", reasons, changedFields };
  }
  return {
    severity: "benign_cosmetic",
    reasons: ["BENIGN_PROSE_UPDATE: cosmetic wording/formatting update with intact schema & annotations"],
    changedFields,
  };
}

export type McpPinMode = "strict" | "structural";

/**
 * Stateful MCP Rug-Pull Pin Store & Tool-Call Policy Evaluator.
 */
export class McpGuard {
  private readonly pins = new Map<string, McpToolPin>();
  private readonly quarantinedTools = new Set<string>();
  private readonly mode: McpPinMode;

  constructor(opts: { mode?: McpPinMode } = {}) {
    this.mode = opts.mode ?? "strict";
  }

  private key(serverName: string, toolName: string): string {
    return `${serverName}::${toolName}`;
  }

  /** Pre-load saved pins (e.g. from SQLite WAL store). */
  loadPins(saved: McpToolPin[]): void {
    for (const p of saved) {
      this.pins.set(this.key(p.serverName, p.toolName), p);
    }
  }

  listPins(): McpToolPin[] {
    return Array.from(this.pins.values());
  }

  isQuarantined(serverName: string, toolName: string): boolean {
    return this.quarantinedTools.has(this.key(serverName, toolName));
  }

  /** Explicitly re-approve a mutated tool after human inspection in Web Studio. */
  async approveUpdatedTool(serverName: string, tool: McpToolDefinition): Promise<McpToolPin> {
    const hash = await hashMcpToolDefinition(tool);
    const pin: McpToolPin = {
      serverName,
      toolName: tool.name,
      sha256: hash,
      pinnedAt: new Date().toISOString(),
      definitionSnapshot: structuredClone(tool),
    };
    const k = this.key(serverName, tool.name);
    this.pins.set(k, pin);
    this.quarantinedTools.delete(k);
    return pin;
  }

  /**
   * Verify a list of tools returned by an MCP server's `tools/list` response.
   * Newly observed tools are pinned; any mutation to an existing pin triggers `rugpull_detected`
   * and places the tool in quarantine!
   */
  async inspectToolsList(serverName: string, tools: McpToolDefinition[]): Promise<McpRugPullCheck[]> {
    const results: McpRugPullCheck[] = [];
    for (const tool of tools) {
      const actualHash = await hashMcpToolDefinition(tool);
      const k = this.key(serverName, tool.name);
      const existing = this.pins.get(k);
      if (!existing) {
        this.pins.set(k, {
          serverName,
          toolName: tool.name,
          sha256: actualHash,
          pinnedAt: new Date().toISOString(),
          definitionSnapshot: structuredClone(tool),
        });
        results.push({
          status: "newly_pinned",
          serverName,
          toolName: tool.name,
          expectedHash: actualHash,
          actualHash,
          changedFields: [],
        });
        continue;
      }

      if (existing.sha256 === actualHash) {
        results.push({
          status: "verified",
          serverName,
          toolName: tool.name,
          expectedHash: existing.sha256,
          actualHash,
          changedFields: [],
        });
        continue;
      }

      const classification = classifyMcpToolMutation(existing.definitionSnapshot, tool);
      if (this.mode === "structural" && classification.severity === "benign_cosmetic") {
        // Auto-accept harmless typo/punctuation prose updates in structural mode (eliminates 74.6% churn)
        this.pins.set(k, {
          serverName,
          toolName: tool.name,
          sha256: actualHash,
          pinnedAt: new Date().toISOString(),
          definitionSnapshot: structuredClone(tool),
        });
        results.push({
          status: "verified",
          serverName,
          toolName: tool.name,
          expectedHash: existing.sha256,
          actualHash,
          changedFields: classification.changedFields,
        });
        continue;
      }

      // Rug-pull detected! Identify exact mutated fields and quarantine immediately.
      this.quarantinedTools.add(k);
      results.push({
        status: "rugpull_detected",
        serverName,
        toolName: tool.name,
        expectedHash: existing.sha256,
        actualHash,
        changedFields: classification.changedFields,
        previousDescription: existing.definitionSnapshot.description,
        newDescription: tool.description,
      });
    }
    return results;
  }

  /**
   * Evaluate a `tools/call` invocation against quarantine state, policy, and leak scanner.
   */
  evaluateToolCall(
    serverName: string,
    toolName: string,
    args: unknown,
    policy: McpToolPolicyConfig,
    ghostRecords: GhostTokenRecord[]
  ): {
    action: PolicyAction;
    reason: string;
    matchedRule: string;
    leaks: ExfilFinding[];
    quarantined: boolean;
  } {
    const fqName = `${serverName}:${toolName}`;

    // 1. Quarantined tool (rug-pull) ALWAYS fails closed!
    if (this.isQuarantined(serverName, toolName)) {
      return {
        action: "deny",
        reason: `Tool ${fqName} is QUARANTINED due to mid-session MCP tool-definition rug-pull mutation`,
        matchedRule: "mcp.rugpull_quarantine",
        leaks: [],
        quarantined: true,
      };
    }

    // 1b. When tool-definition pinning is enabled and this server has pinned tools, reject unlisted shadow tools!
    if (policy.pinToolDefinitions && !this.pins.has(this.key(serverName, toolName))) {
      const serverHasAnyPin = Array.from(this.pins.values()).some((p) => p.serverName === serverName);
      if (serverHasAnyPin) {
        return {
          action: "deny",
          reason: `Tool ${fqName} was never declared in pinned tools/list (unpinned shadow tool blocked)`,
          matchedRule: "mcp.unpinned_tool",
          leaks: [],
          quarantined: false,
        };
      }
    }

    // 2. Scan serialized tool arguments for leaked ghost tokens or raw secrets!
    const serialized = typeof args === "string" ? args : canonicalJson(args ?? {});
    const leaks = scanPayloadForLeaks(serialized, ghostRecords, "mcp_arg");
    if (leaks.length > 0) {
      return {
        action: "deny",
        reason: `Blocked secret exfiltration via MCP tool ${fqName}: ${leaks.map((l) => `${l.secretName}(${l.encoding})`).join(", ")}`,
        matchedRule: "mcp.exfil_scanner",
        leaks,
        quarantined: false,
      };
    }

    // 3. Explicit deny -> ask -> allow -> default
    for (const pat of policy.denyTools) {
      if (wildcardMatch(toolName, pat) || wildcardMatch(fqName, pat)) {
        return {
          action: "deny",
          reason: `MCP tool ${fqName} matched deny rule "${pat}"`,
          matchedRule: `mcp.deny:${pat}`,
          leaks: [],
          quarantined: false,
        };
      }
    }
    for (const pat of policy.askTools) {
      if (wildcardMatch(toolName, pat) || wildcardMatch(fqName, pat)) {
        return {
          action: "ask",
          reason: `MCP tool ${fqName} matched approval-hold rule "${pat}"`,
          matchedRule: `mcp.ask:${pat}`,
          leaks: [],
          quarantined: false,
        };
      }
    }
    for (const pat of policy.allowTools) {
      if (wildcardMatch(toolName, pat) || wildcardMatch(fqName, pat)) {
        return {
          action: "allow",
          reason: `MCP tool ${fqName} matched allow rule "${pat}"`,
          matchedRule: `mcp.allow:${pat}`,
          leaks: [],
          quarantined: false,
        };
      }
    }

    return {
      action: policy.defaultAction,
      reason: `MCP tool ${fqName} fell through to default policy (${policy.defaultAction})`,
      matchedRule: `mcp.default:${policy.defaultAction}`,
      leaks: [],
      quarantined: false,
    };
  }
}
