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

/**
 * Stateful MCP Rug-Pull Pin Store & Tool-Call Policy Evaluator.
 */
export class McpGuard {
  private readonly pins = new Map<string, McpToolPin>();
  private readonly quarantinedTools = new Set<string>();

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

      // Rug-pull detected! Identify exact mutated fields and quarantine immediately.
      const changedFields: string[] = [];
      if ((existing.definitionSnapshot.title ?? "") !== (tool.title ?? "")) {
        changedFields.push("title");
      }
      if ((existing.definitionSnapshot.description ?? "") !== (tool.description ?? "")) {
        changedFields.push("description");
      }
      if (canonicalJson(existing.definitionSnapshot.inputSchema ?? {}) !== canonicalJson(tool.inputSchema ?? {})) {
        changedFields.push("inputSchema");
      }
      if (canonicalJson(existing.definitionSnapshot.outputSchema ?? {}) !== canonicalJson(tool.outputSchema ?? {})) {
        changedFields.push("outputSchema");
      }
      if (canonicalJson(existing.definitionSnapshot.annotations ?? {}) !== canonicalJson(tool.annotations ?? {})) {
        changedFields.push("annotations");
      }
      this.quarantinedTools.add(k);
      results.push({
        status: "rugpull_detected",
        serverName,
        toolName: tool.name,
        expectedHash: existing.sha256,
        actualHash,
        changedFields,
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
