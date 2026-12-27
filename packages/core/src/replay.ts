/**
 * Historical Flight-Log Policy Replay & What-If Diff Engine (`shroudkey replay`).
 *
 * Re-evaluates recorded session flight events (egress requests + MCP tool calls)
 * against a candidate `ShroudConfig` so developers can tighten `shroudkey.toml`
 * with exact visibility into what would be newly blocked, held, or allowed.
 */

import { evaluateEgressRequest } from "./policy.ts";
import { McpGuard } from "./mcp-guard.ts";
import type { ChainedFlightEvent, PolicyAction, ShroudConfig } from "./types.ts";

export interface PolicyReplayChange {
  seq: number;
  category: "egress" | "mcp";
  target: string;
  previousAction: PolicyAction;
  nextAction: PolicyAction;
  matchedRule: string;
  reason: string;
}

export interface PolicyReplayDiff {
  totalEvaluated: number;
  unchanged: number;
  newlyBlocked: PolicyReplayChange[];
  newlyHeld: PolicyReplayChange[];
  newlyAllowed: PolicyReplayChange[];
  changes: PolicyReplayChange[];
}

function inferPreviousAction(ev: ChainedFlightEvent): PolicyAction {
  if (ev.action === "allow" || ev.action === "ask" || ev.action === "deny") {
    return ev.action;
  }
  if (ev.kind === "egress_blocked" || ev.kind === "secret_exfil_blocked" || ev.kind === "mcp_tool_blocked" || ev.kind === "mcp_rugpull_quarantined") {
    return "deny";
  }
  if (ev.kind === "egress_held") {
    return "ask";
  }
  return "allow";
}

/**
 * Deterministically replay a session's recorded flight events against a candidate policy.
 */
export function replayEventsAgainstPolicy(
  events: ChainedFlightEvent[],
  candidateConfig: ShroudConfig
): PolicyReplayDiff {
  const newlyBlocked: PolicyReplayChange[] = [];
  const newlyHeld: PolicyReplayChange[] = [];
  const newlyAllowed: PolicyReplayChange[] = [];
  const changes: PolicyReplayChange[] = [];
  let totalEvaluated = 0;
  let unchanged = 0;

  // For MCP replay we evaluate policy rules (without rejecting unpinned tools unless denied/asked)
  const replayMcpConfig = { ...candidateConfig.mcp, pinToolDefinitions: false };
  const guard = new McpGuard();

  for (const ev of events) {
    if (
      (ev.kind === "egress_allowed" ||
        ev.kind === "egress_blocked" ||
        ev.kind === "egress_held" ||
        ev.kind === "secret_hydrated" ||
        ev.kind === "sigv4_resigned") &&
      ev.targetHost
    ) {
      totalEvaluated += 1;
      const prev = inferPreviousAction(ev);
      const method = ev.method ?? "GET";
      const path = ev.path ?? "/";
      const hasCreds = Boolean(ev.secretName) || ev.kind === "secret_hydrated" || ev.kind === "sigv4_resigned";
      const url = `https://${ev.targetHost}${path.startsWith("/") ? path : `/${path}`}`;
      const evalRes = evaluateEgressRequest(candidateConfig, url, method, "tier1_base_url", hasCreds);

      if (evalRes.action === prev) {
        unchanged += 1;
      } else {
        const change: PolicyReplayChange = {
          seq: ev.seq,
          category: "egress",
          target: `${method} ${ev.targetHost}${path}`,
          previousAction: prev,
          nextAction: evalRes.action,
          matchedRule: evalRes.matchedRule,
          reason: evalRes.reason,
        };
        changes.push(change);
        if (evalRes.action === "deny") newlyBlocked.push(change);
        else if (evalRes.action === "ask") newlyHeld.push(change);
        else newlyAllowed.push(change);
      }
      continue;
    }

    if (
      (ev.kind === "mcp_tool_allowed" || ev.kind === "mcp_tool_blocked") &&
      ev.metadata &&
      typeof ev.metadata["toolName"] === "string"
    ) {
      totalEvaluated += 1;
      const prev = inferPreviousAction(ev);
      const toolName = ev.metadata["toolName"];
      const serverName = ev.actor.startsWith("mcp:") ? ev.actor.slice(4) : ev.actor;
      const evalRes = guard.evaluateToolCall(serverName, toolName, {}, replayMcpConfig, []);

      if (evalRes.action === prev) {
        unchanged += 1;
      } else {
        const change: PolicyReplayChange = {
          seq: ev.seq,
          category: "mcp",
          target: `${serverName}:${toolName}`,
          previousAction: prev,
          nextAction: evalRes.action,
          matchedRule: evalRes.matchedRule,
          reason: evalRes.reason,
        };
        changes.push(change);
        if (evalRes.action === "deny") newlyBlocked.push(change);
        else if (evalRes.action === "ask") newlyHeld.push(change);
        else newlyAllowed.push(change);
      }
    }
  }

  return {
    totalEvaluated,
    unchanged,
    newlyBlocked,
    newlyHeld,
    newlyAllowed,
    changes,
  };
}
