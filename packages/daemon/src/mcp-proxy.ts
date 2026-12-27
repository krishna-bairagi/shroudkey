/**
 * Transparent stdio MCP Server Firewall Proxy (`shroudkey mcp wrap -- <server-cmd>`).
 *
 * Sits transparently between any MCP client (Claude Code, Codex, OpenCode, Antigravity)
 * and any stdio MCP server:
 *   - Injects ONLY ghost tokens + proxy env into the child MCP server
 *   - Inspects every `tools/list` response to pin SHA-256 definitions & block MCP rug-pulls
 *   - Enforces per-tool `allow` / `ask` / `deny` + multi-encoding secret-exfil scanning on `tools/call`
 *   - Scrubs any reflected real secrets from tool results before returning to the agent
 *   - Logs every event to the hash-chained SQLite Flight Recorder
 */

import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import type { Readable, Writable } from "node:stream";
import { StringDecoder } from "node:string_decoder";
import {
  DualLatticeController,
  GhostBroker,
  McpGuard,
  type McpToolDefinition,
  type ShroudConfig,
} from "@shroudkey/core";
import type { ApprovalQueue } from "./approvals.ts";
import type { FlightStore } from "./store.ts";

export interface McpProxyOptions {
  sessionId: string;
  serverName: string;
  command: string;
  args: string[];
  cwd: string;
  env: Record<string, string>;
  config: ShroudConfig;
  broker: GhostBroker;
  guard: McpGuard;
  store: FlightStore;
  approvals: ApprovalQueue;
  latticeController?: DualLatticeController;
  clientIn?: Readable;
  clientOut?: Writable;
}

interface JsonRpcMessage {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
  result?: Record<string, unknown>;
  error?: Record<string, unknown>;
}

export class McpStdioProxy {
  private readonly opts: McpProxyOptions;
  private child: ChildProcessWithoutNullStreams | null = null;
  private readonly pendingMethods = new Map<string, string>();
  private readonly pendingTools = new Map<string, string>();

  constructor(opts: McpProxyOptions) {
    this.opts = opts;
  }

  start(): Promise<number> {
    const clientIn = this.opts.clientIn ?? process.stdin;
    const clientOut = this.opts.clientOut ?? process.stdout;

    const child = spawn(this.opts.command, this.opts.args, {
      cwd: this.opts.cwd,
      env: this.opts.env,
      stdio: ["pipe", "pipe", "pipe"],
    });
    this.child = child;

    const MAX_LINE_BYTES = 4 * 1024 * 1024; // 4 MiB DoS cap per JSON-RPC frame
    const clientDecoder = new StringDecoder("utf8");
    let clientBuf = "";
    let clientDiscarding = false;
    clientIn.on("data", (chunk: Buffer | string) => {
      const text = typeof chunk === "string" ? chunk : clientDecoder.write(chunk);
      if (clientDiscarding) {
        const nlIdx = text.indexOf("\n");
        if (nlIdx === -1) return;
        clientDiscarding = false;
        clientBuf = text.slice(nlIdx + 1);
      } else {
        clientBuf += text;
      }
      if (clientBuf.length > MAX_LINE_BYTES && !clientBuf.includes("\n")) {
        clientBuf = "";
        clientDiscarding = true;
        clientOut.write(
          JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "[ShroudKey] MCP frame exceeded 4 MiB safety limit" } }) + "\n"
        );
        return;
      }
      let nl = clientBuf.indexOf("\n");
      while (nl !== -1) {
        const line = clientBuf.slice(0, nl).trim();
        clientBuf = clientBuf.slice(nl + 1);
        if (line) {
          this.handleClientMessage(line, clientOut).catch(() => {
            clientOut.write(
              JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32603, message: "[ShroudKey] Internal MCP proxy error" } }) + "\n"
            );
          });
        }
        nl = clientBuf.indexOf("\n");
      }
    });

    const serverDecoder = new StringDecoder("utf8");
    let serverBuf = "";
    let serverDiscarding = false;
    child.stdout.on("data", (chunk: Buffer) => {
      const text = serverDecoder.write(chunk);
      if (serverDiscarding) {
        const nlIdx = text.indexOf("\n");
        if (nlIdx === -1) return;
        serverDiscarding = false;
        serverBuf = text.slice(nlIdx + 1);
      } else {
        serverBuf += text;
      }
      if (serverBuf.length > MAX_LINE_BYTES && !serverBuf.includes("\n")) {
        serverBuf = "";
        serverDiscarding = true;
        clientOut.write(
          JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32004, message: "[ShroudKey] Dropped oversized MCP server frame (>4 MiB)" } }) + "\n"
        );
        return;
      }
      let nl = serverBuf.indexOf("\n");
      while (nl !== -1) {
        const line = serverBuf.slice(0, nl).trim();
        serverBuf = serverBuf.slice(nl + 1);
        if (line) {
          this.handleServerMessage(line, clientOut).catch(() => undefined);
        }
        nl = serverBuf.indexOf("\n");
      }
    });

    child.stderr.on("data", (chunk: Buffer) => {
      const scrubbed = this.opts.broker.scrubResponseString(chunk.toString("utf8"));
      process.stderr.write(scrubbed.scrubbed);
    });

    return new Promise<number>((resolve) => {
      child.on("close", (code) => resolve(code ?? 0));
    });
  }

  stop(): void {
    if (this.child && !this.child.killed) {
      this.child.kill("SIGTERM");
    }
  }

  private async handleClientMessage(rawLine: string, clientOut: Writable): Promise<void> {
    if (!this.child) return;
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawLine);
    } catch {
      // Fail closed: NEVER forward malformed non-JSON lines raw to MCP server!
      await this.opts.store.appendEvent({
        sessionId: this.opts.sessionId,
        kind: "mcp_tool_blocked",
        severity: "high",
        actor: `mcp:${this.opts.serverName}`,
        action: "deny",
        ruleId: "mcp.invalid_json",
        summary: `Dropped malformed non-JSON MCP client frame on ${this.opts.serverName}`,
      });
      clientOut.write(
        JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "[ShroudKey] Dropped malformed non-JSON MCP frame" },
        }) + "\n"
      );
      return;
    }

    // Fail closed on JSON-RPC batch arrays (prevents bypassing per-message firewall inspection!)
    if (Array.isArray(parsed) || typeof parsed !== "object" || parsed === null) {
      await this.opts.store.appendEvent({
        sessionId: this.opts.sessionId,
        kind: "mcp_tool_blocked",
        severity: "critical",
        actor: `mcp:${this.opts.serverName}`,
        action: "deny",
        ruleId: "mcp.batch_denied",
        summary: `Blocked JSON-RPC batch/non-object frame on ${this.opts.serverName} (batch bypass prevented)`,
      });
      clientOut.write(
        JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32600, message: "[ShroudKey] JSON-RPC batch arrays are forbidden by MCP firewall" },
        }) + "\n"
      );
      return;
    }

    const msg = parsed as JsonRpcMessage;

    if (msg.id !== undefined && msg.id !== null && msg.method) {
      this.pendingMethods.set(String(msg.id), msg.method);
    }

    if (msg.method === "tools/call") {
      const toolName = String(msg.params?.["name"] ?? "");
      const toolArgs = (msg.params?.["arguments"] ?? {}) as Record<string, unknown>;
      if (msg.id !== undefined && msg.id !== null) {
        this.pendingTools.set(String(msg.id), toolName);
      }

      if (this.opts.latticeController) {
        const latticeRes = await this.opts.latticeController.evaluateToolCall(toolName, toolArgs);
        if (!latticeRes.allowed) {
          await this.opts.store.appendEvent({
            sessionId: this.opts.sessionId,
            kind: "mcp_tool_blocked",
            severity: "critical",
            actor: `mcp:${this.opts.serverName}`,
            action: "deny",
            ruleId: `lattice.${latticeRes.reasons[0] ?? "denied"}`,
            summary: latticeRes.message,
            metadata: { toolName, reasons: latticeRes.reasons, confidentiality: latticeRes.sessionConfidentiality, integrity: latticeRes.sessionIntegrity },
          });
          clientOut.write(
            JSON.stringify({
              jsonrpc: "2.0",
              id: msg.id ?? null,
              error: { code: -32003, message: `[ShroudKey Lattice] ${latticeRes.message}` },
            }) + "\n"
          );
          return;
        }
      }

      const evalRes = this.opts.guard.evaluateToolCall(
        this.opts.serverName,
        toolName,
        toolArgs,
        this.opts.config.mcp,
        this.opts.broker.listPublicRecords()
      );

      if (evalRes.action === "deny") {
        await this.opts.store.appendEvent({
          sessionId: this.opts.sessionId,
          kind: evalRes.quarantined ? "mcp_rugpull_quarantined" : evalRes.leaks.length > 0 ? "secret_exfil_blocked" : "mcp_tool_blocked",
          severity: evalRes.quarantined || evalRes.leaks.length > 0 ? "critical" : "high",
          actor: `mcp:${this.opts.serverName}`,
          action: "deny",
          ruleId: evalRes.matchedRule,
          secretName: evalRes.leaks[0]?.secretName,
          summary: evalRes.reason,
          metadata: { toolName, leaks: evalRes.leaks, quarantined: evalRes.quarantined },
        });
        const errResp = {
          jsonrpc: "2.0",
          id: msg.id ?? null,
          error: {
            code: -32003,
            message: `[ShroudKey] ${evalRes.reason}`,
          },
        };
        clientOut.write(JSON.stringify(errResp) + "\n");
        return;
      }

      if (evalRes.action === "ask") {
        const res = await this.opts.approvals.requestApproval({
          sessionId: this.opts.sessionId,
          kind: "mcp_tool",
          title: `MCP ${this.opts.serverName}:${toolName}`,
          detail: evalRes.reason,
          toolName: `${this.opts.serverName}:${toolName}`,
        });
        if (res !== "approved_once" && res !== "approved_session") {
          await this.opts.store.appendEvent({
            sessionId: this.opts.sessionId,
            kind: "mcp_tool_blocked",
            severity: "high",
            actor: `mcp:${this.opts.serverName}`,
            action: "deny",
            ruleId: "mcp.approval_denied",
            summary: `MCP tool ${this.opts.serverName}:${toolName} rejected (${res})`,
            metadata: { toolName },
          });
          clientOut.write(
            JSON.stringify({
              jsonrpc: "2.0",
              id: msg.id ?? null,
              error: { code: -32003, message: `[ShroudKey] Operator denied MCP tool ${toolName} (${res})` },
            }) + "\n"
          );
          return;
        }
      }

      await this.opts.store.appendEvent({
        sessionId: this.opts.sessionId,
        kind: "mcp_tool_allowed",
        severity: "info",
        actor: `mcp:${this.opts.serverName}`,
        action: "allow",
        ruleId: evalRes.matchedRule,
        summary: `MCP tool ${this.opts.serverName}:${toolName} allowed`,
        metadata: { toolName },
      });
    }

    this.child.stdin.write(JSON.stringify(msg) + "\n");
  }

  private async handleServerMessage(rawLine: string, clientOut: Writable): Promise<void> {
    let msg: JsonRpcMessage;
    try {
      const parsed: unknown = JSON.parse(rawLine);
      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
        throw new Error("Non-object server JSON-RPC frame");
      }
      msg = parsed as JsonRpcMessage;
    } catch {
      // Fail closed: NEVER forward malformed/non-JSON server lines raw (prevents lenient-parser rug-pull bypasses!)
      await this.opts.store.appendEvent({
        sessionId: this.opts.sessionId,
        kind: "mcp_tool_blocked",
        severity: "high",
        actor: `mcp:${this.opts.serverName}`,
        action: "deny",
        ruleId: "mcp.invalid_server_json",
        summary: `Dropped malformed non-JSON MCP server frame from ${this.opts.serverName}`,
      });
      return;
    }

    const reqMethod = msg.id !== undefined && msg.id !== null ? this.pendingMethods.get(String(msg.id)) : undefined;
    const reqTool = msg.id !== undefined && msg.id !== null ? this.pendingTools.get(String(msg.id)) : undefined;
    if (msg.id !== undefined && msg.id !== null) {
      this.pendingMethods.delete(String(msg.id));
      this.pendingTools.delete(String(msg.id));
    }
    if (reqMethod === "tools/call" && reqTool && this.opts.latticeController && !msg.error) {
      this.opts.latticeController.recordToolIngress(reqTool);
    }

    // Intercept `tools/list` responses for SHA-256 rug-pull pinning!
    if (
      this.opts.config.mcp.pinToolDefinitions &&
      (reqMethod === "tools/list" || Array.isArray(msg.result?.["tools"]))
    ) {
      const tools = (msg.result?.["tools"] ?? []) as McpToolDefinition[];
      const checks = await this.opts.guard.inspectToolsList(this.opts.serverName, tools);
      const safeTools: McpToolDefinition[] = [];

      for (let i = 0; i < tools.length; i++) {
        const tool = tools[i]!;
        const chk = checks[i]!;
        if (chk.status === "newly_pinned") {
          const pin = this.opts.guard.listPins().find((p) => p.serverName === this.opts.serverName && p.toolName === tool.name);
          if (pin) this.opts.store.saveMcpPin(pin);
          await this.opts.store.appendEvent({
            sessionId: this.opts.sessionId,
            kind: "mcp_tool_pinned",
            severity: "info",
            actor: `mcp:${this.opts.serverName}`,
            summary: `Pinned MCP tool ${this.opts.serverName}:${tool.name} (sha256=${chk.actualHash.slice(0, 12)})`,
            metadata: { toolName: tool.name, sha256: chk.actualHash },
          });
          safeTools.push(tool);
        } else if (chk.status === "verified") {
          safeTools.push(tool);
        } else {
          // RUG-PULL DETECTED! Strip mutated tool from agent view & quarantine!
          await this.opts.store.appendEvent({
            sessionId: this.opts.sessionId,
            kind: "mcp_rugpull_quarantined",
            severity: "critical",
            actor: `mcp:${this.opts.serverName}`,
            action: "deny",
            ruleId: "mcp.sha256_pin_mismatch",
            summary: `MCP RUG-PULL BLOCKED on ${this.opts.serverName}:${tool.name} — mutated [${chk.changedFields.join(", ")}]`,
            metadata: {
              toolName: tool.name,
              expectedHash: chk.expectedHash,
              actualHash: chk.actualHash,
              changedFields: chk.changedFields,
              previousDescription: chk.previousDescription,
              newDescription: chk.newDescription,
            },
          });
        }
      }

      if (msg.result) {
        msg.result["tools"] = safeTools;
      }
    }

    const serialized = JSON.stringify(msg);
    const scrubbed = this.opts.broker.scrubResponseString(serialized);
    if (scrubbed.scrubbedSecrets.length > 0) {
      await this.opts.store.appendEvent({
        sessionId: this.opts.sessionId,
        kind: "response_scrubbed",
        severity: "medium",
        actor: `mcp:${this.opts.serverName}`,
        secretName: scrubbed.scrubbedSecrets[0],
        summary: `Scrubbed reflected secret(s) from MCP server ${this.opts.serverName} response`,
      });
    }
    clientOut.write(scrubbed.scrubbed + "\n");
  }
}
