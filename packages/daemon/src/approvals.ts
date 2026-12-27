/**
 * Real-Time Fail-Closed Hold-for-Approval Queue.
 *
 * Pauses write requests (`holdOnWrite`) or `ask`-tier MCP tool calls until an operator
 * approves or denies via Web Studio / CLI. Always fails closed (`denied`) on timeout!
 */

import { randomUUID } from "node:crypto";

export interface PendingApproval {
  id: string;
  sessionId: string;
  kind: "egress_write" | "mcp_tool" | "mcp_rugpull";
  title: string;
  detail: string;
  targetHost?: string;
  method?: string;
  path?: string;
  secretName?: string;
  toolName?: string;
  createdAt: string;
  expiresAt: string;
}

export type ApprovalResolution = "approved_once" | "approved_session" | "denied" | "timeout";

interface InternalApproval {
  item: PendingApproval;
  timer: ReturnType<typeof setTimeout>;
  resolve: (decision: ApprovalResolution) => void;
}

export class ApprovalQueue {
  private readonly pending = new Map<string, InternalApproval>();
  private readonly sessionAllowKeys = new Set<string>();
  private readonly listeners = new Set<(items: PendingApproval[]) => void>();
  private readonly defaultTimeoutMs: number;

  constructor(defaultTimeoutMs = 45_000) {
    this.defaultTimeoutMs = defaultTimeoutMs;
  }

  subscribe(fn: (items: PendingApproval[]) => void): () => void {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  private emit(): void {
    const list = this.listPending();
    for (const fn of this.listeners) {
      try {
        fn(list);
      } catch {
        // ignore listener failure
      }
    }
  }

  listPending(): PendingApproval[] {
    return Array.from(this.pending.values()).map((p) => p.item);
  }

  private scopeKey(req: Omit<PendingApproval, "id" | "createdAt" | "expiresAt">): string {
    // Include exact path so approving POST /repos/x/pulls NEVER approves POST /repos/x/keys!
    return [
      req.sessionId,
      req.kind,
      req.targetHost ?? "",
      req.method ?? "",
      req.path ?? "",
      req.toolName ?? "",
      req.secretName ?? "",
    ].join("|");
  }

  requestApproval(
    req: Omit<PendingApproval, "id" | "createdAt" | "expiresAt">,
    timeoutMs = this.defaultTimeoutMs
  ): Promise<ApprovalResolution> {
    const key = this.scopeKey(req);
    if (this.sessionAllowKeys.has(key)) {
      return Promise.resolve("approved_session");
    }

    const id = `apr_${randomUUID().slice(0, 8)}`;
    const now = Date.now();
    const item: PendingApproval = {
      ...req,
      id,
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(now + timeoutMs).toISOString(),
    };

    return new Promise<ApprovalResolution>((resolve) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        this.emit();
        resolve("timeout");
      }, timeoutMs);

      this.pending.set(id, { item, timer, resolve });
      this.emit();
    });
  }

  decide(id: string, decision: "approved_once" | "approved_session" | "denied"): boolean {
    const entry = this.pending.get(id);
    if (!entry) return false;
    clearTimeout(entry.timer);
    this.pending.delete(id);
    if (decision === "approved_session") {
      this.sessionAllowKeys.add(this.scopeKey(entry.item));
    }
    this.emit();
    entry.resolve(decision);
    return true;
  }

  denyAllForSession(sessionId: string): number {
    let count = 0;
    for (const [id, entry] of this.pending.entries()) {
      if (entry.item.sessionId === sessionId) {
        clearTimeout(entry.timer);
        this.pending.delete(id);
        entry.resolve("denied");
        count++;
      }
    }
    if (count > 0) this.emit();
    return count;
  }
}
