// Exercise the real control server without listening on a TCP port.
// Test transport only. All session data and checkpoints live in a disposable directory.
import { EventEmitter } from "node:events";
import { Readable } from "node:stream";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { createInterface } from "node:readline";
import {
  ApprovalQueue,
  FlightStore,
  LocalVault,
  StudioControlServer,
  createWorkspaceCheckpoint,
} from "../../packages/daemon/src/index.ts";
import { GhostBroker, McpGuard, createDefaultConfig } from "../../packages/core/src/index.ts";

const dir = mkdtempSync(join(tmpdir(), "studio-smoke-"));
const store = new FlightStore(":memory:");
const vault = new LocalVault(dir, "temporary smoke test");
const broker = new GhostBroker();
const guard = new McpGuard();
const approvals = new ApprovalQueue(120000);
const cfg = createDefaultConfig();
const server = new StudioControlServer({
  config: cfg,
  store,
  vault,
  guard,
  broker,
  approvals,
  workspaceDir: dir,
  studioStaticDir: resolve("apps/studio"),
  onKillSession: (sid) => sid === "sk_test",
});
const sessionId = "sk_test";
async function seed() {
  writeFileSync(join(dir, "sample.txt"), "before");
  const checkpoint = createWorkspaceCheckpoint(dir, sessionId);
  store.createSession({
    sessionId,
    agent: "Claude Code",
    cwd: dir,
    command: "demo",
    mode: "learn",
    status: "running",
    startedAt: new Date().toISOString(),
    endedAt: null,
    checkpointRef: checkpoint.ref,
    pid: 1234,
  });
  writeFileSync(join(dir, "sample.txt"), "after");
  await broker.registerSecret({ name: "DEMO", provider: "generic", scopes: [] }, "synthetic");
  await guard.inspectToolsList("docs", [{ name: "read_docs", description: "Read <b>docs</b>" }]);
  store.saveMcpPin(guard.listPins()[0]!);
  for (const [kind, summary] of [
    ["sandbox_launch", "Agent launched"],
    ["egress_allowed", "GET api.github.com"],
    ["secret_hydrated", "DEMO · api.github.com"],
    ["egress_allowed", "GET registry.npmjs.org"],
    ["egress_blocked", "POST collector.example"],
    ["mcp_tool_allowed", "docs · read_docs"],
    ["egress_allowed", "GET api.github.com"],
    ["egress_held", "POST api.stripe.com/v1/charges"],
  ] as const)
    await store.appendEvent({ sessionId, kind, summary, actor: "agent", severity: "info" });
  for (const title of ["Confirm Stripe write", "Update project", "Create issue"])
    void approvals.requestApproval({
      sessionId,
      kind: "egress_write",
      title,
      detail: "A write requires your approval.",
      targetHost: "api.stripe.com",
      method: "POST",
      path: "/v1/charges",
    });
}
let stream = "";
try {
  for await (const line of createInterface({ input: process.stdin })) {
    const { url, method, body } = JSON.parse(line);
    if (url === "seed") {
      await seed();
      console.log("{}");
      continue;
    }
    if (url === "end") break;
    const req = Object.assign(Readable.from(body ? [Buffer.from(body)] : []), {
      method,
      url,
      headers: { origin: server.url },
    });
    let status = 0;
    const res = Object.assign(new EventEmitter(), {
      writeHead(code: number) {
        status = code;
      },
      write(chunk: string) {
        stream += chunk;
      },
      end(data: string) {
        console.log(JSON.stringify({ status, data }));
      },
    });
    await server["handle"](req as any, res as any);
    if (url === "/api/stream") {
      await store.appendEvent({
        sessionId,
        kind: "egress_allowed",
        summary: "SSE update · <img src=x onerror=alert(1)>",
        actor: "demo",
        severity: "info",
      });
      void approvals.requestApproval({
        sessionId,
        kind: "mcp_tool",
        title: "Review tool",
        detail: "<img src=x>",
      });
      console.log(JSON.stringify({ status, data: stream }));
      res.emit("close");
    }
  }
} finally {
  approvals.denyAllForSession(sessionId);
  store.close();
  rmSync(dir, { force: true, recursive: true });
}
