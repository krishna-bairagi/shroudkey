/**
 * Local Control API + Live SSE Event Stream Server + Embedded Web Studio Host (`127.0.0.1:<studioPort>`).
 */

import { randomBytes } from "node:crypto";
import http, { type IncomingMessage, type ServerResponse } from "node:http";
import { existsSync, readFileSync } from "node:fs";
import { extname, join } from "node:path";
import {
  GhostBroker,
  McpGuard,
  createSignedReceipt,
  evaluateEgressRequest,
  parseShroudToml,
  replayEventsAgainstPolicy,
  serializeShroudToml,
  synthesizeLearnedPolicy,
  verifyEventChain,
  type ShroudConfig,
} from "@shroudkey/core";
import type { ApprovalQueue } from "./approvals.ts";
import { restoreWorkspaceCheckpoint } from "./rollback.ts";
import type { FlightStore } from "./store.ts";
import type { LocalVault } from "./vault.ts";

export interface ControlServerOptions {
  port?: number;
  workspaceDir: string;
  /** External ShroudKey state directory (used for Shadow-Git checkpoint rollback). */
  stateDir?: string;
  config: ShroudConfig;
  vault: LocalVault;
  broker: GhostBroker;
  guard: McpGuard;
  store: FlightStore;
  approvals: ApprovalQueue;
  studioStaticDir?: string;
  /** Per-launch bearer token for Control API authentication (auto-generated CSPRNG if omitted). */
  authToken?: string;
  /** Disable bearer auth ONLY for isolated internal test doubles (default: true — enforced!). */
  requireAuth?: boolean;
  onConfigUpdated?: (next: ShroudConfig) => void;
  onKillSession?: (sessionId: string) => boolean;
}

const MIME: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".woff2": "font/woff2",
  ".txt": "text/plain; charset=utf-8",
};

function sendJson(res: ServerResponse, status: number, data: unknown): void {
  const body = JSON.stringify(data, null, 2);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": String(Buffer.byteLength(body)),
    "cache-control": "no-store",
  });
  res.end(body);
}

const MAX_CONTROL_BODY_BYTES = 2 * 1024 * 1024; // 2 MiB hard bound

function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;
    req.on("data", (c: Buffer) => {
      if (settled) return;
      total += c.length;
      if (total > MAX_CONTROL_BODY_BYTES) {
        settled = true;
        req.destroy();
        reject(new Error(`Control API request body exceeded ${MAX_CONTROL_BODY_BYTES} bytes`));
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => {
      if (settled) return;
      settled = true;
      try {
        const txt = Buffer.concat(chunks).toString("utf8").trim();
        resolve(txt ? (JSON.parse(txt) as Record<string, unknown>) : {});
      } catch (err) {
        reject(err);
      }
    });
    req.on("error", (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
  });
}

export class StudioControlServer {
  private readonly server: http.Server;
  private readonly opts: ControlServerOptions;
  private readonly token: string;
  private boundPort = 0;
  private readonly streams = new Set<ServerResponse>();

  constructor(opts: ControlServerOptions) {
    this.opts = opts;
    this.token = opts.authToken ?? randomBytes(24).toString("hex");
    this.server = http.createServer((req, res) => {
      void this.handle(req, res);
    });
  }

  get authToken(): string {
    return this.token;
  }

  get port(): number {
    return this.boundPort;
  }

  get url(): string {
    return `http://127.0.0.1:${this.boundPort}`;
  }

  async start(): Promise<number> {
    await new Promise<void>((resolve, reject) => {
      this.server.once("error", reject);
      this.server.listen(this.opts.port ?? 7331, "127.0.0.1", () => {
        this.server.off("error", reject);
        const addr = this.server.address();
        if (addr && typeof addr === "object") this.boundPort = addr.port;
        resolve();
      });
    });
    return this.boundPort;
  }

  async stop(): Promise<void> {
    for (const stream of this.streams) stream.end();
    await new Promise<void>((resolve) => this.server.close(() => resolve()));
  }

  private isAllowedHostHeader(rawHost: string | undefined): boolean {
    if (!rawHost) return false;
    const h = rawHost.trim().toLowerCase();
    const expectedPort = this.boundPort;
    if (h === "127.0.0.1" || h === "localhost" || h === "[::1]") return true;
    if (expectedPort > 0 && (h === `127.0.0.1:${expectedPort}` || h === `localhost:${expectedPort}` || h === `[::1]:${expectedPort}`)) {
      return true;
    }
    return false;
  }

  private hasValidAuth(req: IncomingMessage, url: URL): boolean {
    if (this.opts.requireAuth === false) return true;
    const auth = String(req.headers["authorization"] ?? "");
    if (auth === `Bearer ${this.token}`) return true;
    const headerTok = String(req.headers["x-shroudkey-token"] ?? "");
    if (headerTok === this.token) return true;
    if (url.pathname === "/api/stream" && url.searchParams.get("token") === this.token) return true;
    return false;
  }

  private async handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const method = (req.method ?? "GET").toUpperCase();
    const u = new URL(req.url ?? "/", "http://127.0.0.1");
    const path = u.pathname;

    try {
      // 1. Strict Host header allowlist (defeats DNS rebinding!)
      if (!this.isAllowedHostHeader(req.headers["host"])) {
        sendJson(res, 403, { error: "Forbidden Host header (DNS rebinding protection)." });
        return;
      }

      // 2. Per-launch bearer token authentication on ALL /api/* routes (never exposed to sandboxed agents!)
      if (path.startsWith("/api/") && !this.hasValidAuth(req, u)) {
        sendJson(res, 401, { error: "Unauthorized: missing or invalid ShroudKey Control API token." });
        return;
      }

      if (method === "POST" && req.headers.origin && req.headers.origin !== this.url &&
          req.headers.origin !== `http://localhost:${this.port}`) {
        sendJson(res, 403, { error: "Open Studio on the local daemon origin to make changes." });
        return;
      }
      if (path === "/api/status" && method === "GET") {
        const sessions = this.opts.store.listSessions(20);
        const events = this.opts.store.listEvents(undefined, 200);
        const secrets = this.opts.broker.listPublicRecords();
        sendJson(res, 200, {
          service: "shroudkeyd",
          version: "0.2.0",
          mode: this.opts.config.mode,
          canKill: Boolean(this.opts.onKillSession),
          workspaceDir: this.opts.workspaceDir,
          sessionsCount: sessions.length,
          eventsCount: events.length,
          vaultSecretsCount: secrets.length,
          pendingApprovalsCount: this.opts.approvals.listPending().length,
          mcpPinsCount: this.opts.store.listMcpPins().length,
        });
        return;
      }

      if (path === "/api/sessions" && method === "GET") {
        sendJson(res, 200, { sessions: this.opts.store.listSessions(50) });
        return;
      }

      if (path === "/api/events" && method === "GET") {
        const sessionId = u.searchParams.get("sessionId") ?? undefined;
        const events = this.opts.store.listEvents(sessionId, 500);
        const chain = sessionId ? await verifyEventChain(events) : null;
        sendJson(res, 200, { events, chain });
        return;
      }

      if (path === "/api/stream" && method === "GET") {
        res.writeHead(200, {
          "content-type": "text/event-stream",
          "cache-control": "no-cache",
          connection: "keep-alive",
        });
        res.write(`event: ready\ndata: ${JSON.stringify({ ok: true })}\n\n`);
        const unsubEvents = this.opts.store.subscribe((ev) => {
          res.write(`event: flight\ndata: ${JSON.stringify(ev)}\n\n`);
        });
        const unsubApprovals = this.opts.approvals.subscribe((items) => {
          res.write(`event: approvals\ndata: ${JSON.stringify(items)}\n\n`);
        });
        this.streams.add(res);
        res.on("close", () => {
          this.streams.delete(res);
          unsubEvents();
          unsubApprovals();
        });
        return;
      }

      if (path === "/api/vault" && method === "GET") {
        sendJson(res, 200, { secrets: this.opts.broker.listPublicRecords() });
        return;
      }

      if (path === "/api/pins" && method === "GET") {
        sendJson(res, 200, { pins: this.opts.store.listMcpPins() });
        return;
      }

      if (path === "/api/approvals" && method === "GET") {
        sendJson(res, 200, { pending: this.opts.approvals.listPending() });
        return;
      }

      const decideMatch = /^\/api\/approvals\/([^/]+)\/decide$/.exec(path);
      if (decideMatch && method === "POST") {
        const body = await readJsonBody(req);
        const decision = String(body["decision"] ?? "denied");
        if (decision !== "approved_once" && decision !== "approved_session" && decision !== "denied") {
          sendJson(res, 400, { error: "decision must be approved_once | approved_session | denied" });
          return;
        }
        const ok = this.opts.approvals.decide(decideMatch[1]!, decision);
        sendJson(res, ok ? 200 : 404, { ok, id: decideMatch[1], decision });
        return;
      }

      if (path === "/api/policy" && method === "GET") {
        sendJson(res, 200, { config: this.opts.config, toml: serializeShroudToml(this.opts.config) });
        return;
      }

      if (path === "/api/policy" && method === "POST") {
        const body = await readJsonBody(req);
        const toml = String(body["toml"] ?? "");
        let parsed: ShroudConfig;
        try {
          parsed = parseShroudToml(toml);
        } catch (err) {
          sendJson(res, 400, { error: err instanceof Error ? err.message : String(err) });
          return;
        }
        this.opts.onConfigUpdated?.(parsed);
        Object.assign(this.opts.config, parsed);
        sendJson(res, 200, { ok: true, config: parsed });
        return;
      }

      if (path === "/api/policy/simulate" && method === "POST") {
        const body = await readJsonBody(req);
        const url = String(body["url"] ?? "");
        const reqMethod = String(body["method"] ?? "GET");
        const hasCreds = Boolean(body["hasCredentials"]);
        const resEval = evaluateEgressRequest(this.opts.config, url, reqMethod, "tier1_base_url", hasCreds);
        sendJson(res, 200, { evaluation: resEval });
        return;
      }

      const receiptMatch = /^\/api\/sessions\/([^/]+)\/receipt$/.exec(path);
      if (receiptMatch && method === "GET") {
        const sid = receiptMatch[1]!;
        const sess = this.opts.store.getSession(sid);
        if (!sess) {
          sendJson(res, 404, { error: `Session not found: ${sid}` });
          return;
        }
        const events = this.opts.store.listEvents(sid, 0);
        const keys = await this.opts.vault.getSigningKeys();
        const receipt = await createSignedReceipt(sid, sess.agent, sess.mode, events, keys);
        sendJson(res, 200, receipt);
        return;
      }

      const learnMatch = /^\/api\/sessions\/([^/]+)\/learn$/.exec(path);
      if (learnMatch && method === "GET") {
        const sid = learnMatch[1]!;
        const events = this.opts.store.listEvents(sid, 0);
        const learned = synthesizeLearnedPolicy(this.opts.config, events);
        sendJson(res, 200, {
          addedHosts: learned.addedHosts,
          addedMcpTools: learned.addedMcpTools,
          toml: serializeShroudToml(learned.config),
        });
        return;
      }

      const replayMatch = /^\/api\/sessions\/([^/]+)\/replay$/.exec(path);
      if (replayMatch && method === "POST") {
        const sid = replayMatch[1]!;
        const body = await readJsonBody(req);
        let candidate = this.opts.config;
        if (typeof body["toml"] === "string" && body["toml"].trim()) {
          try {
            candidate = parseShroudToml(body["toml"]);
          } catch (err) {
            sendJson(res, 400, { error: err instanceof Error ? err.message : String(err) });
            return;
          }
        }
        const events = this.opts.store.listEvents(sid, 0);
        const diff = replayEventsAgainstPolicy(events, candidate);
        sendJson(res, 200, { sessionId: sid, diff });
        return;
      }

      const killMatch = /^\/api\/sessions\/([^/]+)\/kill$/.exec(path);
      if (killMatch && method === "POST") {
        const sid = killMatch[1]!;
        const killed = this.opts.onKillSession?.(sid) ?? false;
        if (!killed) {
          sendJson(res, 409, { error: "This daemon does not control the selected process." });
          return;
        }
        this.opts.approvals.denyAllForSession(sid);
        this.opts.store.updateSessionStatus(sid, "killed", new Date().toISOString());
        sendJson(res, 200, { ok: true, sessionId: sid, killed });
        return;
      }

      const rollbackMatch = /^\/api\/sessions\/([^/]+)\/rollback$/.exec(path);
      if (rollbackMatch && method === "POST") {
        const sid = rollbackMatch[1]!;
        const sess = this.opts.store.getSession(sid);
        if (!sess?.checkpointRef) {
          sendJson(res, 404, { error: `No rollback checkpoint recorded for session ${sid}` });
          return;
        }
        const out = restoreWorkspaceCheckpoint(sess.cwd, sess.checkpointRef, this.opts.stateDir);
        this.opts.store.updateSessionStatus(sid, "rolled_back", new Date().toISOString());
        await this.opts.store.appendEvent({
          sessionId: sid,
          kind: "rollback_restored",
          severity: "high",
          actor: "operator",
          summary: `Restored workspace ${sess.cwd} to pre-session checkpoint ${sess.checkpointRef}`,
          metadata: out,
        });
        sendJson(res, 200, { ok: true, ...out });
        return;
      }

      // Serve static Web Studio assets when studioStaticDir is configured
      if (this.opts.studioStaticDir && method === "GET") {
        const rel = path === "/" ? "index.html" : path.replace(/^\/+/, "");
        if (!rel.includes("..")) {
          const full = join(this.opts.studioStaticDir, rel);
          if (existsSync(full)) {
            let data: Buffer = readFileSync(full);
            if (rel === "index.html") {
              const html = data.toString("utf8").replace(
                "</head>",
                `<meta name="shroudkey-token" content="${this.token}">\n</head>`
              );
              data = Buffer.from(html, "utf8");
            }
            res.writeHead(200, {
              "content-type": MIME[extname(full)] ?? "application/octet-stream",
              "content-length": String(data.length),
              "x-content-type-options": "nosniff",
              "x-frame-options": "DENY",
            });
            res.end(data);
            return;
          }
        }
      }

      sendJson(res, 404, { error: `Not found: ${method} ${path}` });
    } catch (err) {
      sendJson(res, 500, { error: err instanceof Error ? err.message : String(err) });
    }
  }
}
