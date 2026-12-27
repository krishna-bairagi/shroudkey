/**
 * Persistent SQLite WAL Flight Recorder & MCP Tool-Pin Store + Live Event Pub/Sub Bus.
 *
 * Hardened against concurrency & durability defects:
 *   - `PRAGMA busy_timeout = 2500;` for multi-connection safety.
 *   - Atomic synchronous SHA-256 hashing (`node:crypto`) inside `BEGIN IMMEDIATE`
 *     transactions — 100+ concurrent writers NEVER race on `seq` or `prev_hash`!
 *   - Immutable deep-cloned event snapshots returned to callers.
 */

import { Database } from "bun:sqlite";
import { createHash } from "node:crypto";
import { chmodSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import {
  GENESIS_HASH,
  eventPayload,
  type ChainedFlightEvent,
  type FlightEventInput,
  type McpToolPin,
} from "@shroudkey/core";

export interface SessionRecord {
  sessionId: string;
  agent: string;
  command: string;
  cwd: string;
  mode: "enforce" | "learn";
  status: "running" | "completed" | "killed" | "rolled_back";
  startedAt: string;
  endedAt: string | null;
  checkpointRef: string | null;
  pid: number | null;
}

export type FlightEventListener = (event: ChainedFlightEvent) => void;

export class FlightStore {
  private readonly db: Database;
  private readonly listeners = new Set<FlightEventListener>();

  constructor(dbPath: string) {
    if (dbPath !== ":memory:") {
      mkdirSync(dirname(dbPath), { recursive: true, mode: 0o700 });
    }
    this.db = new Database(dbPath, { create: true });
    this.db.exec("PRAGMA journal_mode = WAL;");
    this.db.exec("PRAGMA synchronous = NORMAL;");
    this.db.exec("PRAGMA busy_timeout = 2500;");
    this.db.exec("PRAGMA foreign_keys = ON;");

    this.db.exec(`
      CREATE TABLE IF NOT EXISTS sessions (
        session_id TEXT PRIMARY KEY,
        agent TEXT NOT NULL,
        command TEXT NOT NULL,
        cwd TEXT NOT NULL,
        mode TEXT NOT NULL,
        status TEXT NOT NULL,
        started_at TEXT NOT NULL,
        ended_at TEXT,
        checkpoint_ref TEXT,
        pid INTEGER
      );

      CREATE TABLE IF NOT EXISTS flight_events (
        session_id TEXT NOT NULL,
        seq INTEGER NOT NULL,
        timestamp TEXT NOT NULL,
        kind TEXT NOT NULL,
        severity TEXT NOT NULL,
        actor TEXT NOT NULL,
        summary TEXT NOT NULL,
        action TEXT,
        target_host TEXT,
        method TEXT,
        path TEXT,
        secret_name TEXT,
        rule_id TEXT,
        metadata_json TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        event_hash TEXT NOT NULL,
        PRIMARY KEY (session_id, seq)
      );

      CREATE TABLE IF NOT EXISTS mcp_pins (
        server_name TEXT NOT NULL,
        tool_name TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        pinned_at TEXT NOT NULL,
        definition_json TEXT NOT NULL,
        PRIMARY KEY (server_name, tool_name)
      );
    `);

    if (dbPath !== ":memory:") {
      try {
        chmodSync(dbPath, 0o600);
      } catch {
        // ignore
      }
    }
  }

  close(): void {
    this.db.close();
  }

  subscribe(listener: FlightEventListener): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  createSession(rec: SessionRecord): void {
    this.db
      .query(
        `INSERT OR REPLACE INTO sessions
         (session_id, agent, command, cwd, mode, status, started_at, ended_at, checkpoint_ref, pid)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        rec.sessionId,
        rec.agent,
        rec.command,
        rec.cwd,
        rec.mode,
        rec.status,
        rec.startedAt,
        rec.endedAt,
        rec.checkpointRef,
        rec.pid
      );
  }

  updateSessionStatus(sessionId: string, status: SessionRecord["status"], endedAt?: string): void {
    this.db
      .query(`UPDATE sessions SET status = ?, ended_at = COALESCE(?, ended_at) WHERE session_id = ?`)
      .run(status, endedAt ?? null, sessionId);
  }

  setSessionCheckpoint(sessionId: string, checkpointRef: string): void {
    this.db.query(`UPDATE sessions SET checkpoint_ref = ? WHERE session_id = ?`).run(checkpointRef, sessionId);
  }

  setSessionPid(sessionId: string, pid: number): void {
    this.db.query(`UPDATE sessions SET pid = ? WHERE session_id = ?`).run(pid, sessionId);
  }

  getSession(sessionId: string): SessionRecord | null {
    const row = this.db
      .query(`SELECT * FROM sessions WHERE session_id = ?`)
      .get(sessionId) as Record<string, unknown> | null;
    if (!row) return null;
    return this.mapSession(row);
  }

  listSessions(limit = 50): SessionRecord[] {
    const rows = this.db
      .query(`SELECT * FROM sessions ORDER BY started_at DESC LIMIT ?`)
      .all(limit) as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapSession(r));
  }

  private mapSession(row: Record<string, unknown>): SessionRecord {
    return {
      sessionId: String(row["session_id"]),
      agent: String(row["agent"]),
      command: String(row["command"]),
      cwd: String(row["cwd"]),
      mode: (row["mode"] === "learn" ? "learn" : "enforce") as "enforce" | "learn",
      status: String(row["status"]) as SessionRecord["status"],
      startedAt: String(row["started_at"]),
      endedAt: row["ended_at"] ? String(row["ended_at"]) : null,
      checkpointRef: row["checkpoint_ref"] ? String(row["checkpoint_ref"]) : null,
      pid: typeof row["pid"] === "number" ? row["pid"] : null,
    };
  }

  /**
   * Atomically compute `seq`, `prev_hash`, and synchronous SHA-256 `event_hash` inside
   * a `BEGIN IMMEDIATE` SQLite transaction — immune to concurrent writer races!
   */
  async appendEvent(input: FlightEventInput): Promise<ChainedFlightEvent> {
    const snapshot = structuredClone(input);

    const tx = this.db.transaction((): ChainedFlightEvent => {
      const tail = this.db
        .query(`SELECT seq, event_hash FROM flight_events WHERE session_id = ? ORDER BY seq DESC LIMIT 1`)
        .get(snapshot.sessionId) as { seq: number; event_hash: string } | null;

      const seq = tail ? tail.seq + 1 : 1;
      const prevHash = tail ? tail.event_hash : GENESIS_HASH;
      const timestamp = snapshot.timestamp ?? new Date().toISOString();
      const eventHash = createHash("sha256")
        .update(eventPayload(seq, prevHash, timestamp, snapshot))
        .digest("hex");

      this.db
        .query(
          `INSERT INTO flight_events
           (session_id, seq, timestamp, kind, severity, actor, summary, action, target_host, method, path, secret_name, rule_id, metadata_json, prev_hash, event_hash)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          snapshot.sessionId,
          seq,
          timestamp,
          snapshot.kind,
          snapshot.severity,
          snapshot.actor,
          snapshot.summary,
          snapshot.action ?? null,
          snapshot.targetHost ?? null,
          snapshot.method ?? null,
          snapshot.path ?? null,
          snapshot.secretName ?? null,
          snapshot.ruleId ?? null,
          JSON.stringify(snapshot.metadata ?? {}),
          prevHash,
          eventHash
        );

      return {
        ...snapshot,
        seq,
        timestamp,
        prevHash,
        eventHash,
      };
    });

    const chained = tx.immediate();

    for (const listener of this.listeners) {
      try {
        listener(structuredClone(chained));
      } catch {
        // never let a subscriber crash flight recording
      }
    }

    return structuredClone(chained);
  }

  /** Return events for a session (or recent events across all sessions). Pass `limit = 0` for complete unbounded export. */
  listEvents(sessionId?: string, limit = 500): ChainedFlightEvent[] {
    let rows: Array<Record<string, unknown>>;
    if (sessionId) {
      rows =
        limit > 0
          ? (this.db
              .query(`SELECT * FROM flight_events WHERE session_id = ? ORDER BY seq ASC LIMIT ?`)
              .all(sessionId, limit) as Array<Record<string, unknown>>)
          : (this.db
              .query(`SELECT * FROM flight_events WHERE session_id = ? ORDER BY seq ASC`)
              .all(sessionId) as Array<Record<string, unknown>>);
    } else {
      rows = this.db
        .query(`SELECT * FROM flight_events ORDER BY timestamp DESC, seq DESC LIMIT ?`)
        .all(limit > 0 ? limit : 500) as Array<Record<string, unknown>>;
    }

    return rows.map((row) => ({
      sessionId: String(row["session_id"]),
      seq: Number(row["seq"]),
      timestamp: String(row["timestamp"]),
      kind: String(row["kind"]) as ChainedFlightEvent["kind"],
      severity: String(row["severity"]) as ChainedFlightEvent["severity"],
      actor: String(row["actor"]),
      summary: String(row["summary"]),
      action: row["action"] ? (String(row["action"]) as ChainedFlightEvent["action"]) : undefined,
      targetHost: row["target_host"] ? String(row["target_host"]) : undefined,
      method: row["method"] ? String(row["method"]) : undefined,
      path: row["path"] ? String(row["path"]) : undefined,
      secretName: row["secret_name"] ? String(row["secret_name"]) : undefined,
      ruleId: row["rule_id"] ? String(row["rule_id"]) : undefined,
      metadata: JSON.parse(String(row["metadata_json"] ?? "{}")) as Record<string, unknown>,
      prevHash: String(row["prev_hash"]),
      eventHash: String(row["event_hash"]),
    }));
  }

  saveMcpPin(pin: McpToolPin): void {
    this.db
      .query(
        `INSERT OR REPLACE INTO mcp_pins (server_name, tool_name, sha256, pinned_at, definition_json)
         VALUES (?, ?, ?, ?, ?)`
      )
      .run(pin.serverName, pin.toolName, pin.sha256, pin.pinnedAt, JSON.stringify(pin.definitionSnapshot));
  }

  listMcpPins(): McpToolPin[] {
    const rows = this.db.query(`SELECT * FROM mcp_pins ORDER BY server_name, tool_name`).all() as Array<
      Record<string, unknown>
    >;
    return rows.map((r) => ({
      serverName: String(r["server_name"]),
      toolName: String(r["tool_name"]),
      sha256: String(r["sha256"]),
      pinnedAt: String(r["pinned_at"]),
      definitionSnapshot: JSON.parse(String(r["definition_json"])),
    }));
  }
}
