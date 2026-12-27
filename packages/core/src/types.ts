/**
 * @shroudkey/core — Canonical types for the Ghost-Token Secret Broker,
 * 3-Tier Egress Proxy, MCP Rug-Pull Firewall, and Ed25519 Flight Recorder.
 */

export type SecretProvider =
  | "anthropic"
  | "openai"
  | "stripe_live"
  | "stripe_test"
  | "github"
  | "aws_access_key"
  | "aws_secret_key"
  | "generic";

export type HttpMethod = "GET" | "HEAD" | "OPTIONS" | "POST" | "PUT" | "PATCH" | "DELETE";

export type PolicyAction = "allow" | "ask" | "deny";

export type EgressTier = "tier0_connect" | "tier1_base_url" | "tier2_tls_inspect";

export type FlightEventKind =
  | "session_start"
  | "policy_updated"
  | "scenario_error"
  | "receipt_signed"
  | "receipt_edited"
  | "receipt_verified"
  | "session_end"
  | "sandbox_launch"
  | "egress_allowed"
  | "egress_blocked"
  | "egress_held"
  | "secret_hydrated"
  | "secret_exfil_blocked"
  | "response_scrubbed"
  | "sigv4_resigned"
  | "mcp_tool_pinned"
  | "mcp_tool_allowed"
  | "mcp_tool_blocked"
  | "mcp_rugpull_quarantined"
  | "approval_granted"
  | "approval_denied"
  | "approval_timeout"
  | "rollback_checkpoint"
  | "rollback_restored";

export type EventSeverity = "info" | "low" | "medium" | "high" | "critical";

export interface SecretRouteScope {
  /** Exact upstream host (e.g. "api.anthropic.com") or wildcard subdomain ("*.stripe.com"). */
  host: string;
  /** Allowed HTTP methods for this secret on this host. */
  methods: HttpMethod[];
  /** Allowed path prefixes (e.g. ["/v1/messages", "/v1/"]). Empty means "/" (all paths on host). */
  pathPrefixes: string[];
  /** Optional header names where injection is permitted (e.g. ["authorization", "x-api-key"]). Required for string hydration. */
  headers?: string[];
  /** Explicit opt-in to allow hydrating a ghost token inside an HTTP request body (DEFAULT: false — prevents prompt-echo exfil!). */
  allowBodyHydration?: boolean;
  /** Require interactive Hold-for-Approval on write methods (POST/PUT/PATCH/DELETE). */
  holdOnWrite?: boolean;
  /** Optional AWS region/service for SigV4 request re-signing. */
  awsRegion?: string;
  awsService?: string;
}

export interface SecretRule {
  /** Logical secret name / environment variable name (e.g. "ANTHROPIC_API_KEY"). */
  name: string;
  provider: SecretProvider;
  /** Strictly scoped upstream routes where this ghost token may be hydrated. */
  scopes: SecretRouteScope[];
  /** Optional Tier-1 local reverse proxy mount slug (e.g. "anthropic" -> /r/anthropic/...). */
  routeSlug?: string;
  /** Optional upstream base URL for Tier-1 reverse proxy (e.g. "https://api.anthropic.com"). */
  upstreamBaseUrl?: string;
}

export interface GhostTokenRecord {
  name: string;
  provider: SecretProvider;
  ghostToken: string;
  /** SHA-256 fingerprint (first 16 hex chars) of the ghost token for safe logging. */
  ghostFingerprint: string;
  /** Exact scopes bound to this ghost token. */
  scopes: SecretRouteScope[];
  routeSlug?: string;
  upstreamBaseUrl?: string;
  createdAt: string;
}

export interface EgressPolicyConfig {
  /** Default action for unmatched outbound hosts. Always fail-closed ("deny") in enforce mode. */
  defaultAction: PolicyAction;
  /** Explicit hostname allowlist (exact or leading wildcard like "*.npmjs.org"). */
  allowHosts: string[];
  /** Explicit hostname denylist (evaluated BEFORE allowHosts). */
  denyHosts: string[];
  /** Strip telemetry / identifying headers like User-Agent fingerprints. */
  stripTelemetryHeaders: boolean;
  /** Max outbound request body size in bytes (fail-closed hard bound). */
  maxBodyBytes: number;
  /** Optional Tier-2 targeted per-host TLS interception allowlist (default empty — never blanket MITM!). */
  tlsInspectHosts?: string[];
  /** Allow localhost upstream targets ONLY for local integration tests. Never true in production. */
  allowLoopbackUpstreams?: boolean;
}

export interface McpToolPolicyConfig {
  defaultAction: PolicyAction;
  allowTools: string[];
  askTools: string[];
  denyTools: string[];
  /** Quarantine immediately if a tool's SHA-256(name+description+inputSchema) changes mid-session. */
  pinToolDefinitions: boolean;
}

export interface SandboxPolicyConfig {
  /** Enable OS kernel sandbox (Seatbelt on macOS, bwrap on Linux). */
  enabled: boolean;
  /** Denied read paths relative to $HOME or workspace (e.g. "~/.aws", "~/.ssh", ".env"). */
  denyReadPaths: string[];
  /** Writable roots (defaults to workspace + /tmp). */
  allowWritePaths: string[];
}

export interface ShroudConfig {
  version: 1;
  mode: "enforce" | "learn";
  presets: string[];
  egress: EgressPolicyConfig;
  mcp: McpToolPolicyConfig;
  sandbox: SandboxPolicyConfig;
  secrets: SecretRule[];
}

export interface PolicyEvaluation {
  action: PolicyAction;
  reason: string;
  matchedRule: string;
  tier?: EgressTier;
  severity: EventSeverity;
  secretName?: string;
}

export interface ExfilFinding {
  kind: "ghost_token_leak" | "raw_secret_leak";
  secretName: string;
  encoding: "raw" | "url" | "double_url" | "base64" | "base64url" | "hex" | "gzip_base64";
  location: "url" | "header" | "body" | "mcp_arg" | "stdout" | "file";
  matchedPreview: string;
}

export interface McpToolDefinition {
  name: string;
  title?: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  outputSchema?: Record<string, unknown>;
  annotations?: Record<string, unknown>;
}

export interface McpToolPin {
  serverName: string;
  toolName: string;
  sha256: string;
  pinnedAt: string;
  definitionSnapshot: McpToolDefinition;
}

export interface McpRugPullCheck {
  status: "newly_pinned" | "verified" | "rugpull_detected";
  serverName: string;
  toolName: string;
  expectedHash: string;
  actualHash: string;
  changedFields: string[];
  previousDescription?: string;
  newDescription?: string;
}

export interface FlightEventInput {
  sessionId: string;
  kind: FlightEventKind;
  severity: EventSeverity;
  actor: string;
  summary: string;
  action?: PolicyAction;
  targetHost?: string;
  method?: string;
  path?: string;
  secretName?: string;
  ruleId?: string;
  metadata?: Record<string, unknown>;
  timestamp?: string;
}

export interface ChainedFlightEvent extends FlightEventInput {
  seq: number;
  timestamp: string;
  prevHash: string;
  eventHash: string;
}

export interface SignedFlightReceipt {
  schema: "shroudkey.receipt.v1";
  sessionId: string;
  generatedAt: string;
  agent: string;
  mode: "enforce" | "learn";
  eventCount: number;
  headHash: string;
  stats: {
    egressAllowed: number;
    egressBlocked: number;
    secretsHydrated: number;
    exfilBlocked: number;
    mcpCallsAllowed: number;
    mcpRugPullsBlocked: number;
    hostsContacted: string[];
    secretsUsed: string[];
  };
  publicKeyPem: string;
  signatureBase64: string;
  events: ChainedFlightEvent[];
}
