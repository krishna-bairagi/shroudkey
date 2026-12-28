# Changelog

## [2.0.0] - 2026-12-28

### Added — Enterprise Agent-Safety Platform Milestone
- **GitHub Action Agent-Hygiene Gate (`action.yml`):** Added `hygiene-files` and `hygiene-sarif` inputs wiring `shroudkey audit-hygiene --sarif` into hardened `--no-env-file` CI workflows for native GitHub Code Scanning.
- **Interactive Rules & Docker Hygiene Auditor in Live Playground:** Runs real red-team-hardened `auditAgentConfigHygiene()` directly in the browser on inline-commented live keys, Windows `.cursorrules` Variation Selector backdoors, chained `curl | base64 -d | bash`, and JSON `"privileged": true` `devcontainer.json` with 0 CSP violations.

## [1.9.0] - 2026-12-28

### Security Hardening (4th Independent Red-Team Audit — 6/6 P0s + P1 Closed)
- **Hygiene Auditor Hardening (`hygiene-audit.ts`, `P0-SK-1..6`, `P1-SK-1`):** Replaced whole-line placeholder skip with per-token `matchAll` filtering, eliminated 4096B line truncation & `curl` O(n²) ReDoS, expanded live secret patterns (`sk-ant-oat01-`, `sk-admin-`, `AGE-SECRET-KEY-1`, PGP/encrypted PEM), added Windows `\` paths & Variation Selectors Supplement (`U+E0100–U+E01EF`), caught multi-stage pipes (`curl | base64 -d | bash`) & JSON-quoted `devcontainer.json` escapes (`"privileged": true`, `--net=host`), and maintained 0% FPR on comments/defensive prose.

## [1.8.0] - 2026-12-28

### Added
- **Agent Config & Rules-File Hygiene Auditor (`auditAgentConfigHygiene` + `buildAgentHygieneSarif` + `shroudkey audit-hygiene --sarif`):** Detects committed live API/private keys (0% FPR on `shroud_` ghost tokens & placeholders), hidden Rules-File Backdoor stealth Unicode/exfil directives in `.cursorrules`/`CLAUDE.md`/`AGENTS.md`, and privileged/docker.sock/`~/.ssh` Docker sandbox escapes.

## [1.7.0] - 2026-12-28

### Added & Hardened
- **Deterministic Property-Based Adversarial Fuzz Suite (`tests/fuzz/v170_property_fuzz.test.ts` — 4,751 assertions):** Fuzzes 2,500 SSRF URLs, 250 randomized 1B–47B SSE chunk-split streams (0 secret leaks, 0 UTF-16 corruption), and 1,000 malformed TOML/exfil inputs.
- **Static Cloud-Metadata & DNS-Rebinding SSRF Hardening (`url-guard.ts`):** Fuzz testing caught that `metadata.google.internal`, `.internal`, `.nip.io`, `.sslip.io`, `.xip.io`, `.localtest.me`, and `.lvh.me` bypassed `validateOutboundUrl()` statically; now blocked unconditionally across CLI, proxy, SDK, and browser playground.

## [1.6.0] - 2026-12-28

### Added
- **Reproducible Empirical Latency & Throughput Benchmark Suite (`benchmarks/bench.ts` + `bun run bench`):** Measures p50/p95/p99 and ops/s or MB/s across `GhostBroker` hydration/scrubbing (209k ops/s, p50 2.46 µs), Base64 exfil scanning (225k ops/s), egress evaluation (507k ops/s), 256B-chunked SSE stream scrubbing (48.6 MB/s), and MCP guard/config auditing (163k ops/s), with `--json` output and results documented in `README.md`.

## [1.5.0] - 2026-12-28

### Added
- **Interactive SSE Stream Scrubber Demo in Live Playground:** Streams a 3-byte-chunked AWS STS `SessionToken` + synthetic Stripe key + astral UTF-16 emoji (`😀`) through real `createSecretScrubbingTransformStream()` directly in the browser with 0 CSP violations.

## [1.4.0] — 2026-12-28

### Red-Team Hardening of SSE Stream Scrubber & Runnable Quickstart (Claude Opus Audit — P0-SK-A..B, P1s)
- **AWS STS Streaming Holdback (`P0-SK-A`):** Holds emit boundary before unterminated `"SecretAccessKey":"...`, `"SessionToken":"...`, `<SecretAccessKey>...`, and `<SessionToken>...` openers (up to 16 KiB hard cap with fail-closed scrub+drop) so char-by-char SSE streams never leak STS credentials.
- **UTF-16 Surrogate Safety (`P0-SK-B`):** Prevents splitting high/low UTF-16 surrogate pairs at `emitLen` (preserving astral emojis like `😀`), dynamically recomputes UTF-8 carry lengths, and skips already-scrubbed STS placeholders.
- **Runnable SDK Quickstart:** Added `examples/quickstart.ts` (`bun run examples/quickstart.ts`) + `tests/integration/v140_stream_audit.test.ts` (`47/47` tests passing).

## [1.3.0] — 2026-12-28

### Cross-Chunk Sliding-Window SSE Streaming Secret Scrubber (P1-SK4)
- **Zero-Buffering SSE Scrubber (`stream-scrubber.ts`):** Added `createSecretScrubbingTransformStream()` and wired it into `createShroudKeyFetch()` for `text/event-stream` (OpenAI/Anthropic streaming) responses — holding a deterministic carry-over tail across arbitrary TCP/SSE chunk boundaries so split secrets are scrubbed live with a configurable `maxTotalBytes` DoS ceiling.
- **Tests:** Added `tests/integration/v130_stream_scrubber.test.ts` (`46/46` tests passing).

## [1.2.0] — 2026-12-28

### Red-Team Hardening of `createShroudKeyFetch` (Claude Opus Audit — P0-SK1..SK3, P1-SK5..SK8)
- **Fail-Closed Allowlist (`P0-SK1`):** `requireAllowlist: true` now enforces fail-closed blocking even when `allowHosts` is omitted or empty on both initial requests and redirect hops.
- **DNS SSRF Defense (`P0-SK2`):** Added DNS resolution + private/reserved/IMDS IP verification (`resolveHost` / `node:dns/promises`) on initial URLs and every redirect hop, blocking `169.254.169.254.nip.io` and internal A/AAAA records.
- **Zero Binary Corruption (`P0-SK3`):** Treated missing `Content-Type` as binary and preserved exact raw bytes unless UTF-8 scrubbing actually modified a reflected secret.
- **Drop-In Fetch Fidelity (`P1-SK5..SK8`):** Added `FormData` support, preserved implied `Content-Type` & stripped stale `Content-Length`, preserved `Request` `signal`/`credentials`/`keepalive`, and emitted redirect-denial audit events.
- **Regression Suite:** Added `tests/integration/v120_middleware_audit.test.ts` (`45/45` tests passing).

## [1.1.0] — 2026-12-28

### Drop-In Fetch Middleware (`createShroudKeyFetch`)
- **In-Process Fetch API Airlock (`fetch-middleware.ts`):** Drop-in standard `fetch` wrapper for Vercel AI SDK, OpenAI/Anthropic SDKs, and MCP HTTP clients enforcing SSRF/private-IP blocking, wildcard host allowlists, multi-encoding exfil scanning, scoped ghost-token hydration, manual redirect-hop validation (zero cross-origin credential leakage), and bidirectional response scrubbing (including binary `application/octet-stream` secret-reflection blocking).
- **Tests:** Added `tests/integration/v110_fetch_middleware.test.ts` (`44/44` tests passing).

## [1.0.0] — 2026-12-28

### General Availability (`v1.0.0` GA — 5-Plane Autonomous Agent Safety Quintet)
- **Stable SemVer v1.0.0 Public API:** Locked `@shroudkey/core` public API contract (`tests/integration/v100_ga_contract.test.ts`, `43/43` tests passing) and unified `shroudkey --version` (`1.0.0`).
- **Complete Feature Set:** Zero-Docker ghost-token secret broker, 3-tier egress proxy & Tier-2 targeted TLS interception, AWS SigV4 re-signer, Dual-Lattice Lethal-Trifecta & attenuated Ed25519 capability warrants, structural-semantic MCP rug-pull firewall, hardened MCP config auditor with OASIS SARIF 2.1.0, OTLP exporter, SLSA Build Provenance releases, and live Vercel playground.

## [0.9.0] — 2026-12-28

### Unified OASIS SARIF 2.1.0 & GitHub PR Code Scanning
- **MCP Config SARIF 2.1.0 (`buildMcpConfigSarif`):** Emits OASIS SARIF 2.1.0 (`SHROUDKEY.MCP_CFG_*`) via `shroudkey audit-mcp <mcp.json> --sarif <out>` for native GitHub PR Code Scanning annotations.
- **GitHub Action (`action.yml`):** Added `mcp-config` and `mcp-sarif` inputs running isolated via `--no-env-file`.
- **Tests:** Added `tests/integration/v090_sarif_audit.test.ts` (`42/42` tests passing).

## [0.8.0] — 2026-12-28

### Security Hardening (Claude Opus Red-Team Audit — P0-1 through P0-7 + P1s)
- **MCP Rug-Pull Guard (`mcp-guard.ts`):** Added fail-closed mid-session `sealedServers` quarantine, full-field (`title` + `description`) set-diffed `/g` pattern matching, stealth Unicode `\p{Cf}` detection, cumulative ratchet anchored to `initialSnapshots`, and strict `SAFE_TOOL_NAME_RE` blocking `evil::github:exfil` server-name spoofing.
- **MCP Config Auditor (`mcp-config-audit.ts`):** Expanded schema coverage (`mcpServers`, `servers`, `context_servers`, `mcp.servers`) with fail-closed `MCP_CFG_UNRECOGNIZED_SCHEMA`, strict full-string ghost-token validation, `.exe`/`.cmd`/`.bat` + `env`/`sudo` unwrapping, `npm exec`/`pnpm dlx`/`yarn dlx`/`bun x`/`uv tool run`/`node -e`/`python -c` & tarball URL blocking, secret scanning across `args`/`headers`/`url`, and `ws://` + IPv6/IPv4-mapped SSRF rejection.
- **Regression Suite:** Added `tests/regression/v080_audit_hardening.test.ts` (`41/41` tests passing).

## [0.7.0] - 2026-12-28

### Added
- **Deterministic MCP Config Auditor (`auditMcpConfig` + `shroudkey audit-mcp`)**: catches hardcoded raw secrets in `mcpServers.*.env`, unpinned floating `npx`/`uvx`/`bunx` packages, shell wrappers (`sh -c`/`bash -c`), and cleartext HTTP / private-IMDS remote MCP URLs at 100% recall / 0% FPR.
- **Interactive `v0.6.0` Structural-Semantic MCP Pinning Playground**: live cosmetic vs rug-pull preset toggles verified in real Headless Chrome CI.
- **Reproducible SLSA Build Provenance (`release.yml`)** & hardened `--no-env-file` GitHub Composite Action (`action.yml`).

## [0.6.0] - 2026-12-28

### Added
- **Low-Noise Structural-Semantic MCP Rug-Pull Pinning (`classifyMcpToolMutation` & `McpGuard({ mode: "structural" })`):** Solves the 74.6% cosmetic false-positive churn that broke naive description-hash pinning while deterministically quarantining `inputSchema`/`outputSchema` widening, security annotation downgrades (`readOnlyHint`/`destructiveHint`/`openWorldHint`), newly injected URLs/credential paths/prompt-injection imperatives, and stealth Unicode smuggling.

## [0.5.0] - 2026-12-28

### Added
- **Live Browser OTLP Trace & Signed Alert Exporter (`Export OTLP & Sign Alert (v0.5)`):** Runs `buildOtlpTracePayload`, `signShroudWebhook`, and `verifyShroudWebhook` live via Web Crypto inside the Flight Recorder bar.
- **Real Headless Chrome Playwright Playground CI E2E & SHA-256 Verified 1-Command Installer (`install.sh`).**

## [0.4.0] - 2026-12-27

### Added
- **OpenTelemetry OTLP/HTTP JSON Trace Exporter & Constant-Time HMAC-SHA256 Signed Alert Webhooks (`packages/core/src/otlp.ts`).**

## [0.3.0] - 2026-12-27

### Added
- **Dual-Lattice Lethal-Trifecta Breaker (Bell-LaPadula × Biba) & Offline Ed25519 Capability-Ratchet Warrants.**

## [0.2.0] - 2026-12-27

### Added
- **Real Tier-2 Targeted Per-Host TLS Interception (`ProjectCaAuthority` + `shroudkey trust-ca`):**
  - Generates an ephemeral per-project ECDSA P-256 CA stored strictly inside external `stateDir/ca/` (mode `0600`) — NEVER installed into macOS Keychain or system trust stores.
  - Exports ONLY the public `.crt` outside `stateDir` to inject via `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, and `CURL_CA_BUNDLE` for explicitly opted-in `egress.tls_inspect_hosts`.
  - Runs decrypted CONNECT streams through the exact same Ghost-Token header-only hydration, 6-encoding exfil scanner, AWS SigV4 re-signer, Hold-for-Approval queue, and reflected-secret response scrubber.
- **Native Coding Agent Hook Installer & PreToolUse Firewall (`shroudkey hook install claude|codex|opencode` + `shroudkey hook check --stdin`):**
  - Non-destructively merges a `PreToolUse` hook into `.claude/settings.json` without clobbering existing user hooks, generates `.shroudkey/codex-wrapper.sh` and `.opencode/shroudkey-hook.json`.
  - Deterministically blocks raw secret exfiltration, `.env` / `~/.aws` / `~/.ssh` / vault reads, `curl --noproxy` / `/dev/tcp/` bypasses, and `shroudkey.toml` tampering with Claude Code exit code `2`.
- **1-Line Reusable GitHub Action (`action.yml`) & `shroudkey ci-check`:**
  - Enforces pinned Ed25519 receipt verification, zero-exfiltration and zero-MCP-rug-pull PR gates, and appends Markdown security receipts directly to `$GITHUB_STEP_SUMMARY`.
- **Standalone CLI Distribution Bundle (`bun run build:cli` -> `dist/shroudkey.js`):**
  - Verified in CI alongside Browser Playground & Local Studio syntax checks.

### Security & Hardening
- **Linux `bwrap` Kernel Containment Fix & CI Proof:** Regular files (`.env*`, `~/.netrc`) are now masked with `--ro-bind /dev/null` instead of `--tmpfs`, and real Linux `bwrap` red-team containment tests execute on every Ubuntu CI run.
- **AWS SigV4 Codex P1 Hardening:** Replaced `localeCompare` with raw ASCII byte-order sorting for canonical query strings (including duplicate parameter keys), added S3 single-encode vs non-S3 double-encode canonical URI rules, and supported `UNSIGNED-PAYLOAD` for S3 uploads.
- **MCP Stdio Proxy Hardening:** Added `StringDecoder("utf8")` to safely reassemble multi-byte UTF-8 characters split across pipe chunks and enforced a 4 MiB per-frame DoS cap.

## [0.1.0] - 2026-12-27

### Added
- **`@shroudkey/core` (Zero-Dependency Security Engine):**
  - Format-preserving ghost-token synthesizer (`anthropic`, `openai`, `stripe_live`, `stripe_test`, `github`, `aws_access_key`, `aws_secret_key`, `generic`), route-scoped hydration, and bidirectional response scrubbing.
  - ECC-hardened URL, SSRF, raw-authority IP-obfuscation (`0x7f000001`, octal, integer, `::ffff:127.0.0.1`), and cross-origin redirect guard.
  - Multi-encoding exfiltration scanner (raw, URL, double-URL, Base64/Base64URL, Hex, Gzip) + un-vaulted raw secret detector.
  - Exact Web-Crypto AWS Signature Version 4 (`AWS4-HMAC-SHA256`) request re-signer.
  - MCP JSON-RPC firewall + SHA-256 tool-definition rug-pull quarantine engine.
  - Deterministic `shroudkey.toml` parser/serializer, curated dev presets (`llm-apis`, `dev-node`, `dev-python`, `dev-rust`, `dev-go`, `git-readonly`, `strict-airgap`), and `learn` policy synthesizer.
  - Canonical SHA-256 hash-chained flight ledger + Ed25519 receipt signer & independent verifier.
- **`@shroudkey/daemon` (Zero-Docker Local Runtime):**
  - AES-256-GCM + scrypt encrypted local secret vault (`0o600`) with `.env` import.
  - 3-Tier L7 Egress & `BASE_URL` Ghost-Token Proxy (Tier-0 SNI CONNECT, Tier-1 `BASE_URL` reverse proxy, HTTP forward proxy).
  - Real macOS Seatbelt (`sandbox-exec` with `realpathSync` symlink canonicalization) & Linux `bwrap` launcher + PGID process-group supervisor.
  - Transparent stdio MCP proxy (`McpStdioProxy`), SQLite WAL flight store, fail-closed Hold-for-Approval queue, isolated Shadow-Git 1-click rollback, and Studio SSE Control API.
- **`shroudkey` CLI, Local Web Studio & Live Hosted Vercel Playground:**
  - Full 11-command CLI with native adapters for `claude`, `codex`, `opencode`, `agy`, and `openclaw`.
  - Real-time Local Web Studio (`apps/studio`) and zero-mock Hosted Vercel Attack/Defense Playground (`apps/playground`) executing the real `@shroudkey/core` engine in-browser.
  - 10-Vector Automated Adversarial Red-Team CI Suite across macOS and Ubuntu.
