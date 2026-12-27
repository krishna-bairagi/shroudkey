# Changelog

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
