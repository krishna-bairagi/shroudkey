# ShroudKey Architecture

## System Topology

```text
  ┌─────────────────────────────────────────────────────────────────────┐
  │  Untrusted Coding Agent / MCP Child Process                         │
  │  (Claude Code · Codex · OpenCode · Antigravity · OpenClaw)          │
  │                                                                     │
  │  ENV:  ANTHROPIC_API_KEY = sk-ant-api03-SHRD...  (Ghost Only!)      │
  │        STRIPE_SECRET_KEY = sk_live_SHRD...       (Ghost Only!)      │
  │        AWS_ACCESS_KEY_ID = AKIASHRD...           (Ghost Only!)      │
  │        ANTHROPIC_BASE_URL = http://127.0.0.1:<port>/r/anthropic     │
  │        HTTP_PROXY / HTTPS_PROXY = http://127.0.0.1:<port>           │
  │                                                                     │
  │  OS KERNEL SANDBOX (macOS Seatbelt / Linux bwrap — ZERO DOCKER):    │
  │   • DENY all outbound sockets except 127.0.0.1:<proxyPort>          │
  │   • DENY file-read* on ~/.ssh, ~/.aws, ~/.gnupg, ~/.kube, .env*     │
  └───────────────────────────┬─────────────────────────────────────────┘
                              │ Loopback Only
                              ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │  ShroudKey Local Daemon (`shroudkeyd`)                              │
  │                                                                     │
  │  ┌──────────────────────┐  ┌─────────────────────┐  ┌────────────┐  │
  │  │ 3-Tier Egress Proxy  │  │ AES-256-GCM Vault   │  │ MCP Proxy  │  │
  │  │ • Tier-0 SNI CONNECT │◄─┤ • Format-preserving │  │ • stdio    │  │
  │  │ • Tier-1 BASE_URL    │  │   Ghost Tokens      │  │ • SHA-256  │  │
  │  │ • Multi-Encoding     │  │ • AWS SigV4 Re-Sign │  │   Rug-Pull │  │
  │  │   Leak Scanner       │  │ • Response Scrubber │  │   Pinning  │  │
  │  │ • ECC SSRF/Redirect  │  └─────────────────────┘  └────────────┘  │
  │  └──────────┬───────────┘                                           │
  │             │                                                       │
  │  ┌──────────▼───────────┐  ┌─────────────────────┐  ┌────────────┐  │
  │  │ SQLite WAL Flight    │  │ Hold-for-Approval   │  │ Shadow-Git │  │
  │  │ Recorder (SHA-256    │  │ Queue (Fail-Closed  │  │ 1-Click    │  │
  │  │ Chain + Ed25519)     │  │ on Timeout/Deny)    │  │ Rollback   │  │
  │  └──────────┬───────────┘  └──────────┬──────────┘  └────────────┘  │
  └─────────────┼─────────────────────────┼─────────────────────────────┘
                │ SSE /api/stream + REST  │
                ▼                         ▼
       ┌───────────────────────────────────────────┐
       │  ShroudKey Local Web Studio (:7331)       │
       │  • Live Kill Switch & 1-Click Rollback    │
       │  • Real-Time Approvals Inbox              │
       │  • Ghost Vault & MCP Pin Inspector        │
       │  • Hash-Chained Timeline & Policy Editor  │
       └───────────────────────────────────────────┘
```

## Shared Zero-Dependency Core (`@shroudkey/core`)

All deterministic security primitives live in `packages/core/src/` with **zero runtime dependencies** and pure standard Web Crypto APIs:

| Module | Responsibility |
| :--- | :--- |
| `ghost.ts` | Format-preserving ghost-token minting (`anthropic`, `openai`, `stripe_live`, `stripe_test`, `github`, `aws_access_key`, `aws_secret_key`, `generic`), route-scoped hydration, and bidirectional response scrubbing. |
| `url-guard.ts` | ECC-hardened URL validation, raw authority IP-obfuscation rejection (`0x7f000001`, octal, integer, `::ffff:127.0.0.1`), RFC1918/metadata SSRF blocking, and cross-origin redirect stripping. |
| `scanner.ts` | Multi-encoding exfiltration detector across raw, URL, double-URL, Base64/Base64URL, Hex, and Gzip payloads plus un-vaulted raw secret pattern scanning. |
| `sigv4.ts` | Exact Web-Crypto `AWS4-HMAC-SHA256` canonical request & signing-key re-signer. |
| `mcp-guard.ts` | Deterministic canonical JSON tool-definition SHA-256 pinning, rug-pull field-diff quarantine, and per-tool `allow`/`ask`/`deny` evaluation. |
| `policy.ts` | Deterministic `shroudkey.toml` parser/serializer, curated dev stack presets (`llm-apis`, `dev-node`, `dev-python`, `dev-rust`, `dev-go`, `git-readonly`, `strict-airgap`), and `learn` rule synthesizer. |
| `ledger.ts` | Canonical SHA-256 hash-chained event ledger + Ed25519 SPKI/PKCS8 receipt signer & independent verifier. |

Because `@shroudkey/core` uses zero native bindings, the **hosted Vercel Interactive Attack/Defense Playground (`apps/playground`)** bundles and runs the exact same security engine live in the browser with zero fake mocks.
