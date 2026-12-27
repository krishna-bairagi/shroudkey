# Security Policy

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories on `krishna-bairagi/shroudkey` rather than opening a public issue.

## Security Architecture & Verification

- See [THREAT_MODEL.md](THREAT_MODEL.md) for exact cryptographic, proxy, and OS-kernel containment guarantees—as well as explicit non-goals.
- Every pull request runs our automated **10-Vector Adversarial Red-Team Suite** (`tests/redteam/redteam.test.ts`) across **both macOS (`sandbox-exec` Seatbelt) and Ubuntu Linux** in GitHub Actions.
