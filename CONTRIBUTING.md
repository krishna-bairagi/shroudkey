# Contributing to ShroudKey

## Development Setup

```bash
bun install
bun run typecheck
bun test
bun run build:playground
```

## Mandatory Verification Gates

Every change must pass:
1. `bun run typecheck` (strict TypeScript, zero errors)
2. `bun test` (unit, E2E integration, CLI, and 10-vector adversarial red-team suites)
3. `bun run build:playground` (browser bundle of real `@shroudkey/core`)
4. Zero plaintext secrets in any committed config, fixture, or test output.
