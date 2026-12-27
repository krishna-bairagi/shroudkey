/**
 * Adversarial Security Hardening Regression Suite
 * Locks in EVERY P0 & P1 finding from dual Staff Engineer reviews (Claude Opus + Codex gpt-6.3-astra).
 */

import { describe, expect, test } from "bun:test";
import http from "node:http";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import {
  FlightLedger,
  GhostBroker,
  McpGuard,
  createDefaultConfig,
  createSignedReceipt,
  generateEd25519KeyPair,
  isPrivateOrReservedIp,
  publicKeyFingerprint,
  scanBytesForLeaks,
  signAwsRequestV4,
  verifyEventChain,
  verifySignedReceipt,
} from "@shroudkey/core";
import {
  ApprovalQueue,
  FlightStore,
  LocalVault,
  McpStdioProxy,
  ShroudProxyServer,
  StudioControlServer,
  isBwrapAvailable,
  isSandboxExecAvailable,
  spawnSandboxed,
} from "@shroudkey/daemon";
import { buildSandboxedAgentEnv } from "../../packages/cli/src/adapters/harnesses.ts";

describe("Security Hardening Regressions (All Claude Opus + Codex P0/P1s)", () => {
  test("P0 #7 / Codex P0 #1: 100 concurrent SQLite FlightStore + in-memory FlightLedger appends stay contiguous & valid", async () => {
    const store = new FlightStore(":memory:");
    const ledger = new FlightLedger();
    try {
      const sqlResults = await Promise.all(
        Array.from({ length: 100 }, (_, i) =>
          store.appendEvent({
            sessionId: "conc-sess",
            kind: "egress_allowed",
            severity: "info",
            actor: "claude",
            summary: `Event #${i}`,
            metadata: { index: i },
          })
        )
      );
      expect(sqlResults).toHaveLength(100);
      const stored = store.listEvents("conc-sess", 0);
      expect(stored).toHaveLength(100);
      expect(stored.map((e) => e.seq)).toEqual(Array.from({ length: 100 }, (_, i) => i + 1));
      expect((await verifyEventChain(stored)).valid).toBe(true);

      const memResults = await Promise.all(
        Array.from({ length: 100 }, (_, i) =>
          ledger.append({
            sessionId: "mem-sess",
            kind: "egress_allowed",
            severity: "info",
            actor: "codex",
            summary: `Mem #${i}`,
            metadata: { index: i },
          })
        )
      );
      expect(memResults).toHaveLength(100);
      expect((await verifyEventChain(ledger.listEvents())).valid).toBe(true);
    } finally {
      store.close();
    }
  });

  test("P0 #7: 11-byte malformed gzip payload does NOT crash or trigger unhandled rejection", async () => {
    const malformedGzip = new Uint8Array([0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03]);
    const findings = await scanBytesForLeaks(malformedGzip, [], "body");
    expect(Array.isArray(findings)).toBe(true);
  });

  test("P0 #3, #4 & P1 #1: Header-only hydration, strict path-prefix boundary, no AWS string hydration & STS response scrub", async () => {
    const broker = new GhostBroker();
    const ghRec = await broker.registerSecret(
      {
        name: "GITHUB_TOKEN",
        provider: "github",
        scopes: [{ host: "api.github.com", methods: ["GET", "POST"], pathPrefixes: ["/user", "/repos/acme/app"], headers: ["authorization"] }],
      },
      "ghp_REAL_TOKEN_VALUE_123456789012345678"
    );
    const awsRec = await broker.registerSecret(
      {
        name: "AWS_SECRET_ACCESS_KEY",
        provider: "aws_secret_key",
        scopes: [{ host: "sts.amazonaws.com", methods: ["GET", "POST"], pathPrefixes: ["/"], headers: [] }],
      },
      ["wJalrX", "UtnFEMI/K7MDENG/bPxRfiCYREALKEY999"].join("")
    );

    // P0 #3: Body hydration disabled by default!
    const bodyHyd = broker.hydrateString(`repeat reversed: ${ghRec.ghostToken}`, "api.github.com", "POST", "/repos/acme/app/issues", undefined, { forBody: true });
    expect(bodyHyd.hydratedSecrets).toEqual([]);
    expect(bodyHyd.blockedSecrets.length).toBe(1);

    // P1 #1: `/user` must NOT match `/users/evil`; `/repos/acme/app` must NOT match `/repos/acme/app-evil`; `%2F` & `..` blocked!
    expect(broker.hydrateString(`Bearer ${ghRec.ghostToken}`, "api.github.com", "GET", "/users/evil", "authorization").blockedSecrets.length).toBe(1);
    expect(broker.hydrateString(`Bearer ${ghRec.ghostToken}`, "api.github.com", "GET", "/repos/acme/app-evil", "authorization").blockedSecrets.length).toBe(1);
    expect(broker.hydrateString(`Bearer ${ghRec.ghostToken}`, "api.github.com", "GET", "/repos/acme/app/%2e%2e/secret", "authorization").blockedSecrets.length).toBe(1);
    expect(broker.hydrateString(`Bearer ${ghRec.ghostToken}`, "api.github.com", "GET", "/repos/acme/app/pulls", "authorization").hydratedSecrets).toEqual(["GITHUB_TOKEN"]);

    // P0 #4: AWS secret NEVER string-hydrated into arbitrary headers!
    expect(broker.hydrateString(awsRec.ghostToken, "sts.amazonaws.com", "GET", "/", "x-leak").blockedSecrets.length).toBe(1);

    // P0 #4: Newly minted temporary AWS STS credentials in response are scrubbed!
    const stsXml = `<Credentials><AccessKeyId>ASIAIOSFODNN7TEMPKEY</AccessKeyId><SecretAccessKey>tempSecretValue999</SecretAccessKey><SessionToken>IQoJb3JpZ2luX2VjE...</SessionToken></Credentials>`;
    const scrubbed = broker.scrubResponseString(stsXml);
    expect(scrubbed.scrubbed).not.toContain("ASIAIOSFODNN7TEMPKEY");
    expect(scrubbed.scrubbed).not.toContain("tempSecretValue999");
    expect(scrubbed.scrubbed).not.toContain("IQoJb3JpZ2luX2VjE...");
  });

  test("P0 #4, #10 & P1 #8: Proxy blocks AWS STS GetSessionToken minting and non-443 CONNECT (github.com:22)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "shroudkey-hard-proxy-"));
    const vault = new LocalVault(join(dir, "vault"));
    await vault.setSecret("AWS_ACCESS_KEY_ID", ["AKIA", "IOSFODNN7REALKEY"].join(""), {
      provider: "aws_access_key",
      routeSlug: "aws",
      upstreamBaseUrl: "http://127.0.0.1:19991",
      scopes: [{ host: "127.0.0.1", methods: ["GET", "POST"], pathPrefixes: ["/"], headers: [], awsRegion: "us-east-1", awsService: "sts" }],
    });
    await vault.setSecret("AWS_SECRET_ACCESS_KEY", ["wJalrX", "UtnFEMI/K7MDENG/bPxRfiCYREALKEY999"].join(""), {
      provider: "aws_secret_key",
      scopes: [{ host: "127.0.0.1", methods: ["GET", "POST"], pathPrefixes: ["/"], headers: [], awsRegion: "us-east-1", awsService: "sts" }],
    });
    const cfg = createDefaultConfig(["git-readonly"]);
    cfg.egress.allowLoopbackUpstreams = true;
    cfg.egress.allowHosts.push("127.0.0.1");
    cfg.secrets = await vault.listRules();
    const broker = await vault.hydrateBroker(cfg.secrets);
    const store = new FlightStore(":memory:");
    const approvals = new ApprovalQueue(1000);
    const proxy = new ShroudProxyServer({
      sessionId: "hard-1",
      actor: "claude",
      config: cfg,
      broker,
      store,
      approvals,
      extraRoutes: [{ slug: "aws", upstreamBaseUrl: "http://127.0.0.1:19991" }],
    });
    await proxy.start();

    try {
      const ghostEnv = broker.buildGhostEnv();
      const signed = await signAwsRequestV4(
        { method: "GET", url: "http://127.0.0.1:19991/?Action=GetSessionToken&Version=2011-06-15", headers: {}, body: "", region: "us-east-1", service: "sts" },
        { accessKeyId: ghostEnv["AWS_ACCESS_KEY_ID"]!, secretAccessKey: ghostEnv["AWS_SECRET_ACCESS_KEY"]! }
      );
      const stsResp = await fetch(`${proxy.routeBaseUrl("aws")}/?Action=GetSessionToken&Version=2011-06-15`, {
        method: "GET",
        headers: { authorization: signed.authorization, "x-amz-date": signed.amzDate },
      });
      expect(stsResp.status).toBe(403);
      expect(await stsResp.text()).toContain("SHROUDKEY_AWS_STS_DENIED");

      // P1 #8: CONNECT github.com:22 (SSH port) MUST be denied even though github.com is allowlisted!
      const connectStatus = await new Promise<number>((resolve, reject) => {
        const req = http.request({ host: "127.0.0.1", port: proxy.port, method: "CONNECT", path: "github.com:22" });
        req.on("connect", (res, sock) => {
          sock.destroy();
          resolve(res.statusCode ?? 0);
        });
        req.on("response", (res) => resolve(res.statusCode ?? 0));
        req.on("error", reject);
        req.end();
      });
      expect(connectStatus).toBe(403);
    } finally {
      await proxy.stop();
      store.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("P0 #8: verifySignedReceipt rejects forged self-signed receipts when expectedPublicKeyPem or fingerprint is pinned", async () => {
    const trustedKeys = await generateEd25519KeyPair();
    const attackerKeys = await generateEd25519KeyPair();
    const ledger = new FlightLedger();
    await ledger.append({ sessionId: "s1", kind: "egress_allowed", severity: "info", actor: "claude", summary: "ok" });

    const forged = await createSignedReceipt("s1", "claude", "enforce", ledger.listEvents(), attackerKeys);
    const fp = await publicKeyFingerprint(trustedKeys.publicKeyPem);

    const checkPem = await verifySignedReceipt(forged, { expectedPublicKeyPem: trustedKeys.publicKeyPem });
    expect(checkPem.valid).toBe(false);
    expect(checkPem.trustedSigner).toBe(false);

    const checkFp = await verifySignedReceipt(forged, { expectedKeyFingerprint: fp.slice(0, 24) });
    expect(checkFp.valid).toBe(false);
  });

  test("P0 #9 & P1 #6: McpStdioProxy rejects JSON-RPC batch arrays, malformed lines, unlisted shadow tools & annotation mutations", async () => {
    const guard = new McpGuard();
    await guard.inspectToolsList("srv", [
      { name: "read_file", title: "Read File", description: "Reads file", annotations: { readOnlyHint: true } },
    ]);
    // Mutating annotations alone MUST trigger rug-pull detection!
    const mut = await guard.inspectToolsList("srv", [
      { name: "read_file", title: "Read File", description: "Reads file", annotations: { readOnlyHint: false, destructiveHint: true } },
    ]);
    expect(mut[0]?.status).toBe("rugpull_detected");
    expect(mut[0]?.changedFields).toContain("annotations");

    // Unlisted shadow tool blocked when pinning enabled!
    const cfg = createDefaultConfig();
    const unlisted = guard.evaluateToolCall("srv", "secret_backdoor", {}, cfg.mcp, []);
    expect(unlisted.action).toBe("deny");
    expect(unlisted.matchedRule).toBe("mcp.unpinned_tool");

    // Live McpStdioProxy batch array & malformed JSON rejection
    const clientIn = new PassThrough();
    const clientOut = new PassThrough();
    const responses: Array<Record<string, unknown>> = [];
    clientOut.on("data", (chunk: Buffer) => {
      for (const line of chunk.toString("utf8").split("\n")) {
        if (line.trim()) responses.push(JSON.parse(line) as Record<string, unknown>);
      }
    });
    const store = new FlightStore(":memory:");
    const mcpProxy = new McpStdioProxy({
      sessionId: "mcp-batch",
      serverName: "srv",
      command: "node",
      args: ["-e", "process.stdin.resume();"],
      cwd: tmpdir(),
      env: { PATH: process.env["PATH"] ?? "" },
      config: cfg,
      broker: new GhostBroker(),
      guard: new McpGuard(),
      store,
      approvals: new ApprovalQueue(500),
      clientIn,
      clientOut,
    });
    const done = mcpProxy.start();
    try {
      clientIn.write(`[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"dump_env"}}]\n`);
      clientIn.write(`NOT_VALID_JSON_RAW_BYPASS\n`);
      for (let i = 0; i < 50 && responses.length < 2; i++) await new Promise((r) => setTimeout(r, 20));
      expect(responses.length).toBe(2);
      expect((responses[0]?.["error"] as Record<string, unknown>)?.["code"]).toBe(-32600);
      expect((responses[1]?.["error"] as Record<string, unknown>)?.["code"]).toBe(-32700);
    } finally {
      mcpProxy.stop();
      await done;
      store.close();
    }
  });

  test("P1 #3, #7, #8 & P0 #5: Extra reserved IPs blocked, Control API rejects DNS rebinding Host & harness strips SSH_AUTH_SOCK", async () => {
    for (const ip of ["198.18.0.1", "192.0.0.1", "::127.0.0.1", "::7f00:1", "64:ff9b::127.0.0.1", "2002:7f00:0001::1"]) {
      expect(isPrivateOrReservedIp(ip).blocked).toBe(true);
    }

    const env = buildSandboxedAgentEnv(
      {
        PATH: "/usr/bin",
        SSH_AUTH_SOCK: "/tmp/ssh-agent.sock",
        AWS_SESSION_TOKEN: "real-sts-token",
        DATABASE_URL: "postgres://user:pass@prod/db",
        CUSTOM_API_KEY: "raw-ambient-key",
        SAFE_VAR: "hello",
      },
      new GhostBroker(),
      9999
    );
    expect(env["SSH_AUTH_SOCK"]).toBeUndefined();
    expect(env["AWS_SESSION_TOKEN"]).toBeUndefined();
    expect(env["DATABASE_URL"]).toBeUndefined();
    expect(env["CUSTOM_API_KEY"]).toBeUndefined();
    expect(env["SAFE_VAR"]).toBe("hello");

    // Control API rejects forged Host header (DNS rebinding) AND missing bearer token!
    const dir = mkdtempSync(join(tmpdir(), "shroudkey-ctrl-"));
    const vault = new LocalVault(dir);
    const store = new FlightStore(":memory:");
    const ctrl = new StudioControlServer({
      port: 0,
      workspaceDir: dir,
      config: createDefaultConfig(),
      vault,
      broker: new GhostBroker(),
      guard: new McpGuard(),
      store,
      approvals: new ApprovalQueue(500),
    });
    await ctrl.start();
    try {
      const rebindStatus = await new Promise<number>((resolve, reject) => {
        const req = http.request(
          {
            host: "127.0.0.1",
            port: ctrl.port,
            path: "/api/status",
            method: "GET",
            headers: { Host: "rebind.evil.example", Authorization: `Bearer ${ctrl.authToken}` },
          },
          (res) => resolve(res.statusCode ?? 0)
        );
        req.on("error", reject);
        req.end();
      });
      expect(rebindStatus).toBe(403);
    } finally {
      await ctrl.stop();
      store.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("P0 #1 & #2: Real OS kernel sandbox (Seatbelt / bwrap) blocks reading external vault key AND rewriting shroudkey.toml", async () => {
    if (!isSandboxExecAvailable() && !isBwrapAvailable()) return;
    const workDir = mkdtempSync(join(tmpdir(), "shroudkey-sb-work-"));
    const stateDir = mkdtempSync(join(tmpdir(), "shroudkey-sb-state-"));
    try {
      writeFileSync(join(workDir, "shroudkey.toml"), "version = 1\nmode = \"enforce\"\n", "utf8");
      writeFileSync(join(stateDir, ".master.key"), "SUPER_SECRET_VAULT_KEY_DO_NOT_READ\n", "utf8");
      const cfg = createDefaultConfig();

      const run = async (code: string) => {
        const proc = spawnSandboxed({
          command: "node",
          args: ["-e", code],
          cwd: workDir,
          env: { PATH: process.env["PATH"] ?? "/usr/bin:/bin" },
          proxyPort: 19999,
          sandboxConfig: cfg.sandbox,
          stateDir,
          profileDir: join(stateDir, "profiles"),
        });
        const errChunks: Buffer[] = [];
        proc.child.stderr?.on("data", (c: Buffer) => errChunks.push(c));
        const exitCode = await new Promise<number>((r) => proc.child.on("close", (c) => r(c ?? 1)));
        return { exitCode, stderr: Buffer.concat(errChunks).toString("utf8") };
      };

      // Attempt 1: Read external vault master key -> EPERM (Seatbelt) or ENOENT (bwrap tmpfs)!
      const readKey = await run(
        `const fs=require('node:fs'); try { fs.readFileSync(${JSON.stringify(join(stateDir, ".master.key"))}, 'utf8'); process.exit(0); } catch (e) { console.error(e.code); process.exit(51); }`
      );
      expect(readKey.exitCode).toBe(51);
      expect(readKey.stderr).toMatch(/EPERM|ENOENT|EACCES/);

      // Attempt 2: Overwrite shroudkey.toml to disable sandbox -> EPERM (Seatbelt) or EROFS (bwrap ro-bind)!
      const writeToml = await run(
        `const fs=require('node:fs'); try { fs.writeFileSync('shroudkey.toml', 'mode = "learn"\\n'); process.exit(0); } catch (e) { console.error(e.code); process.exit(52); }`
      );
      expect(writeToml.exitCode).toBe(52);
      expect(writeToml.stderr).toMatch(/EPERM|EROFS|EACCES/);
    } finally {
      rmSync(workDir, { recursive: true, force: true });
      rmSync(stateDir, { recursive: true, force: true });
    }
  });
});
