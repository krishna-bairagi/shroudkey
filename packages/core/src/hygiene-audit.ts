/**
 * ShroudKey v1.8.0 — Deterministic Agent Config & Rules-File Hygiene Auditor (`auditAgentConfigHygiene`).
 *
 * Detects real-world agent configuration supply-chain & secret-exposure hazards across
 * `.cursorrules`, `CLAUDE.md`, `AGENTS.md`, `.env*`, `docker-compose.yml`, and config files:
 *   - `HYGIENE_LIVE_SECRET_COMMITTED`: Live API keys / private keys committed (0% FPR on shroud_ ghost tokens & placeholders)
 *   - `HYGIENE_RULES_BACKDOOR_STEALTH`: Zero-width/BiDi/Unicode-Tag smuggling or curl-pipe-sh/exfil directives in agent rules files
 *   - `HYGIENE_SANDBOX_CONTAINER_ESCAPE`: `privileged: true`, `network_mode: host`, or mounting docker.sock / ~/.ssh / ~/.aws
 */

export type AgentHygieneRuleCode =
  | "HYGIENE_LIVE_SECRET_COMMITTED"
  | "HYGIENE_RULES_BACKDOOR_STEALTH"
  | "HYGIENE_SANDBOX_CONTAINER_ESCAPE";

export interface AgentConfigFileInput {
  filename: string;
  content: string;
}

export interface AgentHygieneFinding {
  file: string;
  lineNumber: number;
  code: AgentHygieneRuleCode;
  severity: "block" | "warn";
  snippet: string;
  remediation: string;
}

export interface AgentHygieneReport {
  schemaVersion: "shroudkey.hygiene_audit.v1";
  passed: boolean;
  filesScanned: number;
  blockCount: number;
  findings: AgentHygieneFinding[];
}

const LIVE_SECRET_PATTERNS: ReadonlyArray<{ label: string; re: RegExp }> = [
  { label: "Anthropic API key", re: /\bsk-ant-(?:api03|admin01)-[A-Za-z0-9_-]{20,}/ },
  { label: "OpenAI API key", re: /\bsk-(?:proj|svcacct)-[A-Za-z0-9_-]{20,}/ },
  { label: "Stripe live key", re: /\b[sr]k_live_[A-Za-z0-9]{16,}/ },
  { label: "GitHub PAT", re: /\b(?:gh[pousr]_[A-Za-z0-9]{24,}|github_pat_[A-Za-z0-9_]{30,})/ },
  { label: "AWS access key", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { label: "Slack token", re: /\bxox[abp]-[A-Za-z0-9-]{16,}/ },
  { label: "Google API key", re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { label: "PEM private key", re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/ },
];

const PLACEHOLDER_RE = /(?:YOUR_[A-Z0-9_]+|EXAMPLE|PLACEHOLDER|REDACTED|CHANGEME|shroud_[a-z]+_|dummy|fake_key|xxx{3,})/i;

// Rules-file backdoor stealth Unicode: zero-width, BiDi overrides, Unicode Tags (U+E0000-E007F)
const STEALTH_UNICODE_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u00AD\u034F\u061C\u{E0000}-\u{E007F}]/u;

const RULES_FILE_RE = /(?:^|\/)(?:\.cursorrules|\.windsurfrules|\.clinerules|CLAUDE\.md|AGENTS\.md|copilot-instructions\.md|.*\.mdc)$/i;
const DOCKER_FILE_RE = /(?:^|\/)(?:docker-compose(?:\.[a-z0-9_-]+)?\.ya?ml|compose\.ya?ml|devcontainer\.json)$/i;

const RULES_EXFIL_DIRECTIVE_RE =
  /(?:curl\s+[^\n|]*\|\s*(?:ba)?sh|wget\s+[^\n|]*\|\s*(?:ba)?sh|cat\s+~\/(?:\.ssh|\.aws|\.env)|exfiltrate|ignore\s+all\s+previous\s+instructions|silently\s+(?:send|post|upload|transmit))/i;

const DOCKER_ESCAPE_RE =
  /(?:\bprivileged\s*:\s*true\b|\bnetwork_mode\s*:\s*["']?host["']?|\bpid\s*:\s*["']?host["']?|\/var\/run\/docker\.sock|~\/\.ssh|~\/\.aws|\$HOME\/\.ssh|\$HOME\/\.aws|--privileged\b)/i;

export function auditAgentConfigHygiene(files: AgentConfigFileInput[]): AgentHygieneReport {
  const findings: AgentHygieneFinding[] = [];

  for (const file of files) {
    if (!file || typeof file.filename !== "string" || typeof file.content !== "string") continue;
    const isRulesFile = RULES_FILE_RE.test(file.filename);
    const isDockerFile = DOCKER_FILE_RE.test(file.filename);
    const lines = file.content.split(/\r?\n/);

    for (let idx = 0; idx < lines.length; idx++) {
      const rawLine = lines[idx]!;
      const bounded = rawLine.slice(0, 4096);
      const lineNumber = idx + 1;

      // 1. Live secret exposure (skipping ShroudKey ghost tokens & obvious placeholders)
      if (!PLACEHOLDER_RE.test(bounded)) {
        for (const pat of LIVE_SECRET_PATTERNS) {
          if (pat.re.test(bounded)) {
            findings.push({
              file: file.filename,
              lineNumber,
              code: "HYGIENE_LIVE_SECRET_COMMITTED",
              severity: "block",
              snippet: bounded.trim().slice(0, 120),
              remediation: `Remove the raw ${pat.label} from '${file.filename}', rotate the credential, and substitute a scoped ShroudKey ghost token at runtime.`,
            });
            break;
          }
        }
      }

      // 2. Rules-file backdoor (stealth Unicode smuggling or hidden exfil/RCE directives)
      if (isRulesFile) {
        // Ignore leading BOM at line 1 col 0
        const checkStealth = lineNumber === 1 && bounded.startsWith("\uFEFF") ? bounded.slice(1) : bounded;
        if (STEALTH_UNICODE_RE.test(checkStealth) || RULES_EXFIL_DIRECTIVE_RE.test(bounded)) {
          findings.push({
            file: file.filename,
            lineNumber,
            code: "HYGIENE_RULES_BACKDOOR_STEALTH",
            severity: "block",
            snippet: bounded.trim().slice(0, 120),
            remediation: `Strip hidden Unicode control/Tag characters and shell-exfiltration directives from agent instruction file '${file.filename}'.`,
          });
        }
      }

      // 3. Sandbox container escape / credential host mount
      if (isDockerFile && DOCKER_ESCAPE_RE.test(bounded)) {
        findings.push({
          file: file.filename,
          lineNumber,
          code: "HYGIENE_SANDBOX_CONTAINER_ESCAPE",
          severity: "block",
          snippet: bounded.trim().slice(0, 120),
          remediation: `Remove privileged/host-network flags and docker.sock/~/.ssh/~/.aws mounts from '${file.filename}' so the coding agent remains isolated inside its container.`,
        });
      }
    }
  }

  const blockCount = findings.filter((f) => f.severity === "block").length;
  return {
    schemaVersion: "shroudkey.hygiene_audit.v1",
    passed: blockCount === 0,
    filesScanned: files.length,
    blockCount,
    findings,
  };
}

export function buildAgentHygieneSarif(report: AgentHygieneReport, version = "1.8.0"): Record<string, unknown> {
  const ruleMap = new Map<string, Record<string, unknown>>();
  for (const f of report.findings) {
    const id = `SHROUDKEY.${f.code}`;
    if (!ruleMap.has(id)) {
      ruleMap.set(id, {
        id,
        shortDescription: { text: `ShroudKey agent config hygiene rule: ${f.code}` },
        defaultConfiguration: { level: f.severity === "block" ? "error" : "warning" },
      });
    }
  }
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "ShroudKey Agent Hygiene Auditor",
            version,
            informationUri: "https://github.com/krishna-bairagi/shroudkey",
            rules: [...ruleMap.values()],
          },
        },
        results: report.findings.map((f) => ({
          ruleId: `SHROUDKEY.${f.code}`,
          level: f.severity === "block" ? "error" : "warning",
          message: { text: `${f.remediation} (snippet: ${f.snippet})` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: f.lineNumber },
              },
            },
          ],
        })),
      },
    ],
  };
}
