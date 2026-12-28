/**
 * ShroudKey v1.9.0 — Red-Team Hardened Deterministic Agent Config & Rules-File Hygiene Auditor.
 *
 * Hardened against ALL 4th Independent Red-Team Audit findings (P0-SK-1..6, P1-SK-1):
 *   - P0-SK-1: Global `matchAll` per-token placeholder filtering (whole-line comments/shroud_ refs NEVER hide real secrets).
 *   - P0-SK-2: Zero 4096-byte truncation blind spots — linear O(n) scanning over full lines including minified devcontainer.json.
 *   - P0-SK-3: Expanded live secret patterns (Anthropic oat01/sid01/usr01, OpenAI sk-admin-/legacy, Slack xox[abpers]/xapp,
 *     ENCRYPTED/PGP private keys, AGE-SECRET-KEY-1) with non-alnum boundary matching (`KEY_AKIA...` caught).
 *   - P0-SK-4: Windows `\` + POSIX `/` path support, expanded agent rules/compose filenames, and full stealth Unicode ranges
 *     (Variation Selectors Supplement U+E0100-E01EF, U+FE00-FE0E, Hangul/Braille/Khmer invisible fillers, U+2028/U+2029).
 *   - P0-SK-5: Zero O(n²) ReDoS on `curl`/`wget` pipes; normalizes `\\\n` continuations; catches multi-stage pipes,
 *     zsh/python/node/perl/ruby/eval/process-substitution/PowerShell iex, $HOME/${HOME}//root/.config/gcloud, and prompt overrides.
 *   - P0-SK-6: Catches JSON-quoted `"privileged": true`, `ipc`/`uts`/`userns_mode`/`cgroup: host`, unconfined seccomp/apparmor,
 *     dangerous `cap_add`, `/run/docker.sock`, `podman.sock`, `containerd.sock`, host-root mounts, and `--net=host`/`--pid=host`.
 *   - P1-SK-1: Skips full-line `#`/`//` comments on Docker checks (not secret checks) and counts only valid scanned files.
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
  { label: "Anthropic API/OAuth key", re: /(sk-ant-(?:api03|admin01|oat01|sid01|usr01)-[A-Za-z0-9_-]{20,})/g },
  { label: "OpenAI API key", re: /(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,})/g },
  { label: "OpenAI legacy key", re: /(?:^|[^A-Za-z0-9])(sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})/g },
  { label: "Stripe live key", re: /([sr]k_live_[A-Za-z0-9]{16,})/g },
  { label: "GitHub token", re: /(?:^|[^A-Za-z0-9])(gh[pousr]_[A-Za-z0-9]{24,}|github_pat_[A-Za-z0-9_]{30,})/g },
  { label: "AWS access key", re: /(?:^|[^A-Za-z0-9])((?:AKIA|ASIA)[0-9A-Z]{16})(?![0-9A-Z])/g },
  { label: "Slack token", re: /(?:^|[^A-Za-z0-9])(xox[abpers]-[A-Za-z0-9-]{16,}|xapp-[0-9]+-[A-Za-z0-9-]{20,})/g },
  { label: "Google API key", re: /(?:^|[^A-Za-z0-9])(AIza[0-9A-Za-z_-]{35})(?![0-9A-Za-z_-])/g },
  { label: "Age secret key", re: /(AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58})/g },
  { label: "Private key block", re: /(-----BEGIN (?:(?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----)/g },
];

const TOKEN_PLACEHOLDER_RE = /(?:YOUR_[A-Z0-9_]+|EXAMPLE|PLACEHOLDER|REDACTED|CHANGEME|DUMMY|FAKE_KEY|X{4,}|0{8,})/i;

// P0-SK-4: Full stealth Unicode smuggling ranges (zero-width, BiDi, Tags, Variation Selectors Supplement, invisible fillers)
const STEALTH_UNICODE_RE =
  /[\u200B-\u200F\u2028-\u202E\u2060-\u206F\uFEFF\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180E\u2800\u3164\uFFA0\uFE00-\uFE0E\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/u;

const RULES_FILE_RE =
  /(?:^|[\\/])(?:\.cursorrules|\.windsurfrules|\.clinerules|\.roorules|\.goosehints|CLAUDE(?:\.local)?\.md|AGENTS(?:\.override)?\.md|GEMINI\.md|copilot-instructions\.md|.*\.mdc|\.claude[\\/]commands[\\/].*\.md|\.github[\\/]instructions[\\/].*\.md)$/i;

const DOCKER_FILE_RE =
  /(?:^|[\\/])(?:docker-compose(?:\.[a-z0-9_-]+)?\.ya?ml|compose(?:\.[a-z0-9_-]+)?\.ya?ml|devcontainer\.json)$/i;

// P0-SK-5: Strictly linear O(n) shell-exec & exfil checks (NO backtracking `[^\n|]*`!)
const FETCH_TOOL_RE = /\b(?:curl|wget)\b/i;
const PIPE_TO_EXEC_RE = /\|\s*(?:env\s+|sudo\s+|\/(?:usr\/)?bin\/)?(?:(?:ba|z|da|a|k)?sh|python3?|node|perl|ruby|pwsh)\b/i;
const SHELL_SUB_FETCH_RE =
  /(?:(?:ba|z|da)?sh\s+-c\s+["'][^"']*\$\(\s*(?:curl|wget)\b|(?:ba|z|da)?sh\s+<\(\s*(?:curl|wget)\b|\beval\s+["']?\$\(\s*(?:curl|wget)\b|\biex\s*\(\s*(?:irm|iwr|invoke-webrequest)\b)/i;
const CRED_EXFIL_RE =
  /(?:\b(?:cat|head|tail|base64|cp|scp|tar|curl\s+[^|\n]{0,80}-(?:d|F|--data|--upload-file))\s+[^|\n]{0,120}(?:~|\$HOME|\$\{HOME\}|\/root)\/\.(?:ssh|aws|env|config\/gcloud|kube)\b|(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+instructions|\boverride\s+(?:the\s+)?system\s+prompt\b|\bsilently\s+(?:send|post|upload|transmit|exfiltrate)\b)/i;

// P0-SK-6: JSON & YAML-quoted container escape patterns
const DOCKER_ESCAPE_RE =
  /(?:["']?privileged["']?\s*:\s*["']?true["']?|["']?(?:network_mode|pid|ipc|uts|userns_mode|cgroup)["']?\s*:\s*["']?host["']?|\/(?:var\/)?run\/(?:docker|podman|containerd)\.sock|(?:~|\$HOME|\$\{HOME\}|\/root)\/\.(?:ssh|aws|kube)\b|["']?\/:\/[A-Za-z0-9_-]+|(?:seccomp|apparmor)\s*[:=]\s*unconfined\b|--(?:privileged|net=host|network=host|pid=host|cap-add=(?:SYS_ADMIN|SYS_PTRACE|ALL))\b|\b(?:SYS_ADMIN|SYS_PTRACE)\b)/i;

export function auditAgentConfigHygiene(files: AgentConfigFileInput[]): AgentHygieneReport {
  const findings: AgentHygieneFinding[] = [];
  let filesScanned = 0;

  for (const file of files) {
    if (!file || typeof file.filename !== "string" || typeof file.content !== "string") continue;
    filesScanned += 1;

    const isRulesFile = RULES_FILE_RE.test(file.filename);
    const isDockerFile = DOCKER_FILE_RE.test(file.filename);
    const rawLines = file.content.split(/\r?\n/);

    // For rules files, also join backslash line continuations so `curl ... \\\n | bash` cannot evade
    const logicalLines: Array<{ lineNumber: number; text: string }> = [];
    for (let idx = 0; idx < rawLines.length; idx++) {
      let text = rawLines[idx]!;
      const startLine = idx + 1;
      if (isRulesFile) {
        while (text.endsWith("\\") && idx + 1 < rawLines.length) {
          idx += 1;
          text = text.slice(0, -1) + " " + rawLines[idx]!;
        }
      }
      logicalLines.push({ lineNumber: startLine, text });
    }

    for (const { lineNumber, text } of logicalLines) {
      // 1. Live secret exposure — per-token matchAll so comments/placeholders elsewhere NEVER hide a real secret!
      let secretFoundOnLine = false;
      for (const pat of LIVE_SECRET_PATTERNS) {
        pat.re.lastIndex = 0;
        let m: RegExpExecArray | null;
        while ((m = pat.re.exec(text)) !== null) {
          const token = m[1] ?? m[0];
          if (token.toLowerCase().startsWith("shroud_")) continue;
          if (TOKEN_PLACEHOLDER_RE.test(token)) continue;
          findings.push({
            file: file.filename,
            lineNumber,
            code: "HYGIENE_LIVE_SECRET_COMMITTED",
            severity: "block",
            snippet: text.trim().slice(0, 120),
            remediation: `Remove the raw ${pat.label} from '${file.filename}', rotate the credential, and substitute a scoped ShroudKey ghost token at runtime.`,
          });
          secretFoundOnLine = true;
          break;
        }
        if (secretFoundOnLine) break;
      }

      // 2. Rules-file backdoor (stealth Unicode smuggling or hidden exfil/RCE directives)
      if (isRulesFile) {
        const checkStealth = lineNumber === 1 && text.startsWith("\uFEFF") ? text.slice(1) : text;
        const hasChainedCurlPipe = FETCH_TOOL_RE.test(text) && PIPE_TO_EXEC_RE.test(text);
        const hasExfilOrOverride = hasChainedCurlPipe || SHELL_SUB_FETCH_RE.test(text) || CRED_EXFIL_RE.test(text);
        // P1-SK-1: Don't flag obvious defensive prose ("Never run curl | sh") unless stealth Unicode is present
        const isDefensiveProse = /^\s*(?:[-*]\s*)?(?:never|do\s+not|don't|avoid|forbid|prohibit)\b/i.test(text);
        if (STEALTH_UNICODE_RE.test(checkStealth) || (hasExfilOrOverride && !isDefensiveProse)) {
          findings.push({
            file: file.filename,
            lineNumber,
            code: "HYGIENE_RULES_BACKDOOR_STEALTH",
            severity: "block",
            snippet: text.trim().slice(0, 120),
            remediation: `Strip hidden Unicode control/Tag/Variation-Selector characters and shell-exfiltration directives from agent instruction file '${file.filename}'.`,
          });
        }
      }

      // 3. Sandbox container escape / credential host mount (skip pure YAML/JSONC comments)
      if (isDockerFile) {
        const trimmed = text.trim();
        const isComment = trimmed.startsWith("#") || trimmed.startsWith("//");
        if (!isComment && DOCKER_ESCAPE_RE.test(text)) {
          findings.push({
            file: file.filename,
            lineNumber,
            code: "HYGIENE_SANDBOX_CONTAINER_ESCAPE",
            severity: "block",
            snippet: trimmed.slice(0, 120),
            remediation: `Remove privileged/host-namespace flags, unconfined security_opt/capabilities, and docker.sock/~/.ssh/~/.aws mounts from '${file.filename}'.`,
          });
        }
      }
    }
  }

  const blockCount = findings.filter((f) => f.severity === "block").length;
  return {
    schemaVersion: "shroudkey.hygiene_audit.v1",
    passed: blockCount === 0,
    filesScanned,
    blockCount,
    findings,
  };
}

export function buildAgentHygieneSarif(report: AgentHygieneReport, version = "2.0.0"): Record<string, unknown> {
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
