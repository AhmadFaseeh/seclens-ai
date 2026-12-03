import type { NormalizedTransaction, SecurityFinding } from "../types";

interface SecretRule {
  ruleId: string;
  title: string;
  severity: SecurityFinding["severity"];
  pattern: RegExp;
  remediation: string;
}

const BODY_SECRET_RULES: SecretRule[] = [
  {
    ruleId: "SEC-001",
    title: "Private Key Material Exposed in Payload",
    severity: "critical",
    pattern: /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/,
    remediation: "Revoke the private key immediately and move signing keys to server-side secret storage.",
  },
  {
    ruleId: "SEC-002",
    title: "AWS Access Key ID Exposed",
    severity: "critical",
    pattern: /\bAKIA[0-9A-Z]{16}\b/,
    remediation: "Rotate the IAM access key in AWS and prefer short-lived IAM roles.",
  },
  {
    ruleId: "SEC-003",
    title: "Google / Gemini API Key Pattern Exposed",
    severity: "high",
    pattern: /\bAIza[0-9A-Za-z\-_]{30,}\b/,
    remediation: "Move API keys strictly to server-side routes and restrict HTTP referrers/APIs.",
  },
  {
    ruleId: "SEC-004",
    title: "GitHub Personal Access Token Exposed",
    severity: "critical",
    pattern: /\bgh[pousr]_[A-Za-z0-9]{24,}\b/,
    remediation: "Revoke the GitHub token and store credentials only in encrypted CI/server secrets.",
  },
  {
    ruleId: "SEC-005",
    title: "Stripe Live Secret Key Exposed",
    severity: "critical",
    pattern: /\bsk_live_[0-9A-Za-z]{16,}\b/,
    remediation: "Roll the Stripe secret key immediately and keep billing calls on the backend.",
  },
];

const SENSITIVE_QUERY_KEYS = ["token", "api_key", "apikey", "secret", "password", "access_token", "jwt"];

export function checkSecrets(tx: NormalizedTransaction): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const endpoint = `${tx.method} ${tx.path}`;

  try {
    const urlObj = new URL(tx.url);
    for (const key of SENSITIVE_QUERY_KEYS) {
      if (urlObj.searchParams.has(key)) {
        findings.push({
          id: `${tx.id}-sec-query-${key}`,
          transactionId: tx.id,
          endpoint,
          category: "secrets",
          ruleId: "SEC-006",
          title: `Sensitive Parameter "${key}" Passed in URL Query String`,
          severity: "high",
          evidence: `Query parameter "${key}" appears in ${urlObj.pathname}`,
          impact: "URLs leak into server access logs, browser history, proxy logs, and Referer headers.",
          remediationSummary: "Pass bearer tokens and API keys in Authorization/custom headers or POST bodies.",
        });
      }
    }
  } catch {
    // Ignore URL parse issues already validated upstream
  }

  const body = tx.responseBody ?? "";
  if (body) {
    for (const rule of BODY_SECRET_RULES) {
      const match = body.match(rule.pattern);
      if (match) {
        const preview = match[0].slice(0, 10) + "...[REDACTED]";
        findings.push({
          id: `${tx.id}-${rule.ruleId}`,
          transactionId: tx.id,
          endpoint,
          category: "secrets",
          ruleId: rule.ruleId,
          title: rule.title,
          severity: rule.severity,
          evidence: `Matched secret prefix ${preview} in response body.`,
          impact: "Exposed credentials allow unauthorized access to cloud, billing, or code infrastructure.",
          remediationSummary: rule.remediation,
        });
      }
    }
  }

  return findings;
}
