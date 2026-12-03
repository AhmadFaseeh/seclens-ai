import type { NormalizedTransaction, SecurityFinding } from "../types";

function findHeader(headers: Array<{ name: string; value: string }>, key: string): string | undefined {
  const lower = key.toLowerCase();
  return headers.find((h) => h.name.toLowerCase() === lower)?.value;
}

export function checkCors(tx: NormalizedTransaction): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const endpoint = `${tx.method} ${tx.path}`;
  const acao = findHeader(tx.responseHeaders, "access-control-allow-origin")?.trim();
  const acac = findHeader(tx.responseHeaders, "access-control-allow-credentials")?.trim().toLowerCase();
  const reqOrigin = findHeader(tx.requestHeaders, "origin")?.trim();
  const vary = findHeader(tx.responseHeaders, "vary")?.toLowerCase() ?? "";

  if (!acao) return findings;

  if (acao === "*" && acac === "true") {
    findings.push({
      id: `${tx.id}-cors-wildcard-creds`,
      transactionId: tx.id,
      endpoint,
      category: "cors",
      ruleId: "CORS-001",
      title: "Wildcard CORS Combined With Allow-Credentials",
      severity: "critical",
      evidence: `Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true`,
      impact: "Misconfigured CORS policy signaling intent to expose authenticated cross-origin responses.",
      remediationSummary: "Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins.",
    });
  } else if (acao === "null") {
    findings.push({
      id: `${tx.id}-cors-null`,
      transactionId: tx.id,
      endpoint,
      category: "cors",
      ruleId: "CORS-002",
      title: "CORS Allows 'null' Origin",
      severity: "high",
      evidence: "Access-Control-Allow-Origin: null",
      impact: "Sandboxed iframes and local HTML files send Origin: null and can read responses.",
      remediationSummary: "Never trust or echo the 'null' origin in CORS allowlists.",
    });
  } else if (reqOrigin && acao === reqOrigin && reqOrigin !== tx.origin) {
    findings.push({
      id: `${tx.id}-cors-reflected`,
      transactionId: tx.id,
      endpoint,
      category: "cors",
      ruleId: "CORS-003",
      title: "Cross-Origin Reflection Detected",
      severity: acac === "true" ? "high" : "medium",
      evidence: `Request Origin "${reqOrigin}" echoed in Access-Control-Allow-Origin (credentials=${acac ?? "false"}).`,
      impact: "If origins are dynamically reflected without strict allowlist checks, third-party sites can read API data.",
      remediationSummary: "Validate Origin against an exact server-side allowlist and include Vary: Origin.",
    });
  }

  if (acao !== "*" && !vary.includes("origin")) {
    findings.push({
      id: `${tx.id}-cors-vary`,
      transactionId: tx.id,
      endpoint,
      category: "cors",
      ruleId: "CORS-004",
      title: "Dynamic CORS Response Missing Vary: Origin",
      severity: "low",
      evidence: `Access-Control-Allow-Origin: ${acao} without Vary: Origin`,
      impact: "Shared caches/CDNs may serve one origin's CORS response to a different origin.",
      remediationSummary: "Add Vary: Origin whenever Access-Control-Allow-Origin is origin-specific.",
    });
  }

  return findings;
}
