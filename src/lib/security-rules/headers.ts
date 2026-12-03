import type { NormalizedTransaction, SecurityFinding } from "../types";

function getHeader(tx: NormalizedTransaction, name: string): string | undefined {
  const lower = name.toLowerCase();
  return tx.responseHeaders.find((h) => h.name.toLowerCase() === lower)?.value;
}

export function checkSecurityHeaders(tx: NormalizedTransaction): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const endpoint = `${tx.method} ${tx.path}`;

  if (tx.url.startsWith("http://") && !tx.origin.includes("localhost") && !tx.origin.includes("127.0.0.1")) {
    findings.push({
      id: `${tx.id}-hdr-plaintext`,
      transactionId: tx.id,
      endpoint,
      category: "transport",
      ruleId: "HDR-001",
      title: "Plaintext HTTP Transport Detected",
      severity: "high",
      evidence: `Request URL uses http:// (${tx.origin})`,
      impact: "Credentials, cookies, and payloads can be intercepted or modified in transit.",
      remediationSummary: "Enforce HTTPS redirects and HSTS across all non-local endpoints.",
    });
  }

  const csp = getHeader(tx, "content-security-policy");
  const isHtml = tx.mimeType.toLowerCase().includes("text/html");
  if (isHtml && !csp) {
    findings.push({
      id: `${tx.id}-hdr-csp-missing`,
      transactionId: tx.id,
      endpoint,
      category: "headers",
      ruleId: "HDR-002",
      title: "Missing Content-Security-Policy Header",
      severity: "medium",
      evidence: `HTML response (${tx.status}) lacks a Content-Security-Policy header.`,
      impact: "Increases exploitability of Cross-Site Scripting (XSS) and unauthorized script loads.",
      remediationSummary: "Add a strict Content-Security-Policy using nonces or hashes instead of unsafe-inline.",
    });
  } else if (csp && (csp.includes("'unsafe-inline'") || csp.includes("'unsafe-eval'"))) {
    findings.push({
      id: `${tx.id}-hdr-csp-weak`,
      transactionId: tx.id,
      endpoint,
      category: "headers",
      ruleId: "HDR-003",
      title: "Weak Content-Security-Policy Directives",
      severity: "medium",
      evidence: `CSP permits unsafe directives: ${csp}`,
      impact: "Allows inline script execution or dynamic eval, weakening XSS defense-in-depth.",
      remediationSummary: "Replace 'unsafe-inline' and 'unsafe-eval' with cryptographic nonces or strict-dynamic.",
    });
  }

  const hsts = getHeader(tx, "strict-transport-security");
  if (tx.url.startsWith("https://") && !hsts) {
    findings.push({
      id: `${tx.id}-hdr-hsts`,
      transactionId: tx.id,
      endpoint,
      category: "headers",
      ruleId: "HDR-004",
      title: "Missing Strict-Transport-Security (HSTS)",
      severity: "low",
      evidence: "HTTPS response lacks Strict-Transport-Security header.",
      impact: "First-visit HTTP requests remain susceptible to SSL-stripping downgrade attacks.",
      remediationSummary: "Set Strict-Transport-Security: max-age=31536000; includeSubDomains.",
    });
  }

  const xcto = getHeader(tx, "x-content-type-options");
  if (!xcto || xcto.toLowerCase().trim() !== "nosniff") {
    findings.push({
      id: `${tx.id}-hdr-nosniff`,
      transactionId: tx.id,
      endpoint,
      category: "headers",
      ruleId: "HDR-005",
      title: "Missing X-Content-Type-Options: nosniff",
      severity: "low",
      evidence: xcto ? `Unexpected value: ${xcto}` : "Header is absent.",
      impact: "Browsers may MIME-sniff non-script responses into executable content.",
      remediationSummary: "Send X-Content-Type-Options: nosniff on all API and HTML responses.",
    });
  }

  const xfo = getHeader(tx, "x-frame-options");
  const hasFrameAncestors = csp?.toLowerCase().includes("frame-ancestors");
  if (isHtml && !xfo && !hasFrameAncestors) {
    findings.push({
      id: `${tx.id}-hdr-clickjacking`,
      transactionId: tx.id,
      endpoint,
      category: "headers",
      ruleId: "HDR-006",
      title: "Missing Clickjacking Protection",
      severity: "medium",
      evidence: "Neither X-Frame-Options nor CSP frame-ancestors is configured.",
      impact: "Attackers can embed the page inside a hidden iframe to trick users into unintended actions.",
      remediationSummary: "Add CSP frame-ancestors 'none' (or 'self') and X-Frame-Options: DENY.",
    });
  }

  const poweredBy = getHeader(tx, "x-powered-by");
  if (poweredBy) {
    findings.push({
      id: `${tx.id}-hdr-fingerprint`,
      transactionId: tx.id,
      endpoint,
      category: "headers",
      ruleId: "HDR-007",
      title: "Framework Fingerprint Exposed (X-Powered-By)",
      severity: "info",
      evidence: `X-Powered-By: ${poweredBy}`,
      impact: "Discloses exact backend framework/runtime version to automated scanners.",
      remediationSummary: "Disable X-Powered-By in framework configuration (e.g., poweredByHeader: false).",
    });
  }

  return findings;
}
