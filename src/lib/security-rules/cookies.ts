import type { NormalizedTransaction, SecurityFinding } from "../types";

export function checkCookies(tx: NormalizedTransaction): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const endpoint = `${tx.method} ${tx.path}`;
  const setCookies = tx.responseHeaders.filter((h) => h.name.toLowerCase() === "set-cookie");

  setCookies.forEach((header, idx) => {
    const raw = header.value;
    const parts = raw.split(";").map((p) => p.trim());
    const [cookieNamePair, ...attrs] = parts;
    const cookieName = cookieNamePair?.split("=")[0]?.trim() || `cookie_${idx + 1}`;
    const lowerAttrs = attrs.map((a) => a.toLowerCase());

    const hasHttpOnly = lowerAttrs.includes("httponly");
    const hasSecure = lowerAttrs.includes("secure");
    const sameSiteAttr = lowerAttrs.find((a) => a.startsWith("samesite="));
    const looksSensitive = /(session|sess|auth|token|jwt|sid|csrf)/i.test(cookieName);

    if (!hasHttpOnly && looksSensitive) {
      findings.push({
        id: `${tx.id}-ck-httponly-${idx}`,
        transactionId: tx.id,
        endpoint,
        category: "cookies",
        ruleId: "CK-001",
        title: `Session Cookie "${cookieName}" Missing HttpOnly`,
        severity: "high",
        evidence: `Set-Cookie for ${cookieName} omits HttpOnly attribute.`,
        impact: "Any XSS vulnerability can read document.cookie and exfiltrate the session identifier.",
        remediationSummary: "Set HttpOnly on all session and authentication cookies.",
      });
    }

    if (!hasSecure) {
      findings.push({
        id: `${tx.id}-ck-secure-${idx}`,
        transactionId: tx.id,
        endpoint,
        category: "cookies",
        ruleId: "CK-002",
        title: `Cookie "${cookieName}" Missing Secure Flag`,
        severity: looksSensitive ? "high" : "medium",
        evidence: `Set-Cookie for ${cookieName} omits Secure attribute.`,
        impact: "Cookie may be transmitted over unencrypted HTTP connections on downgrade or subdomain requests.",
        remediationSummary: "Add the Secure flag to all cookies in HTTPS environments.",
      });
    }

    if (!sameSiteAttr) {
      findings.push({
        id: `${tx.id}-ck-samesite-${idx}`,
        transactionId: tx.id,
        endpoint,
        category: "cookies",
        ruleId: "CK-003",
        title: `Cookie "${cookieName}" Missing SameSite Attribute`,
        severity: "low",
        evidence: `Set-Cookie for ${cookieName} does not declare SameSite=Lax or Strict.`,
        impact: "Relies on browser defaults; weakens CSRF protection on cross-site state changes.",
        remediationSummary: "Explicitly specify SameSite=Lax (or Strict for sensitive admin sessions).",
      });
    } else if (sameSiteAttr === "samesite=none" && !hasSecure) {
      findings.push({
        id: `${tx.id}-ck-samesite-none-${idx}`,
        transactionId: tx.id,
        endpoint,
        category: "cookies",
        ruleId: "CK-004",
        title: `Cookie "${cookieName}" Uses SameSite=None Without Secure`,
        severity: "medium",
        evidence: `Set-Cookie declares SameSite=None without Secure.`,
        impact: "Modern browsers reject the cookie or expose cross-site credentials over plaintext.",
        remediationSummary: "Always pair SameSite=None with the Secure attribute.",
      });
    }
  });

  return findings;
}
