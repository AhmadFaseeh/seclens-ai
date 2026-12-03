import type { DecodedJwt, NormalizedTransaction, SecurityFinding } from "../types";

const JWT_REGEX = /\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*(?![A-Za-z0-9_-])/g;

function decodeBase64UrlJson(segment: string): Record<string, unknown> | null {
  try {
    const normalized = segment.replace(/-/g, "+").replace(/_/g, "/");
    const padded = normalized.padEnd(normalized.length + ((4 - (normalized.length % 4)) % 4), "=");
    const json = Buffer.from(padded, "base64").toString("utf8");
    const parsed = JSON.parse(json);
    return typeof parsed === "object" && parsed !== null ? parsed : null;
  } catch {
    return null;
  }
}

function maskJwt(token: string): string {
  const parts = token.split(".");
  if (parts.length !== 3) return "[MASKED_JWT]";
  return `${parts[0]}.${parts[1].slice(0, 12)}...[SIGNATURE_REDACTED]`;
}

function inspectJwtToken(
  token: string,
  location: DecodedJwt["location"]
): DecodedJwt | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;

  const header = decodeBase64UrlJson(parts[0]);
  const payload = decodeBase64UrlJson(parts[1]);
  if (!header || !payload) return null;

  const issues: string[] = [];
  const alg = String(header.alg ?? "").toLowerCase();

  if (alg === "none" || alg === "") {
    issues.push("JWT uses unsigned algorithm (alg=none)");
  }
  if (!("exp" in payload)) {
    issues.push("JWT omits expiration claim (exp)");
  } else if (typeof payload.exp === "number" && payload.exp < Math.floor(Date.now() / 1000)) {
    issues.push("JWT appears expired at inspection time");
  }

  const sensitiveClaims = Object.keys(payload).filter((k) =>
    /(password|secret|ssn|private_key|api_key)/i.test(k)
  );
  if (sensitiveClaims.length > 0) {
    issues.push(`Sensitive claim keys present in unencrypted JWT payload: ${sensitiveClaims.join(", ")}`);
  }

  return {
    location,
    rawMasked: maskJwt(token),
    header,
    payload,
    issues,
  };
}

export function checkJwts(tx: NormalizedTransaction): {
  decoded: DecodedJwt[];
  findings: SecurityFinding[];
} {
  const decoded: DecodedJwt[] = [];
  const findings: SecurityFinding[] = [];
  const seen = new Set<string>();
  const endpoint = `${tx.method} ${tx.path}`;

  const sources: Array<{ text: string; location: DecodedJwt["location"] }> = [];

  for (const h of tx.requestHeaders) {
    if (h.name.toLowerCase() === "authorization") {
      sources.push({ text: h.value, location: "authorization" });
    } else if (h.name.toLowerCase() === "cookie") {
      sources.push({ text: h.value, location: "cookie" });
    }
  }
  if (tx.responseBody) {
    sources.push({ text: tx.responseBody, location: "body" });
  }

  for (const src of sources) {
    const matches = src.text.match(JWT_REGEX) ?? [];
    for (const token of matches) {
      if (seen.has(token)) continue;
      seen.add(token);

      const inspected = inspectJwtToken(token, src.location);
      if (!inspected) continue;
      decoded.push(inspected);

      const alg = String(inspected.header.alg ?? "").toLowerCase();
      if (alg === "none" || alg === "") {
        findings.push({
          id: `${tx.id}-jwt-alg-none-${decoded.length}`,
          transactionId: tx.id,
          endpoint,
          category: "jwt",
          ruleId: "JWT-001",
          title: "Unsigned JWT Detected (alg=none)",
          severity: "critical",
          evidence: `JWT in ${src.location} declares header alg="${inspected.header.alg ?? ""}"`,
          impact: "Attackers can forge arbitrary claims if the verifier accepts alg=none tokens.",
          remediationSummary: "Pin expected signing algorithms (e.g., RS256/EdDSA/HS256) on verification.",
        });
      }

      if (!("exp" in inspected.payload)) {
        findings.push({
          id: `${tx.id}-jwt-no-exp-${decoded.length}`,
          transactionId: tx.id,
          endpoint,
          category: "jwt",
          ruleId: "JWT-002",
          title: "JWT Missing Expiration Claim (exp)",
          severity: "medium",
          evidence: `JWT payload in ${src.location} has no 'exp' claim.`,
          impact: "Compromised tokens remain valid indefinitely unless explicitly revoked.",
          remediationSummary: "Always issue short-lived JWTs with an 'exp' timestamp and refresh rotation.",
        });
      }

      const sensitiveClaimIssue = inspected.issues.find((i) => i.startsWith("Sensitive claim"));
      if (sensitiveClaimIssue) {
        findings.push({
          id: `${tx.id}-jwt-sensitive-${decoded.length}`,
          transactionId: tx.id,
          endpoint,
          category: "jwt",
          ruleId: "JWT-003",
          title: "Sensitive Data Inside Base64-Encoded JWT Payload",
          severity: "high",
          evidence: sensitiveClaimIssue,
          impact: "JWT payloads are signed, not encrypted; any client or log viewer can decode claims.",
          remediationSummary: "Remove secrets and sensitive PII from JWT payloads (or use JWE).",
        });
      }
    }
  }

  return { decoded, findings };
}
