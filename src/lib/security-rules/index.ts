import { randomUUID } from "node:crypto";
import type {
  FindingCategory,
  NormalizedTransaction,
  ScanReport,
  SecurityFinding,
  Severity,
} from "../types";
import { checkCookies } from "./cookies";
import { checkCors } from "./cors";
import { checkSecurityHeaders } from "./headers";
import { checkJwts } from "./jwt";
import { checkSecrets } from "./secrets";

const SEVERITY_WEIGHT: Record<Severity, number> = {
  critical: 20,
  high: 12,
  medium: 6,
  low: 2,
  info: 0,
};

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

export function analyzeTransactions(
  transactions: NormalizedTransaction[],
  sourceName: string
): ScanReport {
  const allFindings: SecurityFinding[] = [];

  const enrichedTransactions = transactions.map((tx) => {
    const jwtResult = checkJwts(tx);
    const txFindings = [
      ...checkSecurityHeaders(tx),
      ...checkCors(tx),
      ...checkCookies(tx),
      ...jwtResult.findings,
      ...checkSecrets(tx),
    ];
    allFindings.push(...txFindings);
    return {
      ...tx,
      decodedJwts: jwtResult.decoded,
    };
  });

  allFindings.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);

  const bySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };

  const byCategory: Record<FindingCategory, number> = {
    headers: 0,
    cors: 0,
    cookies: 0,
    jwt: 0,
    secrets: 0,
    transport: 0,
  };

  let penalty = 0;
  for (const f of allFindings) {
    bySeverity[f.severity] += 1;
    byCategory[f.category] += 1;
    penalty += SEVERITY_WEIGHT[f.severity];
  }

  const normalizedPenalty = transactions.length > 0 ? Math.round(penalty / Math.max(1, Math.sqrt(transactions.length))) : 0;
  const securityScore = Math.max(0, Math.min(100, 100 - normalizedPenalty));

  return {
    scanId: randomUUID(),
    createdAt: new Date().toISOString(),
    sourceName,
    summary: {
      totalRequests: enrichedTransactions.length,
      totalFindings: allFindings.length,
      securityScore,
      bySeverity,
      byCategory,
    },
    transactions: enrichedTransactions,
    findings: allFindings,
  };
}
