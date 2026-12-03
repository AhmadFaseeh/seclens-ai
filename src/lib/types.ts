export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type FindingCategory =
  | "headers"
  | "cors"
  | "cookies"
  | "jwt"
  | "secrets"
  | "transport";

export type RemediationFramework = "nextjs" | "express" | "nginx";

export interface NameValuePair {
  name: string;
  value: string;
}

export interface DecodedJwt {
  location: "authorization" | "cookie" | "body";
  rawMasked: string;
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  issues: string[];
}

export interface NormalizedTransaction {
  id: string;
  method: string;
  url: string;
  origin: string;
  path: string;
  status: number;
  mimeType: string;
  durationMs: number;
  requestHeaders: NameValuePair[];
  responseHeaders: NameValuePair[];
  requestBody?: string;
  responseBody?: string;
  decodedJwts: DecodedJwt[];
}

export interface SecurityFinding {
  id: string;
  transactionId: string;
  endpoint: string;
  category: FindingCategory;
  ruleId: string;
  title: string;
  severity: Severity;
  evidence: string;
  impact: string;
  remediationSummary: string;
}

export interface ScanSummary {
  totalRequests: number;
  totalFindings: number;
  securityScore: number;
  bySeverity: Record<Severity, number>;
  byCategory: Record<FindingCategory, number>;
}

export interface ScanReport {
  scanId: string;
  createdAt: string;
  sourceName: string;
  summary: ScanSummary;
  transactions: NormalizedTransaction[];
  findings: SecurityFinding[];
}

export interface RemediationResult {
  mode: "gemini" | "huggingface" | "deterministic";
  model: string;
  framework: RemediationFramework;
  explanation: string;
  codePatch: string;
  verificationSteps: string[];
}
