import type { ScanReport, SecurityFinding } from "./types";

export interface ScanDiffReport {
  baseScanId: string;
  targetScanId: string;
  baseSource: string;
  targetSource: string;
  baseScore: number;
  targetScore: number;
  scoreDelta: number;
  resolvedFindings: SecurityFinding[];
  newFindings: SecurityFinding[];
  persistingFindings: SecurityFinding[];
}

function findingFingerprint(f: SecurityFinding): string {
  return `${f.ruleId}::${f.endpoint}`;
}

export function diffScanReports(base: ScanReport, target: ScanReport): ScanDiffReport {
  const baseMap = new Map<string, SecurityFinding>();
  for (const f of base.findings) {
    baseMap.set(findingFingerprint(f), f);
  }

  const targetMap = new Map<string, SecurityFinding>();
  for (const f of target.findings) {
    targetMap.set(findingFingerprint(f), f);
  }

  const resolvedFindings: SecurityFinding[] = [];
  const persistingFindings: SecurityFinding[] = [];
  const newFindings: SecurityFinding[] = [];

  for (const [key, finding] of baseMap) {
    if (targetMap.has(key)) {
      persistingFindings.push(targetMap.get(key)!);
    } else {
      resolvedFindings.push(finding);
    }
  }

  for (const [key, finding] of targetMap) {
    if (!baseMap.has(key)) {
      newFindings.push(finding);
    }
  }

  return {
    baseScanId: base.scanId,
    targetScanId: target.scanId,
    baseSource: base.sourceName,
    targetSource: target.sourceName,
    baseScore: base.summary.securityScore,
    targetScore: target.summary.securityScore,
    scoreDelta: target.summary.securityScore - base.summary.securityScore,
    resolvedFindings,
    newFindings,
    persistingFindings,
  };
}
