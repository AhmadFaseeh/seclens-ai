import { mkdirSync } from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import type { ScanReport } from "./types";

const MAX_SAVED_SCANS = 25;

interface StoredScanMeta {
  scanId: string;
  createdAt: string;
  sourceName: string;
  totalRequests: number;
  totalFindings: number;
  securityScore: number;
}

interface SqliteStatement {
  run: (...args: unknown[]) => void;
  get: (...args: unknown[]) => Record<string, unknown> | undefined;
  all: (...args: unknown[]) => Array<Record<string, unknown>>;
}

interface SqliteDb {
  exec: (sql: string) => void;
  prepare: (sql: string) => SqliteStatement;
  close: () => void;
}

function getDbPath(): string {
  if (process.env.SECLENS_DB_PATH?.trim()) {
    return process.env.SECLENS_DB_PATH.trim();
  }
  const preferredDir = process.env.VERCEL
    ? path.join(os.tmpdir(), "seclens-data")
    : path.join(process.cwd(), ".data");
  try {
    mkdirSync(preferredDir, { recursive: true });
    return path.join(preferredDir, "seclens.db");
  } catch {
    const fallbackDir = path.join(os.tmpdir(), "seclens-data");
    mkdirSync(fallbackDir, { recursive: true });
    return path.join(fallbackDir, "seclens.db");
  }
}

function withDatabase<T>(fn: (db: SqliteDb) => T): T {
  const req = createRequire(import.meta.url);
  const sqlite = req("node:sqlite") as { DatabaseSync: new (p: string) => SqliteDb };
  const db = new sqlite.DatabaseSync(getDbPath());
  try {
    db.exec(`
      CREATE TABLE IF NOT EXISTS scans (
        scan_id TEXT PRIMARY KEY,
        created_at TEXT NOT NULL,
        source_name TEXT NOT NULL,
        total_requests INTEGER NOT NULL,
        total_findings INTEGER NOT NULL,
        security_score INTEGER NOT NULL,
        report_json TEXT NOT NULL
      );
    `);
    return fn(db);
  } finally {
    db.close();
  }
}

export function saveScanReport(report: ScanReport): void {
  withDatabase((db) => {
    db.prepare(
      `INSERT OR REPLACE INTO scans
        (scan_id, created_at, source_name, total_requests, total_findings, security_score, report_json)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).run(
      report.scanId,
      report.createdAt,
      report.sourceName,
      report.summary.totalRequests,
      report.summary.totalFindings,
      report.summary.securityScore,
      JSON.stringify(report)
    );

    db.prepare(
      `DELETE FROM scans WHERE scan_id NOT IN (
        SELECT scan_id FROM scans ORDER BY created_at DESC LIMIT ?
      )`
    ).run(MAX_SAVED_SCANS);
  });
}

export function listRecentScans(): StoredScanMeta[] {
  return withDatabase((db) => {
    const rows = db
      .prepare(
        `SELECT scan_id, created_at, source_name, total_requests, total_findings, security_score
         FROM scans ORDER BY created_at DESC LIMIT ?`
      )
      .all(MAX_SAVED_SCANS);

    return rows.map((row) => ({
      scanId: String(row.scan_id),
      createdAt: String(row.created_at),
      sourceName: String(row.source_name),
      totalRequests: Number(row.total_requests),
      totalFindings: Number(row.total_findings),
      securityScore: Number(row.security_score),
    }));
  });
}

export function getScanReport(scanId: string): ScanReport | null {
  return withDatabase((db) => {
    const row = db
      .prepare(`SELECT report_json FROM scans WHERE scan_id = ?`)
      .get(scanId);
    if (!row || typeof row.report_json !== "string") return null;
    return JSON.parse(row.report_json) as ScanReport;
  });
}
