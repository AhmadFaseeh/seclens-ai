"use client";

import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  GitCompareArrows,
  Globe,
  KeyRound,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
  Upload,
} from "lucide-react";
import type { ScanDiffReport } from "@/lib/scan-diff";
import type {
  RemediationFramework,
  RemediationResult,
  ScanReport,
  SecurityFinding,
  Severity,
} from "@/lib/types";

interface ScanMeta {
  scanId: string;
  createdAt: string;
  sourceName: string;
  totalRequests: number;
  totalFindings: number;
  securityScore: number;
}

const SEVERITY_BADGE: Record<Severity, string> = {
  critical: "bg-white text-black border-white font-bold",
  high: "bg-neutral-200 text-black border-neutral-200 font-semibold",
  medium: "bg-neutral-800 text-white border-neutral-500",
  low: "bg-neutral-900 text-neutral-300 border-neutral-700",
  info: "bg-black text-neutral-400 border-neutral-800",
};

const METHOD_BADGE: Record<string, string> = {
  GET: "text-white bg-neutral-900 border-neutral-600",
  POST: "text-black bg-white border-white",
  PUT: "text-white bg-neutral-800 border-neutral-500",
  DELETE: "text-neutral-200 bg-neutral-900 border-neutral-500",
};

function formatPrettyBody(raw: string | undefined): string {
  if (!raw) return "(empty body)";
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

export default function HomePage() {
  const [report, setReport] = useState<ScanReport | null>(null);
  const [recentScans, setRecentScans] = useState<ScanMeta[]>([]);
  const [selectedTxId, setSelectedTxId] = useState<string | null>(null);
  const [selectedFinding, setSelectedFinding] = useState<SecurityFinding | null>(null);
  const [severityFilter, setSeverityFilter] = useState<Severity | "all">("all");
  const [trafficSearch, setTrafficSearch] = useState("");
  const [inspectorTab, setInspectorTab] = useState<"headers" | "cookies" | "body" | "jwt">("headers");

  const [inputMode, setInputMode] = useState<"live" | "curl" | "raw">("live");
  const [liveUrl, setLiveUrl] = useState("");
  const [liveMethod, setLiveMethod] = useState("GET");
  const [curlText, setCurlText] = useState("");
  const [curlProbeLive, setCurlProbeLive] = useState(true);
  const [rawRespHeaders, setRawRespHeaders] = useState("");

  const [framework, setFramework] = useState<RemediationFramework>("nextjs");
  const [remediation, setRemediation] = useState<RemediationResult | null>(null);
  const [copiedPatch, setCopiedPatch] = useState(false);

  const [diffOpen, setDiffOpen] = useState(false);
  const [diffBaseId, setDiffBaseId] = useState("");
  const [diffTargetId, setDiffTargetId] = useState("");
  const [diffReport, setDiffReport] = useState<ScanDiffReport | null>(null);

  const [loading, setLoading] = useState(false);
  const [remediating, setRemediating] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function refreshScanList() {
    try {
      const res = await fetch("/api/scans");
      if (res.ok) {
        const data = (await res.json()) as { scans: ScanMeta[] };
        setRecentScans(data.scans);
        if (data.scans.length >= 2 && !diffBaseId && !diffTargetId) {
          setDiffBaseId(data.scans[1].scanId);
          setDiffTargetId(data.scans[0].scanId);
        }
      }
    } catch {
      // ignore initial fetch error
    }
  }

  useEffect(() => {
    void refreshScanList();
  }, []);

  async function runAnalyze(
    mode: "har" | "raw" | "curl" | "live",
    sourceName: string,
    payload: unknown
  ) {
    setLoading(true);
    setError(null);
    setRemediation(null);
    try {
      const res = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode, sourceName, payload }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error || "Analysis failed");
        return;
      }
      const nextReport = data as ScanReport;
      setReport(nextReport);
      setSelectedTxId(nextReport.transactions[0]?.id ?? null);
      setSelectedFinding(nextReport.findings[0] ?? null);
      await refreshScanList();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Network error");
    } finally {
      setLoading(false);
    }
  }

  async function handleHarUpload(file: File) {
    try {
      const text = await file.text();
      const json = JSON.parse(text);
      await runAnalyze("har", file.name, json);
    } catch {
      setError("Could not parse uploaded file as valid JSON .har capture.");
    }
  }

  async function handleAnalyzeAction() {
    if (inputMode === "live") {
      if (!liveUrl.trim()) {
        setError("Enter a public http:// or https:// URL to probe.");
        return;
      }
      await runAnalyze("live", new URL(liveUrl.trim()).hostname, {
        url: liveUrl.trim(),
        method: liveMethod,
      });
      return;
    }

    if (inputMode === "curl") {
      if (!curlText.trim()) {
        setError("Paste a cURL command (e.g., from Browser DevTools -> Copy as cURL).");
        return;
      }
      await runAnalyze("curl", "curl-import", {
        curl: curlText,
        probeLive: curlProbeLive,
      });
      return;
    }

    if (!liveUrl.trim()) {
      setError("Enter an endpoint URL for the raw HTTP snippet.");
      return;
    }
    const responseHeaders = rawRespHeaders
      .split("\n")
      .map((line) => line.trim())
      .filter(Boolean)
      .map((line) => {
        const idx = line.indexOf(":");
        if (idx === -1) return { name: line, value: "" };
        return { name: line.slice(0, idx).trim(), value: line.slice(idx + 1).trim() };
      });

    await runAnalyze("raw", "raw-snippet", {
      method: liveMethod,
      url: liveUrl.trim(),
      status: 200,
      requestHeaders: [{ name: "Origin", value: "https://external.test" }],
      responseHeaders,
    });
  }

  async function loadSavedScan(scanId: string) {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(`/api/scans?scanId=${encodeURIComponent(scanId)}`);
      if (!res.ok) return;
      const nextReport = (await res.json()) as ScanReport;
      setReport(nextReport);
      setSelectedTxId(nextReport.transactions[0]?.id ?? null);
      setSelectedFinding(nextReport.findings[0] ?? null);
      setRemediation(null);
    } finally {
      setLoading(false);
    }
  }

  async function runScanDiff() {
    if (!diffBaseId || !diffTargetId) return;
    setError(null);
    const res = await fetch(
      `/api/diff?base=${encodeURIComponent(diffBaseId)}&target=${encodeURIComponent(diffTargetId)}`
    );
    const data = await res.json();
    if (!res.ok) {
      setError(data.error || "Diff failed");
      return;
    }
    setDiffReport(data as ScanDiffReport);
  }

  async function handleGenerateFix(finding: SecurityFinding, targetFramework: RemediationFramework) {
    setRemediating(true);
    setSelectedFinding(finding);
    setCopiedPatch(false);
    try {
      const res = await fetch("/api/remediate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ finding, framework: targetFramework }),
      });
      if (res.ok) {
        setRemediation((await res.json()) as RemediationResult);
      }
    } finally {
      setRemediating(false);
    }
  }

  async function copyPatchCode() {
    if (!remediation) return;
    await navigator.clipboard.writeText(remediation.codePatch);
    setCopiedPatch(true);
    setTimeout(() => setCopiedPatch(false), 1800);
  }

  function exportMarkdownReport() {
    if (!report) return;
    const lines = [
      `# SecLens AI Security Audit — ${report.sourceName}`,
      `- **Scan ID:** ${report.scanId}`,
      `- **Created At:** ${report.createdAt}`,
      `- **Security Score:** ${report.summary.securityScore}/100`,
      `- **Requests Analyzed:** ${report.summary.totalRequests}`,
      `- **Findings:** ${report.summary.totalFindings}`,
      "",
      "## Findings",
      ...report.findings.map(
        (f) =>
          `### [${f.severity.toUpperCase()}] ${f.ruleId}: ${f.title}\n- **Endpoint:** \`${f.endpoint}\`\n- **Evidence:** ${f.evidence}\n- **Impact:** ${f.impact}\n- **Fix:** ${f.remediationSummary}\n`
      ),
    ];
    const blob = new Blob([lines.join("\n")], { type: "text/markdown" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `seclens-report-${report.scanId.slice(0, 8)}.md`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const filteredTransactions = useMemo(() => {
    if (!report) return [];
    const q = trafficSearch.trim().toLowerCase();
    return q
      ? report.transactions.filter(
          (t) =>
            t.url.toLowerCase().includes(q) ||
            t.method.toLowerCase().includes(q) ||
            String(t.status).includes(q)
        )
      : report.transactions;
  }, [report, trafficSearch]);

  const findingsPerTx = useMemo(() => {
    const map = new Map<string, number>();
    if (!report) return map;
    for (const f of report.findings) {
      map.set(f.transactionId, (map.get(f.transactionId) ?? 0) + 1);
    }
    return map;
  }, [report]);

  const filteredFindings = useMemo(() => {
    if (!report) return [];
    return report.findings.filter((f) => {
      if (severityFilter !== "all" && f.severity !== severityFilter) return false;
      if (selectedTxId && report.transactions.length > 1 && f.transactionId !== selectedTxId) {
        return false;
      }
      return true;
    });
  }, [report, severityFilter, selectedTxId]);

  const activeTx = useMemo(() => {
    if (!report || !selectedTxId) return null;
    return report.transactions.find((t) => t.id === selectedTxId) ?? null;
  }, [report, selectedTxId]);

  const parsedCookies = useMemo(() => {
    if (!activeTx) return [];
    return activeTx.responseHeaders
      .filter((h) => h.name.toLowerCase() === "set-cookie")
      .map((h) => {
        const parts = h.value.split(";").map((p) => p.trim());
        const [pair, ...attrs] = parts;
        const eqIdx = pair.indexOf("=");
        const name = eqIdx > 0 ? pair.slice(0, eqIdx) : pair;
        const lowerAttrs = attrs.map((a) => a.toLowerCase());
        return {
          name,
          httpOnly: lowerAttrs.includes("httponly"),
          secure: lowerAttrs.includes("secure"),
          sameSite: attrs.find((a) => a.toLowerCase().startsWith("samesite=")) ?? "Unset",
        };
      });
  }, [activeTx]);

  return (
    <main className="max-w-[1440px] mx-auto px-4 sm:px-6 py-5 space-y-5 bg-black text-white">
      {/* Top Bar */}
      <header className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 pb-4 border-b border-neutral-800">
        <div>
          <div className="inline-flex items-center gap-2 text-xs font-medium text-neutral-200 bg-neutral-950 border border-neutral-700 px-2.5 py-1 rounded-[4px]">
            <ShieldCheck className="w-3.5 h-3.5 text-white" />
            HTTP Traffic Workbench · Deterministic OWASP + AI
          </div>
          <h1 className="text-2xl font-bold tracking-tight mt-1.5 text-white">SecLens AI</h1>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <label className="inline-flex items-center gap-2 px-3.5 py-2 rounded-[4px] text-xs sm:text-sm font-medium bg-white hover:bg-neutral-200 text-black cursor-pointer transition">
            <Upload className="w-4 h-4" />
            Upload .har
            <input
              type="file"
              accept=".har,.json"
              className="hidden"
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) void handleHarUpload(f);
              }}
            />
          </label>

          {recentScans.length >= 2 && (
            <button
              onClick={() => setDiffOpen((v) => !v)}
              className="inline-flex items-center gap-2 px-3.5 py-2 rounded-[4px] text-xs sm:text-sm font-medium bg-neutral-950 hover:bg-neutral-900 border border-neutral-700 text-white transition"
            >
              <GitCompareArrows className="w-4 h-4 text-white" />
              Compare Scans
            </button>
          )}

          {report && (
            <button
              onClick={exportMarkdownReport}
              className="inline-flex items-center gap-2 px-3.5 py-2 rounded-[4px] text-xs sm:text-sm font-medium bg-neutral-950 hover:bg-neutral-900 border border-neutral-700 text-white transition"
            >
              <Download className="w-4 h-4" />
              Export Report
            </button>
          )}
        </div>
      </header>

      {error && (
        <div className="p-3 rounded-[4px] bg-neutral-950 border border-white text-white text-xs sm:text-sm flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0 text-white" />
          <span>{error}</span>
        </div>
      )}

      {/* Acquisition Bar: Live Probe / cURL / Raw + Saved Scans */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-8 bg-neutral-950 border border-neutral-800 rounded-[4px] p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex rounded-[4px] bg-black border border-neutral-800 p-0.5 text-xs">
              <button
                onClick={() => setInputMode("live")}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[4px] font-medium ${
                  inputMode === "live" ? "bg-white text-black" : "text-neutral-400 hover:text-white"
                }`}
              >
                <Globe className="w-3.5 h-3.5" />
                Live URL Probe
              </button>
              <button
                onClick={() => setInputMode("curl")}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[4px] font-medium ${
                  inputMode === "curl" ? "bg-white text-black" : "text-neutral-400 hover:text-white"
                }`}
              >
                <Terminal className="w-3.5 h-3.5" />
                Import cURL
              </button>
              <button
                onClick={() => setInputMode("raw")}
                className={`px-3 py-1.5 rounded-[4px] font-medium ${
                  inputMode === "raw" ? "bg-white text-black" : "text-neutral-400 hover:text-white"
                }`}
              >
                Raw Snippet
              </button>
            </div>

            <button
              onClick={() => void handleAnalyzeAction()}
              disabled={loading}
              className="text-xs px-3.5 py-1.5 rounded-[4px] bg-white hover:bg-neutral-200 text-black font-semibold disabled:opacity-50"
            >
              {loading ? "Scanning..." : "Run Security Scan"}
            </button>
          </div>

          {inputMode === "curl" ? (
            <div className="space-y-2">
              <textarea
                value={curlText}
                onChange={(e) => setCurlText(e.target.value)}
                rows={3}
                placeholder="Paste cURL from Chrome/Edge DevTools (Copy as cURL)..."
                className="w-full bg-black border border-neutral-800 rounded-[4px] px-3 py-2 text-xs font-mono text-white placeholder:text-neutral-500"
              />
              <label className="inline-flex items-center gap-2 text-xs text-neutral-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={curlProbeLive}
                  onChange={(e) => setCurlProbeLive(e.target.checked)}
                  className="accent-white"
                />
                Execute SSRF-protected live HTTP probe to inspect actual server response headers &amp; cookies
              </label>
            </div>
          ) : (
            <div className="space-y-2">
              <div className="grid grid-cols-1 sm:grid-cols-5 gap-2">
                <select
                  value={liveMethod}
                  onChange={(e) => setLiveMethod(e.target.value)}
                  className="bg-black border border-neutral-800 rounded-[4px] px-3 py-2 text-xs text-white"
                >
                  <option>GET</option>
                  <option>POST</option>
                  <option>HEAD</option>
                  <option>OPTIONS</option>
                </select>
                <input
                  value={liveUrl}
                  onChange={(e) => setLiveUrl(e.target.value)}
                  placeholder="https://your-target-api.com/endpoint"
                  className="sm:col-span-4 bg-black border border-neutral-800 rounded-[4px] px-3 py-2 text-xs font-mono text-white placeholder:text-neutral-500"
                />
              </div>
              {inputMode === "raw" && (
                <textarea
                  value={rawRespHeaders}
                  onChange={(e) => setRawRespHeaders(e.target.value)}
                  rows={2}
                  placeholder="Paste response headers (Header: Value)"
                  className="w-full bg-black border border-neutral-800 rounded-[4px] px-3 py-2 text-xs font-mono text-white placeholder:text-neutral-500"
                />
              )}
            </div>
          )}
        </div>

        <div className="lg:col-span-4 bg-neutral-950 border border-neutral-800 rounded-[4px] p-4 space-y-2">
          <h2 className="text-sm font-semibold text-white">Saved Scans ({recentScans.length})</h2>
          {recentScans.length === 0 ? (
            <p className="text-xs text-neutral-500">
              Upload a .har file, paste cURL, or probe a live HTTPS URL to store a scan.
            </p>
          ) : (
            <div className="space-y-1.5 max-h-28 overflow-y-auto">
              {recentScans.map((s) => (
                <button
                  key={s.scanId}
                  onClick={() => void loadSavedScan(s.scanId)}
                  className={`w-full text-left p-2 rounded-[4px] border flex items-center justify-between text-xs transition ${
                    report?.scanId === s.scanId
                      ? "bg-neutral-900 border-white text-white"
                      : "bg-black hover:bg-neutral-900 border-neutral-800 text-neutral-300"
                  }`}
                >
                  <span className="truncate font-medium">{s.sourceName}</span>
                  <span className="text-neutral-400 tabular-nums shrink-0 ml-2">
                    {s.securityScore}/100 · {s.totalFindings} issues
                  </span>
                </button>
              ))}
            </div>
          )}
        </div>
      </section>

      {/* Scan Diff Drawer */}
      {diffOpen && recentScans.length >= 2 && (
        <section className="bg-neutral-950 border border-neutral-600 rounded-[4px] p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold flex items-center gap-2 text-white">
              <GitCompareArrows className="w-4 h-4" />
              Scan Comparison (Baseline vs. Target)
            </h2>
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <select
                value={diffBaseId}
                onChange={(e) => setDiffBaseId(e.target.value)}
                className="bg-black border border-neutral-800 rounded-[4px] px-2.5 py-1.5 text-white"
              >
                {recentScans.map((s) => (
                  <option key={s.scanId} value={s.scanId}>
                    Base: {s.sourceName} ({s.securityScore}/100)
                  </option>
                ))}
              </select>
              <select
                value={diffTargetId}
                onChange={(e) => setDiffTargetId(e.target.value)}
                className="bg-black border border-neutral-800 rounded-[4px] px-2.5 py-1.5 text-white"
              >
                {recentScans.map((s) => (
                  <option key={s.scanId} value={s.scanId}>
                    Target: {s.sourceName} ({s.securityScore}/100)
                  </option>
                ))}
              </select>
              <button
                onClick={() => void runScanDiff()}
                className="px-3 py-1.5 rounded-[4px] bg-white hover:bg-neutral-200 text-black font-semibold"
              >
                Compute Diff
              </button>
            </div>
          </div>

          {diffReport && (
            <div className="grid grid-cols-1 sm:grid-cols-4 gap-3 text-xs">
              <div className="p-3 rounded-[4px] bg-black border border-neutral-800">
                <div className="text-neutral-400">Score Delta</div>
                <div className="text-lg font-bold text-white mt-0.5">
                  {diffReport.scoreDelta >= 0 ? `+${diffReport.scoreDelta}` : diffReport.scoreDelta} pts
                </div>
              </div>
              <div className="p-3 rounded-[4px] bg-black border border-neutral-800">
                <div className="text-neutral-400">Resolved Findings</div>
                <div className="text-lg font-bold text-white mt-0.5">{diffReport.resolvedFindings.length}</div>
              </div>
              <div className="p-3 rounded-[4px] bg-black border border-neutral-800">
                <div className="text-neutral-400">New Regressions</div>
                <div className="text-lg font-bold text-white mt-0.5">{diffReport.newFindings.length}</div>
              </div>
              <div className="p-3 rounded-[4px] bg-black border border-neutral-800">
                <div className="text-neutral-400">Persisting</div>
                <div className="text-lg font-bold text-neutral-300 mt-0.5">{diffReport.persistingFindings.length}</div>
              </div>
            </div>
          )}
        </section>
      )}

      {/* 3-Pane DevTools Workbench */}
      {report && (
        <>
          <section className="grid grid-cols-2 sm:grid-cols-5 gap-3">
            <div className="bg-neutral-950 border border-neutral-800 rounded-[4px] p-3">
              <div className="text-xs text-neutral-400">Security Score</div>
              <div className="text-xl font-bold tabular-nums text-white mt-0.5">{report.summary.securityScore}/100</div>
            </div>
            <div className="bg-neutral-950 border border-neutral-800 rounded-[4px] p-3">
              <div className="text-xs text-neutral-400">Requests</div>
              <div className="text-xl font-bold tabular-nums text-white mt-0.5">{report.summary.totalRequests}</div>
            </div>
            <div className="bg-neutral-950 border border-neutral-800 rounded-[4px] p-3">
              <div className="text-xs text-neutral-400">Critical / High</div>
              <div className="text-xl font-bold tabular-nums text-white mt-0.5">
                {report.summary.bySeverity.critical + report.summary.bySeverity.high}
              </div>
            </div>
            <div className="bg-neutral-950 border border-neutral-800 rounded-[4px] p-3">
              <div className="text-xs text-neutral-400">Medium / Low</div>
              <div className="text-xl font-bold tabular-nums text-neutral-200 mt-0.5">
                {report.summary.bySeverity.medium + report.summary.bySeverity.low}
              </div>
            </div>
            <div className="bg-neutral-950 border border-neutral-800 rounded-[4px] p-3">
              <div className="text-xs text-neutral-400">Total Findings</div>
              <div className="text-xl font-bold tabular-nums text-white mt-0.5">{report.summary.totalFindings}</div>
            </div>
          </section>

          <section className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            {/* PANE 1: Filterable Traffic List */}
            <div className="lg:col-span-3 bg-neutral-950 border border-neutral-800 rounded-[4px] p-3 space-y-2.5">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-neutral-400 absolute left-2.5 top-2.5" />
                <input
                  value={trafficSearch}
                  onChange={(e) => setTrafficSearch(e.target.value)}
                  placeholder="Filter URL / status..."
                  className="w-full bg-black border border-neutral-800 rounded-[4px] pl-8 pr-2.5 py-1.5 text-xs text-white placeholder:text-neutral-500"
                />
              </div>

              <div className="space-y-1.5 max-h-[540px] overflow-y-auto">
                {filteredTransactions.map((tx) => {
                  const issueCount = findingsPerTx.get(tx.id) ?? 0;
                  return (
                    <button
                      key={tx.id}
                      onClick={() => setSelectedTxId(tx.id)}
                      className={`w-full text-left p-2.5 rounded-[4px] border text-xs transition ${
                        selectedTxId === tx.id
                          ? "bg-neutral-900 border-white"
                          : "bg-black border-neutral-800 hover:border-neutral-600"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-1.5">
                        <span
                          className={`px-1.5 py-0.5 rounded-[4px] border text-[10px] font-semibold ${
                            METHOD_BADGE[tx.method] ?? "text-white bg-neutral-900 border-neutral-700"
                          }`}
                        >
                          {tx.method}
                        </span>
                        <span className="text-neutral-400 tabular-nums">{tx.status} · {tx.durationMs}ms</span>
                      </div>
                      <div className="font-mono text-white truncate mt-1.5">{tx.path}</div>
                      <div className="flex items-center justify-between text-[11px] text-neutral-500 mt-1">
                        <span className="truncate">{tx.origin}</span>
                        {issueCount > 0 && (
                          <span className="text-neutral-200 font-medium shrink-0 ml-1">{issueCount} issues</span>
                        )}
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* PANE 2: Tabbed Request/Response Inspector */}
            <div className="lg:col-span-5 bg-neutral-950 border border-neutral-800 rounded-[4px] p-4 space-y-3">
              {activeTx ? (
                <>
                  <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-neutral-800">
                    <div className="text-xs font-mono text-white break-all">
                      {activeTx.method} {activeTx.url}
                    </div>
                    <div className="flex gap-1 text-xs">
                      {(["headers", "cookies", "body", "jwt"] as const).map((t) => (
                        <button
                          key={t}
                          onClick={() => setInspectorTab(t)}
                          className={`px-2.5 py-1 rounded-[4px] capitalize ${
                            inspectorTab === t
                              ? "bg-white text-black font-semibold"
                              : "text-neutral-400 hover:text-white border border-transparent hover:border-neutral-800"
                          }`}
                        >
                          {t === "jwt" ? `JWT (${activeTx.decodedJwts.length})` : t}
                        </button>
                      ))}
                    </div>
                  </div>

                  {inspectorTab === "headers" && (
                    <div className="space-y-3 max-h-[480px] overflow-y-auto text-xs">
                      <div>
                        <div className="font-semibold text-neutral-200 mb-1.5">
                          Response Headers ({activeTx.responseHeaders.length})
                        </div>
                        <div className="rounded-[4px] border border-neutral-800 overflow-hidden">
                          {activeTx.responseHeaders.map((h, i) => (
                            <div
                              key={i}
                              className="grid grid-cols-3 gap-2 px-2.5 py-1.5 border-b border-neutral-800/80 last:border-0 bg-black font-mono text-[11px]"
                            >
                              <span className="text-white font-medium truncate">{h.name}</span>
                              <span className="col-span-2 text-neutral-300 break-all">{h.value}</span>
                            </div>
                          ))}
                        </div>
                      </div>
                      <div>
                        <div className="font-semibold text-neutral-200 mb-1.5">
                          Request Headers ({activeTx.requestHeaders.length})
                        </div>
                        <div className="rounded-[4px] border border-neutral-800 overflow-hidden">
                          {activeTx.requestHeaders.length === 0 ? (
                            <div className="p-2.5 text-neutral-500 bg-black">No request headers captured.</div>
                          ) : (
                            activeTx.requestHeaders.map((h, i) => (
                              <div
                                key={i}
                                className="grid grid-cols-3 gap-2 px-2.5 py-1.5 border-b border-neutral-800/80 last:border-0 bg-black font-mono text-[11px]"
                              >
                                <span className="text-white font-medium truncate">{h.name}</span>
                                <span className="col-span-2 text-neutral-300 break-all">{h.value}</span>
                              </div>
                            ))
                          )}
                        </div>
                      </div>
                    </div>
                  )}

                  {inspectorTab === "cookies" && (
                    <div className="text-xs max-h-[480px] overflow-y-auto">
                      {parsedCookies.length === 0 ? (
                        <p className="text-neutral-500">No Set-Cookie headers observed on this response.</p>
                      ) : (
                        <table className="w-full text-left border-collapse">
                          <thead>
                            <tr className="border-b border-neutral-800 text-neutral-400">
                              <th className="py-2 pr-2">Cookie</th>
                              <th className="py-2 pr-2">HttpOnly</th>
                              <th className="py-2 pr-2">Secure</th>
                              <th className="py-2">SameSite</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-neutral-800">
                            {parsedCookies.map((c, idx) => (
                              <tr key={idx}>
                                <td className="py-2 pr-2 font-mono text-white">{c.name}</td>
                                <td className={`py-2 pr-2 ${c.httpOnly ? "text-white font-medium" : "text-neutral-400"}`}>
                                  {c.httpOnly ? "Yes" : "Missing"}
                                </td>
                                <td className={`py-2 pr-2 ${c.secure ? "text-white font-medium" : "text-neutral-400"}`}>
                                  {c.secure ? "Yes" : "Missing"}
                                </td>
                                <td className="py-2 text-neutral-300">{c.sameSite}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      )}
                    </div>
                  )}

                  {inspectorTab === "body" && (
                    <div className="space-y-3 max-h-[480px] overflow-y-auto text-xs">
                      <div>
                        <div className="font-semibold text-neutral-200 mb-1">Response Body</div>
                        <pre className="p-3 rounded-[4px] bg-black border border-neutral-800 font-mono text-[11px] overflow-x-auto text-neutral-200">
                          {formatPrettyBody(activeTx.responseBody)}
                        </pre>
                      </div>
                      {activeTx.requestBody && (
                        <div>
                          <div className="font-semibold text-neutral-200 mb-1">Request Body</div>
                          <pre className="p-3 rounded-[4px] bg-black border border-neutral-800 font-mono text-[11px] overflow-x-auto text-neutral-200">
                            {formatPrettyBody(activeTx.requestBody)}
                          </pre>
                        </div>
                      )}
                    </div>
                  )}

                  {inspectorTab === "jwt" && (
                    <div className="space-y-2 max-h-[480px] overflow-y-auto text-xs">
                      {activeTx.decodedJwts.length === 0 ? (
                        <p className="text-neutral-500 flex items-center gap-1.5">
                          <KeyRound className="w-3.5 h-3.5" /> No JWT tokens detected in this transaction.
                        </p>
                      ) : (
                        activeTx.decodedJwts.map((j, i) => (
                          <pre
                            key={i}
                            className="p-3 rounded-[4px] bg-black border border-neutral-800 font-mono text-[11px] overflow-x-auto text-neutral-200"
                          >
                            {JSON.stringify({ location: j.location, header: j.header, payload: j.payload, issues: j.issues }, null, 2)}
                          </pre>
                        ))
                      )}
                    </div>
                  )}
                </>
              ) : (
                <p className="text-xs text-neutral-500">Select a transaction on the left to inspect.</p>
              )}
            </div>

            {/* PANE 3: Findings + AI Remediation Patch */}
            <div className="lg:col-span-4 space-y-4">
              <div className="bg-neutral-950 border border-neutral-800 rounded-[4px] p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h2 className="text-sm font-semibold flex items-center gap-2 text-white">
                    <ShieldAlert className="w-4 h-4 text-white" />
                    Findings ({filteredFindings.length})
                  </h2>
                  <div className="flex gap-1 text-[11px]">
                    {(["all", "critical", "high", "medium", "low"] as const).map((sev) => (
                      <button
                        key={sev}
                        onClick={() => setSeverityFilter(sev)}
                        className={`px-2 py-0.5 rounded-[4px] capitalize border ${
                          severityFilter === sev
                            ? "bg-white border-white text-black font-semibold"
                            : "bg-black border-neutral-800 text-neutral-400 hover:text-white"
                        }`}
                      >
                        {sev}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="space-y-2 max-h-64 overflow-y-auto pr-1">
                  {filteredFindings.length === 0 ? (
                    <div className="p-4 text-center text-xs text-neutral-400 flex flex-col items-center gap-1.5">
                      <CheckCircle2 className="w-4 h-4 text-white" />
                      No findings for this selection.
                    </div>
                  ) : (
                    filteredFindings.map((f) => (
                      <div
                        key={f.id}
                        onClick={() => setSelectedFinding(f)}
                        className={`p-2.5 rounded-[4px] border cursor-pointer transition text-xs ${
                          selectedFinding?.id === f.id
                            ? "bg-neutral-900 border-white"
                            : "bg-black border-neutral-800 hover:border-neutral-600"
                        }`}
                      >
                        <div className="flex items-start justify-between gap-2">
                          <span className="font-medium text-white">{f.title}</span>
                          <span className={`text-[10px] uppercase px-1.5 py-0.5 rounded-[4px] border shrink-0 ${SEVERITY_BADGE[f.severity]}`}>
                            {f.severity}
                          </span>
                        </div>
                        <p className="text-neutral-400 mt-1">{f.evidence}</p>
                        <div className="mt-2 flex items-center justify-between">
                          <span className="text-[10px] text-neutral-500">{f.ruleId}</span>
                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              void handleGenerateFix(f, framework);
                            }}
                            className="inline-flex items-center gap-1 text-[11px] px-2.5 py-1 rounded-[4px] bg-white hover:bg-neutral-200 text-black font-semibold"
                          >
                            <Sparkles className="w-3 h-3" />
                            Generate Fix
                          </button>
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>

              <div className="bg-neutral-950 border border-neutral-800 rounded-[4px] p-4 space-y-2.5">
                <div className="flex items-center justify-between gap-2">
                  <h2 className="text-sm font-semibold flex items-center gap-2 text-white">
                    <Sparkles className="w-4 h-4 text-white" />
                    Remediation Patch
                  </h2>
                  <div className="flex items-center gap-1.5">
                    <select
                      value={framework}
                      onChange={(e) => {
                        const nextFw = e.target.value as RemediationFramework;
                        setFramework(nextFw);
                        if (selectedFinding) void handleGenerateFix(selectedFinding, nextFw);
                      }}
                      className="bg-black border border-neutral-800 rounded-[4px] px-2 py-1 text-xs text-white"
                    >
                      <option value="nextjs">Next.js</option>
                      <option value="express">Express</option>
                      <option value="nginx">Nginx</option>
                    </select>
                    {remediation && (
                      <button
                        onClick={() => void copyPatchCode()}
                        className="p-1.5 rounded-[4px] bg-black border border-neutral-800 hover:border-neutral-600 text-white"
                        title="Copy patch"
                      >
                        {copiedPatch ? <Check className="w-3.5 h-3.5 text-white" /> : <Copy className="w-3.5 h-3.5" />}
                      </button>
                    )}
                  </div>
                </div>

                {remediating ? (
                  <p className="text-xs text-neutral-400">Generating patch...</p>
                ) : remediation ? (
                  <div className="space-y-2 text-xs">
                    <div className="text-neutral-400">
                      Source: <span className="text-white font-medium">{remediation.mode}</span> ({remediation.model})
                    </div>
                    <p className="text-neutral-300 leading-relaxed">{remediation.explanation}</p>
                    <pre className="p-2.5 rounded-[4px] bg-black border border-neutral-800 overflow-x-auto text-[11px] font-mono text-neutral-100">
                      {remediation.codePatch}
                    </pre>
                  </div>
                ) : (
                  <p className="text-xs text-neutral-500">
                    Click &ldquo;Generate Fix&rdquo; on any finding to produce a copy-ready Next.js, Express, or Nginx patch.
                  </p>
                )}
              </div>
            </div>
          </section>
        </>
      )}
    </main>
  );
}
