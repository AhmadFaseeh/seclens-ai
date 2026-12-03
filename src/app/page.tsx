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
  Palette,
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

type ThemeId = "emerald" | "violet" | "cobalt";

const THEMES: Array<{ id: ThemeId; label: string; dot: string }> = [
  { id: "emerald", label: "Cyber Emerald", dot: "#10b981" },
  { id: "violet", label: "Arc Violet", dot: "#8b5cf6" },
  { id: "cobalt", label: "Cobalt Studio", dot: "#3b82f6" },
];

const SEVERITY_STYLE: Record<Severity, { color: string; bg: string; border: string }> = {
  critical: { color: "var(--critical)", bg: "rgba(239, 68, 68, 0.14)", border: "rgba(239, 68, 68, 0.45)" },
  high: { color: "var(--high)", bg: "rgba(249, 115, 22, 0.14)", border: "rgba(249, 115, 22, 0.45)" },
  medium: { color: "var(--medium)", bg: "rgba(245, 158, 11, 0.14)", border: "rgba(245, 158, 11, 0.45)" },
  low: { color: "var(--low)", bg: "rgba(56, 189, 248, 0.14)", border: "rgba(56, 189, 248, 0.45)" },
  info: { color: "var(--muted)", bg: "rgba(148, 163, 184, 0.12)", border: "rgba(148, 163, 184, 0.35)" },
};

const METHOD_STYLE: Record<string, string> = {
  GET: "text-emerald-300 bg-emerald-500/15 border-emerald-500/40",
  POST: "text-sky-300 bg-sky-500/15 border-sky-500/40",
  PUT: "text-amber-300 bg-amber-500/15 border-amber-500/40",
  DELETE: "text-rose-300 bg-rose-500/15 border-rose-500/40",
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
  const [theme, setTheme] = useState<ThemeId>("emerald");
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

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
  }, [theme]);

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
    <main className="max-w-[1440px] mx-auto px-4 sm:px-6 py-5 space-y-5">
      {/* Top Bar */}
      <header
        className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 pb-4 border-b"
        style={{ borderColor: "var(--border)" }}
      >
        <div>
          <div
            className="inline-flex items-center gap-2 text-xs font-medium px-2.5 py-1 rounded-[4px] border"
            style={{
              color: "var(--primary)",
              backgroundColor: "var(--surface)",
              borderColor: "var(--border)",
            }}
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            HTTP Traffic Workbench · Deterministic OWASP + Gemini AI
          </div>
          <h1 className="text-2xl font-bold tracking-tight mt-1.5" style={{ color: "var(--fg)" }}>
            SecLens AI
          </h1>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {/* Open-Design Palette Switcher */}
          <div
            className="flex items-center gap-1 p-1 rounded-[4px] border text-xs"
            style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}
          >
            <Palette className="w-3.5 h-3.5 mx-1.5" style={{ color: "var(--muted)" }} />
            {THEMES.map((t) => (
              <button
                key={t.id}
                onClick={() => setTheme(t.id)}
                className="inline-flex items-center gap-1.5 px-2 py-1 rounded-[4px] font-medium transition"
                style={{
                  backgroundColor: theme === t.id ? "var(--surface-elevated)" : "transparent",
                  color: theme === t.id ? "var(--fg)" : "var(--muted)",
                  border: theme === t.id ? "1px solid var(--border)" : "1px solid transparent",
                }}
              >
                <span className="w-2 h-2 rounded-[4px]" style={{ backgroundColor: t.dot }} />
                {t.label}
              </button>
            ))}
          </div>

          <label
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-[4px] text-xs sm:text-sm font-semibold cursor-pointer transition"
            style={{ backgroundColor: "var(--primary)", color: "var(--primary-fg)" }}
          >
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
              className="inline-flex items-center gap-2 px-3.5 py-2 rounded-[4px] text-xs sm:text-sm font-medium border transition"
              style={{
                backgroundColor: "var(--surface)",
                borderColor: "var(--border)",
                color: "var(--fg)",
              }}
            >
              <GitCompareArrows className="w-4 h-4" style={{ color: "var(--accent)" }} />
              Compare Scans
            </button>
          )}

          {report && (
            <button
              onClick={exportMarkdownReport}
              className="inline-flex items-center gap-2 px-3.5 py-2 rounded-[4px] text-xs sm:text-sm font-medium border transition"
              style={{
                backgroundColor: "var(--surface)",
                borderColor: "var(--border)",
                color: "var(--fg)",
              }}
            >
              <Download className="w-4 h-4" style={{ color: "var(--accent)" }} />
              Export Report
            </button>
          )}
        </div>
      </header>

      {error && (
        <div
          className="p-3 rounded-[4px] border text-xs sm:text-sm flex items-center gap-2"
          style={{
            backgroundColor: "rgba(239, 68, 68, 0.12)",
            borderColor: "rgba(239, 68, 68, 0.45)",
            color: "var(--critical)",
          }}
        >
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Acquisition Bar */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div
          className="lg:col-span-8 border rounded-[4px] p-4 space-y-3"
          style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div
              className="flex rounded-[4px] border p-0.5 text-xs"
              style={{ backgroundColor: "var(--bg-base)", borderColor: "var(--border)" }}
            >
              <button
                onClick={() => setInputMode("live")}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[4px] font-medium transition"
                style={{
                  backgroundColor: inputMode === "live" ? "var(--accent)" : "transparent",
                  color: inputMode === "live" ? "#041019" : "var(--muted)",
                }}
              >
                <Globe className="w-3.5 h-3.5" />
                Live URL Probe
              </button>
              <button
                onClick={() => setInputMode("curl")}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[4px] font-medium transition"
                style={{
                  backgroundColor: inputMode === "curl" ? "var(--accent)" : "transparent",
                  color: inputMode === "curl" ? "#041019" : "var(--muted)",
                }}
              >
                <Terminal className="w-3.5 h-3.5" />
                Import cURL
              </button>
              <button
                onClick={() => setInputMode("raw")}
                className="px-3 py-1.5 rounded-[4px] font-medium transition"
                style={{
                  backgroundColor: inputMode === "raw" ? "var(--accent)" : "transparent",
                  color: inputMode === "raw" ? "#041019" : "var(--muted)",
                }}
              >
                Raw Snippet
              </button>
            </div>

            <button
              onClick={() => void handleAnalyzeAction()}
              disabled={loading}
              className="text-xs px-3.5 py-1.5 rounded-[4px] font-semibold disabled:opacity-50 transition"
              style={{ backgroundColor: "var(--accent)", color: "#041019" }}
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
                className="w-full border rounded-[4px] px-3 py-2 text-xs font-mono focus:outline-none"
                style={{
                  backgroundColor: "var(--bg-base)",
                  borderColor: "var(--border)",
                  color: "var(--fg)",
                }}
              />
              <label className="inline-flex items-center gap-2 text-xs cursor-pointer" style={{ color: "var(--muted)" }}>
                <input
                  type="checkbox"
                  checked={curlProbeLive}
                  onChange={(e) => setCurlProbeLive(e.target.checked)}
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
                  className="border rounded-[4px] px-3 py-2 text-xs"
                  style={{
                    backgroundColor: "var(--bg-base)",
                    borderColor: "var(--border)",
                    color: "var(--fg)",
                  }}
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
                  className="sm:col-span-4 border rounded-[4px] px-3 py-2 text-xs font-mono focus:outline-none"
                  style={{
                    backgroundColor: "var(--bg-base)",
                    borderColor: "var(--border)",
                    color: "var(--fg)",
                  }}
                />
              </div>
              {inputMode === "raw" && (
                <textarea
                  value={rawRespHeaders}
                  onChange={(e) => setRawRespHeaders(e.target.value)}
                  rows={2}
                  placeholder="Paste response headers (Header: Value)"
                  className="w-full border rounded-[4px] px-3 py-2 text-xs font-mono focus:outline-none"
                  style={{
                    backgroundColor: "var(--bg-base)",
                    borderColor: "var(--border)",
                    color: "var(--fg)",
                  }}
                />
              )}
            </div>
          )}
        </div>

        <div
          className="lg:col-span-4 border rounded-[4px] p-4 space-y-2"
          style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}
        >
          <h2 className="text-sm font-semibold">Saved Scans ({recentScans.length})</h2>
          {recentScans.length === 0 ? (
            <p className="text-xs" style={{ color: "var(--muted)" }}>
              Upload a .har file, paste cURL, or probe a live HTTPS URL to store a scan.
            </p>
          ) : (
            <div className="space-y-1.5 max-h-28 overflow-y-auto">
              {recentScans.map((s) => (
                <button
                  key={s.scanId}
                  onClick={() => void loadSavedScan(s.scanId)}
                  className="w-full text-left p-2 rounded-[4px] border flex items-center justify-between text-xs transition"
                  style={{
                    backgroundColor:
                      report?.scanId === s.scanId ? "var(--surface-elevated)" : "var(--bg-base)",
                    borderColor: report?.scanId === s.scanId ? "var(--accent)" : "var(--border)",
                    color: "var(--fg)",
                  }}
                >
                  <span className="truncate font-medium">{s.sourceName}</span>
                  <span className="tabular-nums shrink-0 ml-2" style={{ color: "var(--accent)" }}>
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
        <section
          className="border rounded-[4px] p-4 space-y-3"
          style={{ backgroundColor: "var(--surface)", borderColor: "var(--accent)" }}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold flex items-center gap-2">
              <GitCompareArrows className="w-4 h-4" style={{ color: "var(--accent)" }} />
              Scan Comparison (Baseline vs. Target)
            </h2>
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <select
                value={diffBaseId}
                onChange={(e) => setDiffBaseId(e.target.value)}
                className="border rounded-[4px] px-2.5 py-1.5"
                style={{
                  backgroundColor: "var(--bg-base)",
                  borderColor: "var(--border)",
                  color: "var(--fg)",
                }}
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
                className="border rounded-[4px] px-2.5 py-1.5"
                style={{
                  backgroundColor: "var(--bg-base)",
                  borderColor: "var(--border)",
                  color: "var(--fg)",
                }}
              >
                {recentScans.map((s) => (
                  <option key={s.scanId} value={s.scanId}>
                    Target: {s.sourceName} ({s.securityScore}/100)
                  </option>
                ))}
              </select>
              <button
                onClick={() => void runScanDiff()}
                className="px-3 py-1.5 rounded-[4px] font-semibold"
                style={{ backgroundColor: "var(--accent)", color: "#041019" }}
              >
                Compute Diff
              </button>
            </div>
          </div>

          {diffReport && (
            <div className="grid grid-cols-1 sm:grid-cols-4 gap-3 text-xs">
              <div className="p-3 rounded-[4px] border" style={{ backgroundColor: "var(--bg-base)", borderColor: "var(--border)" }}>
                <div style={{ color: "var(--muted)" }}>Score Delta</div>
                <div className="text-lg font-bold mt-0.5" style={{ color: diffReport.scoreDelta >= 0 ? "var(--success)" : "var(--critical)" }}>
                  {diffReport.scoreDelta >= 0 ? `+${diffReport.scoreDelta}` : diffReport.scoreDelta} pts
                </div>
              </div>
              <div className="p-3 rounded-[4px] border" style={{ backgroundColor: "var(--bg-base)", borderColor: "var(--border)" }}>
                <div style={{ color: "var(--muted)" }}>Resolved Findings</div>
                <div className="text-lg font-bold mt-0.5" style={{ color: "var(--success)" }}>{diffReport.resolvedFindings.length}</div>
              </div>
              <div className="p-3 rounded-[4px] border" style={{ backgroundColor: "var(--bg-base)", borderColor: "var(--border)" }}>
                <div style={{ color: "var(--muted)" }}>New Regressions</div>
                <div className="text-lg font-bold mt-0.5" style={{ color: "var(--critical)" }}>{diffReport.newFindings.length}</div>
              </div>
              <div className="p-3 rounded-[4px] border" style={{ backgroundColor: "var(--bg-base)", borderColor: "var(--border)" }}>
                <div style={{ color: "var(--muted)" }}>Persisting</div>
                <div className="text-lg font-bold mt-0.5" style={{ color: "var(--medium)" }}>{diffReport.persistingFindings.length}</div>
              </div>
            </div>
          )}
        </section>
      )}

      {/* 3-Pane DevTools Workbench */}
      {report && (
        <>
          <section className="grid grid-cols-2 sm:grid-cols-5 gap-3">
            <div className="border rounded-[4px] p-3" style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}>
              <div className="text-xs" style={{ color: "var(--muted)" }}>Security Score</div>
              <div className="text-xl font-bold tabular-nums mt-0.5" style={{ color: "var(--primary)" }}>
                {report.summary.securityScore}/100
              </div>
            </div>
            <div className="border rounded-[4px] p-3" style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}>
              <div className="text-xs" style={{ color: "var(--muted)" }}>Requests</div>
              <div className="text-xl font-bold tabular-nums mt-0.5" style={{ color: "var(--accent)" }}>
                {report.summary.totalRequests}
              </div>
            </div>
            <div className="border rounded-[4px] p-3" style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}>
              <div className="text-xs" style={{ color: "var(--muted)" }}>Critical / High</div>
              <div className="text-xl font-bold tabular-nums mt-0.5" style={{ color: "var(--critical)" }}>
                {report.summary.bySeverity.critical + report.summary.bySeverity.high}
              </div>
            </div>
            <div className="border rounded-[4px] p-3" style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}>
              <div className="text-xs" style={{ color: "var(--muted)" }}>Medium / Low</div>
              <div className="text-xl font-bold tabular-nums mt-0.5" style={{ color: "var(--medium)" }}>
                {report.summary.bySeverity.medium + report.summary.bySeverity.low}
              </div>
            </div>
            <div className="border rounded-[4px] p-3" style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}>
              <div className="text-xs" style={{ color: "var(--muted)" }}>Total Findings</div>
              <div className="text-xl font-bold tabular-nums mt-0.5">{report.summary.totalFindings}</div>
            </div>
          </section>

          <section className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            {/* PANE 1: Filterable Traffic List */}
            <div
              className="lg:col-span-3 border rounded-[4px] p-3 space-y-2.5"
              style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}
            >
              <div className="relative">
                <Search className="w-3.5 h-3.5 absolute left-2.5 top-2.5" style={{ color: "var(--muted)" }} />
                <input
                  value={trafficSearch}
                  onChange={(e) => setTrafficSearch(e.target.value)}
                  placeholder="Filter URL / status..."
                  className="w-full border rounded-[4px] pl-8 pr-2.5 py-1.5 text-xs focus:outline-none"
                  style={{
                    backgroundColor: "var(--bg-base)",
                    borderColor: "var(--border)",
                    color: "var(--fg)",
                  }}
                />
              </div>

              <div className="space-y-1.5 max-h-[540px] overflow-y-auto">
                {filteredTransactions.map((tx) => {
                  const issueCount = findingsPerTx.get(tx.id) ?? 0;
                  const active = selectedTxId === tx.id;
                  return (
                    <button
                      key={tx.id}
                      onClick={() => setSelectedTxId(tx.id)}
                      className="w-full text-left p-2.5 rounded-[4px] border text-xs transition"
                      style={{
                        backgroundColor: active ? "var(--surface-elevated)" : "var(--bg-base)",
                        borderColor: active ? "var(--accent)" : "var(--border)",
                      }}
                    >
                      <div className="flex items-center justify-between gap-1.5">
                        <span
                          className={`px-1.5 py-0.5 rounded-[4px] border text-[10px] font-semibold ${
                            METHOD_STYLE[tx.method] ?? "text-slate-200 bg-slate-800 border-slate-700"
                          }`}
                        >
                          {tx.method}
                        </span>
                        <span className="tabular-nums" style={{ color: "var(--muted)" }}>
                          {tx.status} · {tx.durationMs}ms
                        </span>
                      </div>
                      <div className="font-mono truncate mt-1.5">{tx.path}</div>
                      <div className="flex items-center justify-between text-[11px] mt-1">
                        <span className="truncate" style={{ color: "var(--muted)" }}>{tx.origin}</span>
                        {issueCount > 0 && (
                          <span className="font-medium shrink-0 ml-1" style={{ color: "var(--medium)" }}>
                            {issueCount} issues
                          </span>
                        )}
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* PANE 2: Tabbed Request/Response Inspector */}
            <div
              className="lg:col-span-5 border rounded-[4px] p-4 space-y-3"
              style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}
            >
              {activeTx ? (
                <>
                  <div
                    className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b"
                    style={{ borderColor: "var(--border)" }}
                  >
                    <div className="text-xs font-mono break-all" style={{ color: "var(--accent)" }}>
                      {activeTx.method} {activeTx.url}
                    </div>
                    <div className="flex gap-1 text-xs">
                      {(["headers", "cookies", "body", "jwt"] as const).map((t) => (
                        <button
                          key={t}
                          onClick={() => setInspectorTab(t)}
                          className="px-2.5 py-1 rounded-[4px] capitalize font-medium transition"
                          style={{
                            backgroundColor: inspectorTab === t ? "var(--surface-elevated)" : "transparent",
                            color: inspectorTab === t ? "var(--fg)" : "var(--muted)",
                            border: inspectorTab === t ? "1px solid var(--border)" : "1px solid transparent",
                          }}
                        >
                          {t === "jwt" ? `JWT (${activeTx.decodedJwts.length})` : t}
                        </button>
                      ))}
                    </div>
                  </div>

                  {inspectorTab === "headers" && (
                    <div className="space-y-3 max-h-[480px] overflow-y-auto text-xs">
                      <div>
                        <div className="font-semibold mb-1.5">
                          Response Headers ({activeTx.responseHeaders.length})
                        </div>
                        <div className="rounded-[4px] border overflow-hidden" style={{ borderColor: "var(--border)" }}>
                          {activeTx.responseHeaders.map((h, i) => (
                            <div
                              key={i}
                              className="grid grid-cols-3 gap-2 px-2.5 py-1.5 border-b last:border-0 font-mono text-[11px]"
                              style={{ backgroundColor: "var(--bg-base)", borderColor: "var(--border)" }}
                            >
                              <span className="truncate font-medium" style={{ color: "var(--accent)" }}>{h.name}</span>
                              <span className="col-span-2 break-all" style={{ color: "var(--fg)" }}>{h.value}</span>
                            </div>
                          ))}
                        </div>
                      </div>
                      <div>
                        <div className="font-semibold mb-1.5">
                          Request Headers ({activeTx.requestHeaders.length})
                        </div>
                        <div className="rounded-[4px] border overflow-hidden" style={{ borderColor: "var(--border)" }}>
                          {activeTx.requestHeaders.length === 0 ? (
                            <div className="p-2.5" style={{ backgroundColor: "var(--bg-base)", color: "var(--muted)" }}>
                              No request headers captured.
                            </div>
                          ) : (
                            activeTx.requestHeaders.map((h, i) => (
                              <div
                                key={i}
                                className="grid grid-cols-3 gap-2 px-2.5 py-1.5 border-b last:border-0 font-mono text-[11px]"
                                style={{ backgroundColor: "var(--bg-base)", borderColor: "var(--border)" }}
                              >
                                <span className="truncate font-medium" style={{ color: "var(--primary)" }}>{h.name}</span>
                                <span className="col-span-2 break-all" style={{ color: "var(--fg)" }}>{h.value}</span>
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
                        <p style={{ color: "var(--muted)" }}>No Set-Cookie headers observed on this response.</p>
                      ) : (
                        <table className="w-full text-left border-collapse">
                          <thead>
                            <tr className="border-b" style={{ borderColor: "var(--border)", color: "var(--muted)" }}>
                              <th className="py-2 pr-2">Cookie</th>
                              <th className="py-2 pr-2">HttpOnly</th>
                              <th className="py-2 pr-2">Secure</th>
                              <th className="py-2">SameSite</th>
                            </tr>
                          </thead>
                          <tbody>
                            {parsedCookies.map((c, idx) => (
                              <tr key={idx} className="border-b last:border-0" style={{ borderColor: "var(--border)" }}>
                                <td className="py-2 pr-2 font-mono">{c.name}</td>
                                <td className="py-2 pr-2" style={{ color: c.httpOnly ? "var(--success)" : "var(--critical)" }}>
                                  {c.httpOnly ? "Yes" : "Missing"}
                                </td>
                                <td className="py-2 pr-2" style={{ color: c.secure ? "var(--success)" : "var(--critical)" }}>
                                  {c.secure ? "Yes" : "Missing"}
                                </td>
                                <td className="py-2">{c.sameSite}</td>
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
                        <div className="font-semibold mb-1">Response Body</div>
                        <pre
                          className="p-3 rounded-[4px] border font-mono text-[11px] overflow-x-auto"
                          style={{ backgroundColor: "var(--bg-base)", borderColor: "var(--border)", color: "var(--fg)" }}
                        >
                          {formatPrettyBody(activeTx.responseBody)}
                        </pre>
                      </div>
                      {activeTx.requestBody && (
                        <div>
                          <div className="font-semibold mb-1">Request Body</div>
                          <pre
                            className="p-3 rounded-[4px] border font-mono text-[11px] overflow-x-auto"
                            style={{ backgroundColor: "var(--bg-base)", borderColor: "var(--border)", color: "var(--fg)" }}
                          >
                            {formatPrettyBody(activeTx.requestBody)}
                          </pre>
                        </div>
                      )}
                    </div>
                  )}

                  {inspectorTab === "jwt" && (
                    <div className="space-y-2 max-h-[480px] overflow-y-auto text-xs">
                      {activeTx.decodedJwts.length === 0 ? (
                        <p className="flex items-center gap-1.5" style={{ color: "var(--muted)" }}>
                          <KeyRound className="w-3.5 h-3.5" /> No JWT tokens detected in this transaction.
                        </p>
                      ) : (
                        activeTx.decodedJwts.map((j, i) => (
                          <pre
                            key={i}
                            className="p-3 rounded-[4px] border font-mono text-[11px] overflow-x-auto"
                            style={{ backgroundColor: "var(--bg-base)", borderColor: "var(--border)", color: "var(--fg)" }}
                          >
                            {JSON.stringify({ location: j.location, header: j.header, payload: j.payload, issues: j.issues }, null, 2)}
                          </pre>
                        ))
                      )}
                    </div>
                  )}
                </>
              ) : (
                <p className="text-xs" style={{ color: "var(--muted)" }}>Select a transaction on the left to inspect.</p>
              )}
            </div>

            {/* PANE 3: Findings + AI Remediation Patch */}
            <div className="lg:col-span-4 space-y-4">
              <div
                className="border rounded-[4px] p-4 space-y-3"
                style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h2 className="text-sm font-semibold flex items-center gap-2">
                    <ShieldAlert className="w-4 h-4" style={{ color: "var(--high)" }} />
                    Findings ({filteredFindings.length})
                  </h2>
                  <div className="flex gap-1 text-[11px]">
                    {(["all", "critical", "high", "medium", "low"] as const).map((sev) => (
                      <button
                        key={sev}
                        onClick={() => setSeverityFilter(sev)}
                        className="px-2 py-0.5 rounded-[4px] capitalize border transition"
                        style={{
                          backgroundColor: severityFilter === sev ? "var(--surface-elevated)" : "var(--bg-base)",
                          borderColor: severityFilter === sev ? "var(--accent)" : "var(--border)",
                          color: severityFilter === sev ? "var(--fg)" : "var(--muted)",
                        }}
                      >
                        {sev}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="space-y-2 max-h-64 overflow-y-auto pr-1">
                  {filteredFindings.length === 0 ? (
                    <div className="p-4 text-center text-xs flex flex-col items-center gap-1.5" style={{ color: "var(--muted)" }}>
                      <CheckCircle2 className="w-4 h-4" style={{ color: "var(--success)" }} />
                      No findings for this selection.
                    </div>
                  ) : (
                    filteredFindings.map((f) => {
                      const sevStyle = SEVERITY_STYLE[f.severity];
                      const active = selectedFinding?.id === f.id;
                      return (
                        <div
                          key={f.id}
                          onClick={() => setSelectedFinding(f)}
                          className="p-2.5 rounded-[4px] border cursor-pointer transition text-xs"
                          style={{
                            backgroundColor: active ? "var(--surface-elevated)" : "var(--bg-base)",
                            borderColor: active ? "var(--accent)" : "var(--border)",
                          }}
                        >
                          <div className="flex items-start justify-between gap-2">
                            <span className="font-medium">{f.title}</span>
                            <span
                              className="text-[10px] uppercase px-1.5 py-0.5 rounded-[4px] border shrink-0 font-semibold"
                              style={{
                                color: sevStyle.color,
                                backgroundColor: sevStyle.bg,
                                borderColor: sevStyle.border,
                              }}
                            >
                              {f.severity}
                            </span>
                          </div>
                          <p className="mt-1" style={{ color: "var(--muted)" }}>{f.evidence}</p>
                          <div className="mt-2 flex items-center justify-between">
                            <span className="text-[10px]" style={{ color: "var(--muted)" }}>{f.ruleId}</span>
                            <button
                              onClick={(e) => {
                                e.stopPropagation();
                                void handleGenerateFix(f, framework);
                              }}
                              className="inline-flex items-center gap-1 text-[11px] px-2.5 py-1 rounded-[4px] font-medium text-white transition"
                              style={{ backgroundColor: "var(--ai)" }}
                            >
                              <Sparkles className="w-3 h-3" />
                              Generate Fix
                            </button>
                          </div>
                        </div>
                      );
                    })
                  )}
                </div>
              </div>

              <div
                className="border rounded-[4px] p-4 space-y-2.5"
                style={{ backgroundColor: "var(--surface)", borderColor: "var(--border)" }}
              >
                <div className="flex items-center justify-between gap-2">
                  <h2 className="text-sm font-semibold flex items-center gap-2">
                    <Sparkles className="w-4 h-4" style={{ color: "var(--ai)" }} />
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
                      className="border rounded-[4px] px-2 py-1 text-xs"
                      style={{
                        backgroundColor: "var(--bg-base)",
                        borderColor: "var(--border)",
                        color: "var(--fg)",
                      }}
                    >
                      <option value="nextjs">Next.js</option>
                      <option value="express">Express</option>
                      <option value="nginx">Nginx</option>
                    </select>
                    {remediation && (
                      <button
                        onClick={() => void copyPatchCode()}
                        className="p-1.5 rounded-[4px] border"
                        style={{
                          backgroundColor: "var(--bg-base)",
                          borderColor: "var(--border)",
                          color: "var(--fg)",
                        }}
                        title="Copy patch"
                      >
                        {copiedPatch ? <Check className="w-3.5 h-3.5" style={{ color: "var(--success)" }} /> : <Copy className="w-3.5 h-3.5" />}
                      </button>
                    )}
                  </div>
                </div>

                {remediating ? (
                  <p className="text-xs" style={{ color: "var(--muted)" }}>Generating patch...</p>
                ) : remediation ? (
                  <div className="space-y-2 text-xs">
                    <div style={{ color: "var(--muted)" }}>
                      Source: <span className="font-medium" style={{ color: "var(--fg)" }}>{remediation.mode}</span> ({remediation.model})
                    </div>
                    <p className="leading-relaxed">{remediation.explanation}</p>
                    <pre
                      className="p-2.5 rounded-[4px] border overflow-x-auto text-[11px] font-mono"
                      style={{
                        backgroundColor: "var(--bg-base)",
                        borderColor: "var(--border)",
                        color: "var(--success)",
                      }}
                    >
                      {remediation.codePatch}
                    </pre>
                  </div>
                ) : (
                  <p className="text-xs" style={{ color: "var(--muted)" }}>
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
