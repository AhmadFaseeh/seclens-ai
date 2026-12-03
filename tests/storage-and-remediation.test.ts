import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { generateRemediation } from "../src/lib/ai-remediation";
import { parseHarJson } from "../src/lib/har-parser";
import { analyzeTransactions } from "../src/lib/security-rules";
import { getScanReport, listRecentScans, saveScanReport } from "../src/lib/storage";
import { TEST_HAR_FIXTURE } from "./fixtures/har-fixture";

describe("storage and deterministic remediation", () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    delete process.env.SECLENS_DB_PATH;
    for (const dir of tempDirs.splice(0)) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("persists and reloads scan reports in node:sqlite", () => {
    const dir = mkdtempSync(path.join(tmpdir(), "seclens-test-"));
    tempDirs.push(dir);
    process.env.SECLENS_DB_PATH = path.join(dir, "test.db");

    const report = analyzeTransactions(parseHarJson(TEST_HAR_FIXTURE), "unit-test.har");
    saveScanReport(report);

    const list = listRecentScans();
    expect(list).toHaveLength(1);
    expect(list[0].scanId).toBe(report.scanId);

    const loaded = getScanReport(report.scanId);
    expect(loaded?.findings.length).toBe(report.findings.length);
  });

  it("falls back cleanly to deterministic framework remediation without GEMINI_API_KEY", async () => {
    const prevKey = process.env.GEMINI_API_KEY;
    delete process.env.GEMINI_API_KEY;

    const report = analyzeTransactions(parseHarJson(TEST_HAR_FIXTURE), "capture.har");
    const corsFinding = report.findings.find((f) => f.category === "cors")!;
    const result = await generateRemediation(corsFinding, "express");

    expect(result.mode).toBe("deterministic");
    expect(result.codePatch).toContain("ALLOWLIST");

    if (prevKey) process.env.GEMINI_API_KEY = prevKey;
  });

  it("uses Hugging Face Inference Router when HF_TOKEN and AI_PROVIDER=huggingface are configured", async () => {
    const prevToken = process.env.HF_TOKEN;
    const prevProvider = process.env.AI_PROVIDER;
    const prevFetch = globalThis.fetch;

    process.env.HF_TOKEN = "hf_test_token";
    process.env.AI_PROVIDER = "huggingface";
    globalThis.fetch = (async () =>
      new Response(
        JSON.stringify({
          choices: [
            {
              message: {
                content: JSON.stringify({
                  explanation: "Restrict CORS origin to trusted domain.",
                  codePatch: "app.use(cors({ origin: 'https://app.example.com' }));",
                  verificationSteps: ["Check ACAO response header."],
                }),
              },
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )) as typeof fetch;

    try {
      const report = analyzeTransactions(parseHarJson(TEST_HAR_FIXTURE), "hf-test.har");
      const corsFinding = report.findings.find((f) => f.category === "cors")!;
      const result = await generateRemediation(corsFinding, "express");

      expect(result.mode).toBe("huggingface");
      expect(result.codePatch).toContain("https://app.example.com");
    } finally {
      globalThis.fetch = prevFetch;
      if (prevToken === undefined) delete process.env.HF_TOKEN;
      else process.env.HF_TOKEN = prevToken;
      if (prevProvider === undefined) delete process.env.AI_PROVIDER;
      else process.env.AI_PROVIDER = prevProvider;
    }
  });
});
