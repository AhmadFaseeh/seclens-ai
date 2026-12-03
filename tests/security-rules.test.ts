import { describe, expect, it } from "vitest";
import { parseHarJson } from "../src/lib/har-parser";
import { analyzeTransactions } from "../src/lib/security-rules";
import { TEST_HAR_FIXTURE } from "./fixtures/har-fixture";

describe("security-rules", () => {
  it("flags CORS wildcard+credentials, unsigned JWT, cookie gaps, and exposed secrets on HAR capture", () => {
    const txs = parseHarJson(TEST_HAR_FIXTURE);
    const report = analyzeTransactions(txs, "capture.har");

    const ruleIds = new Set(report.findings.map((f) => f.ruleId));
    expect(ruleIds.has("CORS-001")).toBe(true);
    expect(ruleIds.has("JWT-001")).toBe(true);
    expect(ruleIds.has("JWT-002")).toBe(true);
    expect(ruleIds.has("JWT-003")).toBe(true);
    expect(ruleIds.has("CK-001")).toBe(true);
    expect(ruleIds.has("CK-002")).toBe(true);
    expect(ruleIds.has("SEC-003")).toBe(true);
    expect(ruleIds.has("SEC-006")).toBe(true);
    expect(ruleIds.has("HDR-003")).toBe(true);

    expect(report.summary.totalRequests).toBe(3);
    expect(report.summary.securityScore).toBeLessThan(80);
    expect(report.transactions[0].decodedJwts).toHaveLength(1);
  });

  it("scores hardened HTTPS JSON endpoints cleanly", () => {
    const txs = parseHarJson({
      log: {
        entries: [
          {
            request: { method: "GET", url: "https://hardened.test/api/status", headers: [] },
            response: {
              status: 200,
              headers: [
                { name: "Content-Type", value: "application/json" },
                { name: "Strict-Transport-Security", value: "max-age=31536000" },
                { name: "X-Content-Type-Options", value: "nosniff" },
              ],
              content: { mimeType: "application/json", text: '{"ok":true}' },
            },
          },
        ],
      },
    });

    const report = analyzeTransactions(txs, "clean.har");
    expect(report.findings).toHaveLength(0);
    expect(report.summary.securityScore).toBe(100);
  });
});
