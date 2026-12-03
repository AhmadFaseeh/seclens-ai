import { describe, expect, it } from "vitest";
import { parseCurlCommand } from "../src/lib/curl-parser";
import { assertSafeProbeUrl, isPrivateOrReservedIp } from "../src/lib/live-probe";
import { parseHarJson } from "../src/lib/har-parser";
import { diffScanReports } from "../src/lib/scan-diff";
import { analyzeTransactions } from "../src/lib/security-rules";
import { TEST_HAR_FIXTURE } from "./fixtures/har-fixture";

describe("cURL parser, SSRF guard, and scan diffing", () => {
  it("parses multiline cURL commands with headers and JSON body", () => {
    const cmd = `curl 'https://api.example.com/v1/orders' \\
      -X POST \\
      -H 'Origin: https://app.example.com' \\
      -H 'Authorization: Bearer tok_123' \\
      --data-raw '{"item":"sku-1"}'`;

    const parsed = parseCurlCommand(cmd);
    expect(parsed.method).toBe("POST");
    expect(parsed.url).toBe("https://api.example.com/v1/orders");
    expect(parsed.headers).toHaveLength(2);
    expect(parsed.body).toBe('{"item":"sku-1"}');
  });

  it("blocks localhost, metadata IPs, and private ranges in live probe SSRF guard", async () => {
    expect(isPrivateOrReservedIp("127.0.0.1")).toBe(true);
    expect(isPrivateOrReservedIp("169.254.169.254")).toBe(true);
    expect(isPrivateOrReservedIp("10.12.0.5")).toBe(true);
    expect(isPrivateOrReservedIp("192.168.1.10")).toBe(true);
    expect(isPrivateOrReservedIp("93.184.216.34")).toBe(false);

    await expect(assertSafeProbeUrl("http://localhost:3000/api")).rejects.toThrow();
    await expect(assertSafeProbeUrl("http://169.254.169.254/latest/meta-data")).rejects.toThrow();
  });

  it("computes resolved, new, and persisting findings across two scan reports", () => {
    const baseReport = analyzeTransactions(parseHarJson(TEST_HAR_FIXTURE), "before-fix.har");
    const targetReport = analyzeTransactions(
      parseHarJson({
        log: {
          entries: [
            {
              request: { method: "GET", url: "https://secure.example-shop.test/api/health", headers: [] },
              response: {
                status: 200,
                headers: [
                  { name: "Content-Type", value: "application/json" },
                  { name: "Strict-Transport-Security", value: "max-age=31536000" },
                  { name: "X-Content-Type-Options", value: "nosniff" },
                ],
                content: { mimeType: "application/json", text: '{"status":"healthy"}' },
              },
            },
          ],
        },
      }),
      "after-fix.har"
    );

    const diff = diffScanReports(baseReport, targetReport);
    expect(diff.scoreDelta).toBeGreaterThan(0);
    expect(diff.resolvedFindings.length).toBe(baseReport.findings.length);
    expect(diff.newFindings).toHaveLength(0);
    expect(diff.persistingFindings).toHaveLength(0);
  });
});
