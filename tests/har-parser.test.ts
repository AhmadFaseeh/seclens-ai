import { describe, expect, it } from "vitest";
import { parseHarJson, parseRawTransaction, redactHeadersForAi, redactSensitiveText } from "../src/lib/har-parser";

describe("har-parser", () => {
  it("parses valid HAR entries into normalized transactions", () => {
    const txs = parseHarJson({
      log: {
        version: "1.2",
        entries: [
          {
            time: 42.6,
            request: {
              method: "post",
              url: "https://api.example.com/v1/login?ref=home",
              headers: [{ name: "Origin", value: "https://app.example.com" }],
            },
            response: {
              status: 200,
              headers: [{ name: "Content-Type", value: "application/json" }],
              content: { mimeType: "application/json", text: '{"ok":true}' },
            },
          },
        ],
      },
    });

    expect(txs).toHaveLength(1);
    expect(txs[0].method).toBe("POST");
    expect(txs[0].origin).toBe("https://api.example.com");
    expect(txs[0].path).toBe("/v1/login?ref=home");
    expect(txs[0].durationMs).toBe(43);
  });

  it("rejects malformed HAR objects", () => {
    expect(() => parseHarJson({ log: { entries: [] } })).toThrow();
    expect(() => parseRawTransaction({ url: "not-a-url" })).toThrow();
  });

  it("redacts sensitive headers and tokens before LLM prompts", () => {
    const redacted = redactHeadersForAi([
      { name: "Authorization", value: "Bearer secret_abc_123" },
      { name: "X-Custom", value: "https://x.test?token=mysecret&ok=1" },
    ]);

    expect(redacted[0].value).toBe("[REDACTED]");
    expect(redacted[1].value).toBe("https://x.test?token=[REDACTED]&ok=1");
    expect(redactSensitiveText("key AIzaSyDummyKeyValue1234567890abcdef")).toContain(
      "[REDACTED_GOOGLE_KEY]"
    );
  });
});
