import { NextResponse } from "next/server";
import { z } from "zod";
import { curlToTransaction } from "@/lib/curl-parser";
import { parseHarJson, parseRawTransaction } from "@/lib/har-parser";
import { probeLiveEndpoint } from "@/lib/live-probe";
import { checkRateLimit, getClientIp } from "@/lib/rate-limit";
import { analyzeTransactions } from "@/lib/security-rules";
import { saveScanReport } from "@/lib/storage";

const AnalyzeRequestSchema = z.discriminatedUnion("mode", [
  z.object({
    mode: z.literal("har"),
    sourceName: z.string().min(1).max(120).default("uploaded.har"),
    payload: z.unknown(),
  }),
  z.object({
    mode: z.literal("raw"),
    sourceName: z.string().min(1).max(120).default("manual-snippet"),
    payload: z.unknown(),
  }),
  z.object({
    mode: z.literal("curl"),
    sourceName: z.string().min(1).max(120).default("curl-import"),
    payload: z.object({
      curl: z.string().min(5).max(32_000),
      probeLive: z.boolean().optional().default(false),
    }),
  }),
  z.object({
    mode: z.literal("live"),
    sourceName: z.string().min(1).max(120).default("live-probe"),
    payload: z.object({
      url: z.string().url(),
      method: z.string().min(1).max(12).default("GET"),
      requestHeaders: z
        .array(z.object({ name: z.string(), value: z.string() }))
        .optional()
        .default([]),
      requestBody: z.string().optional(),
    }),
  }),
]);

export async function POST(request: Request) {
  const rl = checkRateLimit(`analyze:${getClientIp(request)}`, 30);
  if (!rl.allowed) {
    return NextResponse.json(
      { error: "Rate limit exceeded. Try again shortly." },
      { status: 429, headers: { "Retry-After": String(rl.retryAfterSeconds) } }
    );
  }
  try {
    const body = await request.json();
    const parsedReq = AnalyzeRequestSchema.safeParse(body);
    if (!parsedReq.success) {
      return NextResponse.json(
        { error: "Invalid request payload", details: parsedReq.error.flatten() },
        { status: 400 }
      );
    }

    let transactions;
    if (parsedReq.data.mode === "har") {
      transactions = parseHarJson(parsedReq.data.payload);
    } else if (parsedReq.data.mode === "raw") {
      transactions = parseRawTransaction(parsedReq.data.payload);
    } else if (parsedReq.data.mode === "curl") {
      const tx = curlToTransaction(parsedReq.data.payload.curl);
      transactions = parsedReq.data.payload.probeLive
        ? [await probeLiveEndpoint(tx.url, tx.method, tx.requestHeaders, tx.requestBody)]
        : [tx];
    } else {
      const { url, method, requestHeaders, requestBody } = parsedReq.data.payload;
      transactions = [await probeLiveEndpoint(url, method, requestHeaders, requestBody)];
    }

    const report = analyzeTransactions(transactions, parsedReq.data.sourceName);
    saveScanReport(report);

    return NextResponse.json(report, { status: 200 });
  } catch (err) {
    if (err instanceof z.ZodError) {
      return NextResponse.json(
        { error: "Malformed HAR or transaction schema", details: err.flatten() },
        { status: 400 }
      );
    }
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Failed to analyze traffic" },
      { status: 400 }
    );
  }
}
