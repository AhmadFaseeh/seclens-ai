import { z } from "zod";
import type { NameValuePair, NormalizedTransaction } from "./types";

const MAX_HAR_ENTRIES = 500;
const MAX_BODY_CHARS = 32_768;

const NameValueSchema = z.object({
  name: z.string(),
  value: z.string().optional().default(""),
});

const HarEntrySchema = z.object({
  time: z.number().optional().default(0),
  request: z.object({
    method: z.string().min(1),
    url: z.string().url(),
    headers: z.array(NameValueSchema).optional().default([]),
    postData: z
      .object({
        text: z.string().optional(),
      })
      .optional(),
  }),
  response: z.object({
    status: z.number().int().min(0).max(599).optional().default(0),
    headers: z.array(NameValueSchema).optional().default([]),
    content: z
      .object({
        mimeType: z.string().optional().default("unknown"),
        text: z.string().optional(),
      })
      .optional()
      .default({ mimeType: "unknown" }),
  }),
});

const HarRootSchema = z.object({
  log: z.object({
    version: z.string().optional(),
    entries: z.array(HarEntrySchema).min(1).max(MAX_HAR_ENTRIES),
  }),
});

function truncateBody(text: string | undefined): string | undefined {
  if (!text) return undefined;
  return text.length > MAX_BODY_CHARS ? text.slice(0, MAX_BODY_CHARS) : text;
}

function normalizeHeaders(headers: Array<{ name: string; value: string }>): NameValuePair[] {
  return headers.map((h) => ({ name: h.name.trim(), value: h.value }));
}

export function parseHarJson(rawInput: unknown): NormalizedTransaction[] {
  const parsed = HarRootSchema.parse(rawInput);

  return parsed.log.entries.map((entry, idx) => {
    const parsedUrl = new URL(entry.request.url);
    return {
      id: `tx-${idx + 1}`,
      method: entry.request.method.toUpperCase(),
      url: entry.request.url,
      origin: parsedUrl.origin,
      path: `${parsedUrl.pathname}${parsedUrl.search}`,
      status: entry.response.status,
      mimeType: entry.response.content?.mimeType ?? "unknown",
      durationMs: Math.round(entry.time ?? 0),
      requestHeaders: normalizeHeaders(entry.request.headers),
      responseHeaders: normalizeHeaders(entry.response.headers),
      requestBody: truncateBody(entry.request.postData?.text),
      responseBody: truncateBody(entry.response.content?.text),
      decodedJwts: [],
    };
  });
}

const RawSnippetSchema = z.object({
  method: z.string().min(1).default("GET"),
  url: z.string().url(),
  status: z.number().int().min(100).max(599).default(200),
  requestHeaders: z.array(NameValueSchema).optional().default([]),
  responseHeaders: z.array(NameValueSchema).optional().default([]),
  requestBody: z.string().optional(),
  responseBody: z.string().optional(),
});

export function parseRawTransaction(input: unknown): NormalizedTransaction[] {
  const tx = RawSnippetSchema.parse(input);
  const parsedUrl = new URL(tx.url);
  return [
    {
      id: "tx-1",
      method: tx.method.toUpperCase(),
      url: tx.url,
      origin: parsedUrl.origin,
      path: `${parsedUrl.pathname}${parsedUrl.search}`,
      status: tx.status,
      mimeType:
        tx.responseHeaders.find((h) => h.name.toLowerCase() === "content-type")?.value ??
        "application/json",
      durationMs: 0,
      requestHeaders: normalizeHeaders(tx.requestHeaders),
      responseHeaders: normalizeHeaders(tx.responseHeaders),
      requestBody: truncateBody(tx.requestBody),
      responseBody: truncateBody(tx.responseBody),
      decodedJwts: [],
    },
  ];
}

const SENSITIVE_HEADER_NAMES = new Set([
  "authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
  "x-auth-token",
  "proxy-authorization",
]);

/** Masks sensitive header and token strings before sending summary context to an external LLM. */
export function redactSensitiveText(value: string): string {
  return value
    .replace(/(Bearer\s+)[A-Za-z0-9\-._~+/]+=*/gi, "$1[REDACTED_TOKEN]")
    .replace(/(AIza[0-9A-Za-z\-_]{20,})/g, "[REDACTED_GOOGLE_KEY]")
    .replace(/(sk-[A-Za-z0-9]{16,})/g, "[REDACTED_API_KEY]")
    .replace(/(ghp_[A-Za-z0-9]{20,})/g, "[REDACTED_GH_TOKEN]")
    .replace(/([?&](?:token|key|secret|api_key|access_token)=)([^&\s]+)/gi, "$1[REDACTED]");
}

export function redactHeadersForAi(headers: NameValuePair[]): NameValuePair[] {
  return headers.map((h) =>
    SENSITIVE_HEADER_NAMES.has(h.name.toLowerCase())
      ? { name: h.name, value: "[REDACTED]" }
      : { name: h.name, value: redactSensitiveText(h.value) }
  );
}
