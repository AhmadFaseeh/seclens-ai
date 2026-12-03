import type { NameValuePair, NormalizedTransaction } from "./types";

function tokenizeShellArgs(input: string): string[] {
  const normalized = input.replace(/\\\r?\n/g, " ").trim();
  const tokens: string[] = [];
  let current = "";
  let quote: "'" | '"' | null = null;

  for (let i = 0; i < normalized.length; i += 1) {
    const ch = normalized[i];
    if (quote) {
      if (ch === "\\" && quote === '"' && i + 1 < normalized.length) {
        current += normalized[i + 1];
        i += 1;
      } else if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }

    if (ch === "'" || ch === '"') {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = "";
      }
    } else {
      current += ch;
    }
  }
  if (current.length > 0) tokens.push(current);
  return tokens;
}

export function parseCurlCommand(curlText: string): {
  method: string;
  url: string;
  headers: NameValuePair[];
  body?: string;
} {
  const tokens = tokenizeShellArgs(curlText);
  if (tokens.length === 0 || tokens[0].toLowerCase() !== "curl") {
    throw new Error("Input must start with a 'curl' command.");
  }

  let method = "";
  let url = "";
  const headers: NameValuePair[] = [];
  let body: string | undefined;

  for (let i = 1; i < tokens.length; i += 1) {
    const tok = tokens[i];
    if ((tok === "-X" || tok === "--request") && i + 1 < tokens.length) {
      method = tokens[++i].toUpperCase();
    } else if ((tok === "-H" || tok === "--header") && i + 1 < tokens.length) {
      const rawHeader = tokens[++i];
      const colonIdx = rawHeader.indexOf(":");
      if (colonIdx > 0) {
        headers.push({
          name: rawHeader.slice(0, colonIdx).trim(),
          value: rawHeader.slice(colonIdx + 1).trim(),
        });
      }
    } else if (
      (tok === "-d" || tok === "--data" || tok === "--data-raw" || tok === "--data-binary") &&
      i + 1 < tokens.length
    ) {
      body = tokens[++i];
    } else if (tok === "--url" && i + 1 < tokens.length) {
      url = tokens[++i];
    } else if (!tok.startsWith("-") && /^https?:\/\//i.test(tok)) {
      url = tok;
    }
  }

  if (!url) {
    throw new Error("No valid http:// or https:// URL found in cURL command.");
  }

  const parsedUrl = new URL(url);
  if (!method) {
    method = body ? "POST" : "GET";
  }

  return { method, url: parsedUrl.toString(), headers, body };
}

export function curlToTransaction(
  curlText: string,
  responseHeaders: NameValuePair[] = [],
  status = 200,
  responseBody?: string
): NormalizedTransaction {
  const parsed = parseCurlCommand(curlText);
  const urlObj = new URL(parsed.url);
  return {
    id: "tx-1",
    method: parsed.method,
    url: parsed.url,
    origin: urlObj.origin,
    path: `${urlObj.pathname}${urlObj.search}`,
    status,
    mimeType:
      responseHeaders.find((h) => h.name.toLowerCase() === "content-type")?.value ??
      "application/json",
    durationMs: 0,
    requestHeaders: parsed.headers,
    responseHeaders,
    requestBody: parsed.body,
    responseBody,
    decodedJwts: [],
  };
}
