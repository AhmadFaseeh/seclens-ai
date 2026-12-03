import { lookup } from "node:dns/promises";
import net from "node:net";
import type { NameValuePair, NormalizedTransaction } from "./types";

const MAX_LIVE_BODY_CHARS = 32_768;
const PROBE_TIMEOUT_MS = 8_000;

export function isPrivateOrReservedIp(ip: string): boolean {
  const lower = ip.toLowerCase();
  if (net.isIPv4(lower)) {
    const parts = lower.split(".").map(Number);
    if (parts.length !== 4) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    return false;
  }

  if (net.isIPv6(lower)) {
    if (lower === "::1" || lower === "::") return true;
    if (lower.startsWith("fe80:") || lower.startsWith("fc") || lower.startsWith("fd")) return true;
    if (lower.startsWith("::ffff:")) {
      return isPrivateOrReservedIp(lower.slice(7));
    }
    return false;
  }

  return true;
}

export async function assertSafeProbeUrl(rawUrl: string): Promise<URL> {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("Only http:// and https:// URLs are supported.");
  }

  const host = parsed.hostname.toLowerCase();
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".internal")) {
    throw new Error("Refusing to probe localhost or internal hostnames.");
  }

  if (net.isIP(host)) {
    if (isPrivateOrReservedIp(host)) {
      throw new Error("Refusing to probe private or reserved IP ranges.");
    }
    return parsed;
  }

  const resolved = await lookup(host, { all: true });
  if (resolved.length === 0) {
    throw new Error("Could not resolve target hostname.");
  }
  for (const record of resolved) {
    if (isPrivateOrReservedIp(record.address)) {
      throw new Error("Target resolves to a private or reserved IP address.");
    }
  }
  return parsed;
}

export async function probeLiveEndpoint(
  rawUrl: string,
  method = "GET",
  requestHeaders: NameValuePair[] = [],
  requestBody?: string
): Promise<NormalizedTransaction> {
  const safeUrl = await assertSafeProbeUrl(rawUrl);
  const startedAt = performance.now();

  const headerInit = new Headers();
  for (const h of requestHeaders) {
    if (h.name.trim()) headerInit.set(h.name.trim(), h.value);
  }
  if (!headerInit.has("User-Agent")) {
    headerInit.set("User-Agent", "SecLens-AI-Probe/1.0");
  }

  const res = await fetch(safeUrl.toString(), {
    method: method.toUpperCase(),
    headers: headerInit,
    body: method.toUpperCase() === "GET" || method.toUpperCase() === "HEAD" ? undefined : requestBody,
    redirect: "manual",
    signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
  });

  const durationMs = Math.round(performance.now() - startedAt);
  const responseHeaders: NameValuePair[] = [];
  res.headers.forEach((value, name) => {
    responseHeaders.push({ name, value });
  });

  const rawText = await res.text();
  const responseBody =
    rawText.length > MAX_LIVE_BODY_CHARS ? rawText.slice(0, MAX_LIVE_BODY_CHARS) : rawText;

  return {
    id: "tx-1",
    method: method.toUpperCase(),
    url: safeUrl.toString(),
    origin: safeUrl.origin,
    path: `${safeUrl.pathname}${safeUrl.search}`,
    status: res.status,
    mimeType: res.headers.get("content-type") ?? "unknown",
    durationMs,
    requestHeaders,
    responseHeaders,
    requestBody,
    responseBody,
    decodedJwts: [],
  };
}
