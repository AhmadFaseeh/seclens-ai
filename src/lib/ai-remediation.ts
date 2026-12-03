import { GoogleGenAI } from "@google/genai";
import { redactSensitiveText } from "./har-parser";
import type { RemediationFramework, RemediationResult, SecurityFinding } from "./types";

const DEFAULT_MODEL = process.env.GEMINI_MODEL || "gemini-flash-lite-latest";
const MODEL_CANDIDATES = [
  ...new Set([DEFAULT_MODEL, "gemini-flash-lite-latest", "gemini-3.5-flash", "gemini-flash-latest"]),
];
const DEFAULT_HF_MODEL = process.env.HF_MODEL || "meta-llama/Llama-3.1-8B-Instruct";

function buildDeterministicRemediation(
  finding: SecurityFinding,
  framework: RemediationFramework
): RemediationResult {
  const patches: Record<string, Record<RemediationFramework, string>> = {
    headers: {
      nextjs: `// next.config.ts
const securityHeaders = [
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Strict-Transport-Security", value: "max-age=31536000; includeSubDomains" },
  { key: "Content-Security-Policy", value: "default-src 'self'; frame-ancestors 'none'; object-src 'none';" },
];

export default {
  poweredByHeader: false,
  async headers() {
    return [{ source: "/(.*)", headers: securityHeaders }];
  },
};`,
      express: `// middleware/securityHeaders.ts
import helmet from "helmet";

app.disable("x-powered-by");
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      frameAncestors: ["'none'"],
      objectSrc: ["'none'"],
    },
  },
  hsts: { maxAge: 31536000, includeSubDomains: true },
}));`,
      nginx: `# server block
server_tokens off;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "DENY" always;
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header Content-Security-Policy "default-src 'self'; frame-ancestors 'none';" always;`,
    },
    cors: {
      nextjs: `// src/lib/cors.ts
const ALLOWED_ORIGINS = new Set(["https://app.example.com"]);

export function applyCorsHeaders(origin: string | null, headers: Headers) {
  if (origin && ALLOWED_ORIGINS.has(origin)) {
    headers.set("Access-Control-Allow-Origin", origin);
    headers.set("Access-Control-Allow-Credentials", "true");
    headers.set("Vary", "Origin");
  }
}`,
      express: `// middleware/cors.ts
import cors from "cors";

const ALLOWLIST = new Set(["https://app.example.com"]);

app.use(cors({
  origin(origin, callback) {
    if (!origin || ALLOWLIST.has(origin)) return callback(null, true);
    return callback(new Error("Origin not allowed"));
  },
  credentials: true,
}));`,
      nginx: `# Explicit origin allowlist map
map $http_origin $cors_origin {
  default "";
  "https://app.example.com" $http_origin;
}
add_header Access-Control-Allow-Origin $cors_origin always;
add_header Vary "Origin" always;`,
    },
    cookies: {
      nextjs: `// Route handler cookie hardening
response.cookies.set("session", token, {
  httpOnly: true,
  secure: process.env.NODE_ENV === "production",
  sameSite: "lax",
  path: "/",
  maxAge: 60 * 30,
});`,
      express: `// Express session cookie hardening
res.cookie("session", token, {
  httpOnly: true,
  secure: process.env.NODE_ENV === "production",
  sameSite: "lax",
  maxAge: 30 * 60 * 1000,
});`,
      nginx: `# Enforce flags via proxy_cookie_flags (Nginx 1.19.3+)
proxy_cookie_flags ~ secure httponly samesite=lax;`,
    },
    jwt: {
      nextjs: `// Explicit algorithm pinning + required exp check
import { jwtVerify } from "jose";

const { payload } = await jwtVerify(token, publicKey, {
  algorithms: ["RS256"],
  issuer: "https://auth.example.com",
});`,
      express: `// jsonwebtoken explicit algorithm pinning
import jwt from "jsonwebtoken";

const payload = jwt.verify(token, publicKey, {
  algorithms: ["RS256"],
  complete: false,
});`,
      nginx: `# Reject unsigned tokens at gateway or delegate strict validation to backend
proxy_set_header Authorization $http_authorization;`,
    },
    secrets: {
      nextjs: `// Move third-party credentials to server-only Route Handlers
// Never pass tokens in URL query strings or NEXT_PUBLIC_* variables
export async function GET() {
  const apiKey = process.env.SERVICE_API_KEY;
  if (!apiKey) return Response.json({ error: "Misconfigured" }, { status: 500 });
  return Response.json({ ok: true });
}`,
      express: `// Read tokens from Authorization header, never req.query
const authHeader = req.get("authorization");
if (!authHeader?.startsWith("Bearer ")) {
  return res.status(401).json({ error: "Unauthorized" });
}`,
      nginx: `# Strip sensitive query keys from logs or reject token query parameters
if ($args ~* "(^|&)(token|api_key|secret)=") {
  return 400;
}`,
    },
    transport: {
      nextjs: `// middleware.ts: enforce HTTPS in production
if (process.env.NODE_ENV === "production" && req.headers.get("x-forwarded-proto") === "http") {
  const httpsUrl = new URL(req.url);
  httpsUrl.protocol = "https:";
  return NextResponse.redirect(httpsUrl, 301);
}`,
      express: `// Redirect plaintext HTTP behind reverse proxy
app.set("trust proxy", 1);
app.use((req, res, next) => {
  if (process.env.NODE_ENV === "production" && !req.secure) {
    return res.redirect(301, \`https://\${req.headers.host}\${req.originalUrl}\`);
  }
  next();
});`,
      nginx: `server {
  listen 80;
  return 301 https://$host$request_uri;
}`,
    },
  };

  const categoryPatches = patches[finding.category] ?? patches.headers;
  return {
    mode: "deterministic",
    model: "built-in-template",
    framework,
    explanation: `${finding.remediationSummary} (${finding.impact})`,
    codePatch: categoryPatches[framework],
    verificationSteps: [
      `Replay a request against ${finding.endpoint} and inspect response headers/cookies.`,
      "Re-export a fresh HAR capture and re-run SecLens AI to confirm this rule clears.",
    ],
  };
}

function parseRemediationJson(
  text: string,
  mode: "gemini" | "huggingface",
  model: string,
  framework: RemediationFramework
): RemediationResult | null {
  try {
    const cleaned = text.replace(/^```json\s*/i, "").replace(/```$/i, "").trim();
    const parsed = JSON.parse(cleaned) as {
      explanation?: string;
      codePatch?: string;
      verificationSteps?: string[];
    };
    if (!parsed.explanation || !parsed.codePatch) return null;
    return {
      mode,
      model,
      framework,
      explanation: parsed.explanation,
      codePatch: parsed.codePatch,
      verificationSteps:
        Array.isArray(parsed.verificationSteps) && parsed.verificationSteps.length > 0
          ? parsed.verificationSteps
          : ["Re-run SecLens AI on a new capture to confirm the finding is resolved."],
    };
  } catch {
    return null;
  }
}

async function tryHuggingFaceRemediation(
  prompt: string,
  framework: RemediationFramework
): Promise<RemediationResult | null> {
  const hfToken = process.env.HF_TOKEN?.trim();
  if (!hfToken) return null;

  try {
    const res = await fetch("https://router.huggingface.co/v1/chat/completions", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${hfToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        model: DEFAULT_HF_MODEL,
        messages: [{ role: "user", content: prompt }],
        max_tokens: 700,
        temperature: 0.2,
      }),
      signal: AbortSignal.timeout(15_000),
    });
    if (!res.ok) return null;
    const data = (await res.json()) as {
      choices?: Array<{ message?: { content?: string } }>;
    };
    const content = data.choices?.[0]?.message?.content?.trim();
    if (!content) return null;
    return parseRemediationJson(content, "huggingface", DEFAULT_HF_MODEL, framework);
  } catch {
    return null;
  }
}

export async function generateRemediation(
  finding: SecurityFinding,
  framework: RemediationFramework
): Promise<RemediationResult> {
  const prompt = [
    "You are an application security engineer. Return strict JSON with keys: explanation (string), codePatch (string), verificationSteps (string[]).",
    `Target Framework: ${framework}`,
    `Rule: ${finding.ruleId} - ${finding.title}`,
    `Category: ${finding.category}`,
    `Endpoint: ${redactSensitiveText(finding.endpoint)}`,
    `Evidence: ${redactSensitiveText(finding.evidence)}`,
    `Required goal: ${finding.remediationSummary}`,
    "Keep codePatch concise, copy-pasteable, and secure by default.",
  ].join("\n");

  const preferHf = process.env.AI_PROVIDER?.toLowerCase() === "huggingface";
  if (preferHf) {
    const hfResult = await tryHuggingFaceRemediation(prompt, framework);
    if (hfResult) return hfResult;
  }

  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (apiKey) {
    const ai = new GoogleGenAI({ apiKey });
    for (const candidateModel of MODEL_CANDIDATES) {
      try {
        const response = await ai.models.generateContent({
          model: candidateModel,
          contents: prompt,
          config: { responseMimeType: "application/json" },
        });
        const text = response.text?.trim();
        if (text) {
          const parsed = parseRemediationJson(text, "gemini", candidateModel, framework);
          if (parsed) return parsed;
        }
      } catch {
        // try next Gemini model or Hugging Face fallback
      }
    }
  }

  if (!preferHf) {
    const hfResult = await tryHuggingFaceRemediation(prompt, framework);
    if (hfResult) return hfResult;
  }

  return buildDeterministicRemediation(finding, framework);
}
