# SecLens AI — Web HTTP/API Traffic & HAR Security Analyzer

**Live Demo:** https://seclens-ai.vercel.app/ · **Repository:** https://github.com/AhmadFaseeh/seclens-ai

SecLens AI is a full-stack HTTP/API security workbench combining **deterministic OWASP passive rules** with **AI-assisted remediation patches** (Gemini API + optional Hugging Face Inference Router) and a multi-theme CSS token UI (`Cyber Emerald`, `Arc Violet`, `Cobalt Studio`).

## Features

- **Multi-Source Traffic Acquisition:**
  - **Upload `.har` Captures:** Zod-validated HAR 1.2 parser handling multi-request browser exports.
  - **Import cURL:** Parses single/multiline `Copy as cURL` commands with optional live header probing.
  - **SSRF-Protected Live URL Probe:** Resolves hostnames and blocks localhost, `.internal`, metadata (`169.254.0.0/16`), and private RFC1918 IP ranges before probing public endpoints.
  - **Raw HTTP Snippet Mode:** Paste custom URLs and response headers for quick passive checks.
- **Deterministic OWASP Passive Rule Engine (`src/lib/security-rules/`):**
  - `headers.ts`: Plaintext HTTP transport, CSP (`unsafe-inline` / `unsafe-eval`), HSTS, `X-Content-Type-Options`, Clickjacking, and `X-Powered-By` fingerprinting.
  - `cors.ts`: Wildcard `*` + `Allow-Credentials: true`, `null` origin trust, cross-origin reflection, and missing `Vary: Origin`.
  - `cookies.ts`: Missing `HttpOnly`, `Secure`, `SameSite`, and `SameSite=None` without `Secure`.
  - `jwt.ts`: Base64URL JWT header/payload decoder flagging `alg=none`, missing `exp`, and sensitive claims.
  - `secrets.ts`: Sensitive query parameters and leaked credential prefixes in payloads.
- **3-Pane DevTools Workbench & Scan Diffing (`src/app/page.tsx`, `src/lib/scan-diff.ts`):**
  - Filterable traffic list, tabbed `Headers / Cookies / Body / JWT` inspector, severity filters, Markdown report export, and baseline-vs-target scan diffing (`/api/diff`).
- **Privacy-Safe AI Remediation (`src/lib/ai-remediation.ts`):**
  - Redacts `Authorization`, `Cookie`, and token patterns before generating Next.js, Express, or Nginx patches via `gemini-flash-lite-latest` (with Hugging Face and deterministic template fallbacks).
- **Production Hardening:**
  - Built-in sliding-window IP rate limiting (`src/lib/rate-limit.ts`), strict security headers (`next.config.ts`), and `node:sqlite` storage with automatic `/tmp` fallback on serverless hosts (`src/lib/storage.ts`).

## Tech Stack

- **Framework:** Next.js 15 (App Router), React 19, TypeScript, Tailwind CSS v4
- **Validation & Testing:** Zod, Vitest (`12` unit tests across 5 suites)
- **Storage:** Node.js built-in `node:sqlite` (`DatabaseSync`)
- **AI Providers:** Google Gemini (`@google/genai`) + Hugging Face Inference Router

## Local Development

```bash
git clone https://github.com/AhmadFaseeh/seclens-ai.git
cd seclens-ai
npm install
cp .env.example .env.local
# Add GEMINI_API_KEY in .env.local (optional; falls back to deterministic templates)
npm run dev
```

Open `http://localhost:3000`.

## Verification

```bash
npm run typecheck
npm test
npm run build
```

## Production Deployment (Vercel)

1. Import `AhmadFaseeh/seclens-ai` into Vercel.
2. In **Project Settings -> General**, set **Node.js Version** to **`24.x`** (required for unflagged `node:sqlite`).
3. Add **Environment Variables**:
   - `AI_PROVIDER=auto`
   - `GEMINI_API_KEY=<your_google_ai_studio_key>`
   - `GEMINI_MODEL=gemini-flash-lite-latest`
4. Deploy. *(On Vercel serverless, scan history uses ephemeral `/tmp/seclens-data/seclens.db`; for persistent scan history across cold starts, deploy on Railway/Render with a mounted volume and set `SECLENS_DB_PATH=/app/.data/seclens.db`.)*
