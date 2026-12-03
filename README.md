# SecLens AI — Web HTTP/API Traffic & HAR Security Analyzer

SecLens AI is a full-stack passive HTTP/API security analyzer combining **deterministic OWASP checks** with **Gemini AI remediation patches** for Next.js, Express, and Nginx.

## Architecture

1. **HAR & Raw HTTP Parser (`src/lib/har-parser.ts`)**: Zod-validated HAR 1.2 and single-request parser with automatic secret/header redaction before AI prompts.
2. **Deterministic Security Engine (`src/lib/security-rules/`)**:
   - `headers.ts`: Plaintext HTTP transport, CSP (`unsafe-inline` / `unsafe-eval`), HSTS, `X-Content-Type-Options`, Clickjacking, `X-Powered-By` fingerprinting.
   - `cors.ts`: Wildcard `*` + `Allow-Credentials: true`, `null` origin trust, cross-origin reflection, missing `Vary: Origin`.
   - `cookies.ts`: Missing `HttpOnly`, `Secure`, `SameSite`, and `SameSite=None` without `Secure`.
   - `jwt.ts`: Base64URL JWT header/payload inspection (`alg=none`, missing `exp`, sensitive claim keys).
   - `secrets.ts`: Sensitive query parameters and leaked key prefixes (AWS, Google/Gemini, GitHub, Stripe, Private Keys).
3. **Gemini Remediation (`src/lib/ai-remediation.ts`)**: Generates framework-specific patches via `@google/genai` (`GEMINI_API_KEY`) with deterministic template fallback when no API key is configured.
4. **SQLite Persistence (`src/lib/storage.ts`)**: Uses Node's built-in `node:sqlite` (`DatabaseSync`) to store recent scans locally without native C++ build dependencies.

## Quick Start

```bash
npm install
cp .env.example .env.local
# Optional: set GEMINI_API_KEY in .env.local
npm run dev
```

## Verification

```bash
npm run typecheck
npm run lint
npm test
npm run build
```
