export const TEST_HAR_FIXTURE = {
  log: {
    version: "1.2",
    creator: { name: "Test Capture", version: "1.0" },
    entries: [
      {
        time: 142,
        request: {
          method: "POST",
          url: "https://api.example-shop.test/v1/auth/login?api_key=test_query_key_123",
          headers: [
            { name: "Origin", value: "https://evil-attacker.test" },
            {
              name: "Authorization",
              value:
                "Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ1c3JfNDIiLCJyb2xlIjoiYWRtaW4iLCJwYXNzd29yZEhhc2giOiIkMmIkMTIifQ.",
            },
          ],
          postData: { text: '{"email":"analyst@example-shop.test"}' },
        },
        response: {
          status: 200,
          headers: [
            { name: "Content-Type", value: "application/json" },
            { name: "Access-Control-Allow-Origin", value: "*" },
            { name: "Access-Control-Allow-Credentials", value: "true" },
            { name: "Set-Cookie", value: "session_id=abc123; Path=/" },
            { name: "X-Powered-By", value: "Express 4.19" },
          ],
          content: {
            mimeType: "application/json",
            text: '{"ok":true,"debugKey":"AIzaSyTestFixtureKeyNotReal1234567890abcd"}',
          },
        },
      },
      {
        time: 85,
        request: {
          method: "GET",
          url: "https://app.example-shop.test/dashboard",
          headers: [{ name: "Accept", value: "text/html" }],
        },
        response: {
          status: 200,
          headers: [
            { name: "Content-Type", value: "text/html; charset=utf-8" },
            { name: "Content-Security-Policy", value: "default-src 'self' 'unsafe-inline'" },
          ],
          content: {
            mimeType: "text/html",
            text: "<html><body><h1>Merchant Dashboard</h1></body></html>",
          },
        },
      },
      {
        time: 61,
        request: {
          method: "GET",
          url: "https://secure.example-shop.test/api/health",
          headers: [{ name: "Accept", value: "application/json" }],
        },
        response: {
          status: 200,
          headers: [
            { name: "Content-Type", value: "application/json" },
            { name: "Strict-Transport-Security", value: "max-age=31536000; includeSubDomains" },
            { name: "X-Content-Type-Options", value: "nosniff" },
          ],
          content: {
            mimeType: "application/json",
            text: '{"status":"healthy"}',
          },
        },
      },
    ],
  },
};
