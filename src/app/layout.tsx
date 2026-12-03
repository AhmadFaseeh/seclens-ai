import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "SecLens AI — HTTP/API Traffic & HAR Security Analyzer",
  description:
    "Deterministic OWASP passive security scanner for HAR captures and HTTP traffic with Gemini AI remediation diffs.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body className="min-h-screen antialiased">{children}</body>
    </html>
  );
}
