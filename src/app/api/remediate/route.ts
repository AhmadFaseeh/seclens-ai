import { NextResponse } from "next/server";
import { z } from "zod";
import { generateRemediation } from "@/lib/ai-remediation";

const RemediateRequestSchema = z.object({
  framework: z.enum(["nextjs", "express", "nginx"]),
  finding: z.object({
    id: z.string(),
    transactionId: z.string(),
    endpoint: z.string(),
    category: z.enum(["headers", "cors", "cookies", "jwt", "secrets", "transport"]),
    ruleId: z.string(),
    title: z.string(),
    severity: z.enum(["critical", "high", "medium", "low", "info"]),
    evidence: z.string(),
    impact: z.string(),
    remediationSummary: z.string(),
  }),
});

export async function POST(request: Request) {
  try {
    const body = await request.json();
    const parsed = RemediateRequestSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: "Invalid remediation request", details: parsed.error.flatten() },
        { status: 400 }
      );
    }

    const result = await generateRemediation(parsed.data.finding, parsed.data.framework);
    return NextResponse.json(result, { status: 200 });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Failed to generate remediation" },
      { status: 500 }
    );
  }
}
