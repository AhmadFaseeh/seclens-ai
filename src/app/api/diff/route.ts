import { NextResponse } from "next/server";
import { diffScanReports } from "@/lib/scan-diff";
import { getScanReport } from "@/lib/storage";

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  const baseId = searchParams.get("base");
  const targetId = searchParams.get("target");

  if (!baseId || !targetId) {
    return NextResponse.json(
      { error: "Provide both 'base' and 'target' scanId query parameters." },
      { status: 400 }
    );
  }

  const base = getScanReport(baseId);
  const target = getScanReport(targetId);
  if (!base || !target) {
    return NextResponse.json({ error: "One or both scan IDs were not found." }, { status: 404 });
  }

  return NextResponse.json(diffScanReports(base, target), { status: 200 });
}
