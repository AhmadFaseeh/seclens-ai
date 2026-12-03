import { NextResponse } from "next/server";
import { getScanReport, listRecentScans } from "@/lib/storage";

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  const scanId = searchParams.get("scanId");

  if (scanId) {
    const report = getScanReport(scanId);
    if (!report) {
      return NextResponse.json({ error: "Scan not found" }, { status: 404 });
    }
    return NextResponse.json(report, { status: 200 });
  }

  const scans = listRecentScans();
  return NextResponse.json({ scans }, { status: 200 });
}
