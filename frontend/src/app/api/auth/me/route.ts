import { cookies } from "next/headers";
import { NextResponse } from "next/server";

import { getBackendInternalUrl, SESSION_COOKIE_NAME } from "@/lib/bff";

export async function GET() {
  const cookieStore = await cookies();
  const token = cookieStore.get(SESSION_COOKIE_NAME)?.value;
  const headers: Record<string, string> = {};
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  } else if (process.env.ADHIKSHA_API_KEY) {
    headers["X-API-Key"] = process.env.ADHIKSHA_API_KEY;
  }

  try {
    const upstream = await fetch(`${getBackendInternalUrl()}/api/v1/auth/me`, {
      method: "GET",
      headers,
      cache: "no-store",
    });
    const body = await upstream.text();
    return new NextResponse(body, {
      status: upstream.status,
      headers: {
        "Content-Type": upstream.headers.get("content-type") || "application/json",
      },
    });
  } catch {
    return NextResponse.json(
      { error_code: "BACKEND_UNAVAILABLE", message: "Backend unreachable." },
      { status: 502 }
    );
  }
}
