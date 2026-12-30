import { NextResponse } from "next/server";

import {
  getBackendInternalUrl,
  SESSION_COOKIE_NAME,
  shouldUseSecureCookie,
} from "@/lib/bff";

export async function POST(req: Request) {
  let payload: unknown;
  try {
    payload = await req.json();
  } catch {
    return NextResponse.json(
      { error_code: "INVALID_JSON", message: "Invalid login payload." },
      { status: 400 }
    );
  }

  let upstream: Response;
  try {
    upstream = await fetch(`${getBackendInternalUrl()}/api/v1/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      cache: "no-store",
    });
  } catch {
    return NextResponse.json(
      { error_code: "BACKEND_UNAVAILABLE", message: "Authentication backend unreachable." },
      { status: 502 }
    );
  }

  const data = (await upstream.json().catch(() => ({}))) as {
    access_token?: string;
    expires_in?: number;
    officer?: unknown;
    error_code?: string;
    message?: string;
  };

  if (!upstream.ok || !data.access_token) {
    return NextResponse.json(
      {
        error_code: data.error_code ?? `HTTP_${upstream.status}`,
        message: data.message ?? "Authentication failed.",
      },
      { status: upstream.status || 401 }
    );
  }

  const res = NextResponse.json({
    officer: data.officer ?? null,
    expires_in: data.expires_in ?? 28800,
  });

  res.cookies.set(SESSION_COOKIE_NAME, data.access_token, {
    httpOnly: true,
    sameSite: "strict",
    secure: shouldUseSecureCookie(),
    path: "/",
    maxAge: typeof data.expires_in === "number" ? data.expires_in : 28800,
  });

  return res;
}
