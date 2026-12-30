import { NextResponse } from "next/server";

import { SESSION_COOKIE_NAME, shouldUseSecureCookie } from "@/lib/bff";

export async function POST() {
  const res = NextResponse.json({ ok: true });
  res.cookies.set(SESSION_COOKIE_NAME, "", {
    httpOnly: true,
    sameSite: "strict",
    secure: shouldUseSecureCookie(),
    path: "/",
    maxAge: 0,
  });
  return res;
}
