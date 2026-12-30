import { cookies } from "next/headers";
import { NextRequest, NextResponse } from "next/server";

import { getBackendInternalUrl, SESSION_COOKIE_NAME } from "@/lib/bff";

const ALLOWED_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE"]);
const MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
const FORWARD_RESPONSE_HEADERS = [
  "content-type",
  "content-disposition",
  "content-security-policy",
  "x-content-type-options",
  "cache-control",
];

function isSameOrigin(req: NextRequest): boolean {
  const origin = req.headers.get("origin");
  if (!origin) return true; // non-browser / same-origin fetch without Origin header
  try {
    const originHost = new URL(origin).host.toLowerCase();
    const expectedHost = (req.headers.get("x-forwarded-host") || req.headers.get("host") || "").toLowerCase();
    return Boolean(expectedHost) && originHost === expectedHost;
  } catch {
    return false;
  }
}

async function proxyRequest(
  req: NextRequest,
  context: { params: Promise<{ path: string[] }> }
): Promise<NextResponse> {
  if (!ALLOWED_METHODS.has(req.method)) {
    return NextResponse.json(
      { error_code: "METHOD_NOT_ALLOWED", message: `Method ${req.method} not allowed.` },
      { status: 405 }
    );
  }
  if (MUTATING_METHODS.has(req.method) && !isSameOrigin(req)) {
    return NextResponse.json(
      { error_code: "CSRF_ORIGIN_MISMATCH", message: "Cross-origin mutating request rejected." },
      { status: 403 }
    );
  }

  const { path } = await context.params;
  // Restrict proxy strictly to /api/v1/* endpoints on the internal backend.
  if (!path || path.length < 2 || path[0] !== "api" || path[1] !== "v1") {
    return NextResponse.json(
      { error_code: "FORBIDDEN_PROXY_PATH", message: "Proxy allows only /api/v1/* routes." },
      { status: 403 }
    );
  }
  for (const seg of path) {
    if (seg === ".." || seg === ".") {
      return NextResponse.json(
        { error_code: "INVALID_PATH", message: "Path traversal rejected." },
        { status: 400 }
      );
    }
  }

  const targetUrl = `${getBackendInternalUrl()}/${path.map(encodeURIComponent).join("/")}${req.nextUrl.search}`;

  const headers = new Headers();
  const contentType = req.headers.get("content-type");
  if (contentType) headers.set("content-type", contentType);
  const accept = req.headers.get("accept");
  if (accept) headers.set("accept", accept);

  const cookieStore = await cookies();
  const sessionJwt = cookieStore.get(SESSION_COOKIE_NAME)?.value;
  if (sessionJwt) {
    headers.set("Authorization", `Bearer ${sessionJwt}`);
  } else if (process.env.ADHIKSHA_API_KEY) {
    headers.set("X-API-Key", process.env.ADHIKSHA_API_KEY);
  }

  const hasBody = req.method !== "GET" && req.method !== "HEAD";
  const timeoutMs = hasBody ? 125_000 : 30_000;
  const init: RequestInit & { duplex?: "half" } = {
    method: req.method,
    headers,
    cache: "no-store",
    signal: AbortSignal.timeout(timeoutMs),
  };
  if (hasBody && req.body) {
    init.body = req.body;
    init.duplex = "half";
  }

  let upstream: Response;
  try {
    upstream = await fetch(targetUrl, init);
  } catch (err) {
    if (err instanceof DOMException && err.name === "TimeoutError") {
      return NextResponse.json(
        { error_code: "BACKEND_TIMEOUT", message: "Upstream ADHIKSHA backend timed out." },
        { status: 504 }
      );
    }
    return NextResponse.json(
      { error_code: "BACKEND_UNAVAILABLE", message: "Unable to reach ADHIKSHA backend." },
      { status: 502 }
    );
  }

  const respHeaders = new Headers();
  for (const name of FORWARD_RESPONSE_HEADERS) {
    const val = upstream.headers.get(name);
    if (val) respHeaders.set(name, val);
  }

  return new NextResponse(upstream.body, {
    status: upstream.status,
    headers: respHeaders,
  });
}

export const GET = proxyRequest;
export const POST = proxyRequest;
export const PUT = proxyRequest;
export const PATCH = proxyRequest;
export const DELETE = proxyRequest;
