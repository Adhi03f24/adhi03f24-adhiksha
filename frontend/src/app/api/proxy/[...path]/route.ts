import { cookies } from "next/headers";
import { NextRequest, NextResponse } from "next/server";

import { getBackendInternalUrl, SESSION_COOKIE_NAME } from "@/lib/bff";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const ALLOWED_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE"]);
const MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
const DEFAULT_GET_TIMEOUT_MS = 30_000;
const DEFAULT_MUTATION_TIMEOUT_MS = 125_000;
const UPLOAD_TIMEOUT_MS = 600_000; // 10 min for large remote multipart uploads (>180 MB)
const FORWARD_RESPONSE_HEADERS = [
  "content-type",
  "content-disposition",
  "content-security-policy",
  "x-content-type-options",
  "cache-control",
];

function getExpectedHost(req: NextRequest): string {
  // Only trust X-Forwarded-Host when explicitly behind a trusted reverse proxy.
  if (process.env.TRUST_X_FORWARDED_HOST === "true") {
    const rawForwarded = req.headers.get("x-forwarded-host") || "";
    const firstForwarded = rawForwarded.split(",")[0]?.trim() || "";
    if (firstForwarded) return firstForwarded.toLowerCase();
  }
  return (req.headers.get("host") || "").toLowerCase();
}

function isSameOrigin(req: NextRequest): boolean {
  const secFetchSite = req.headers.get("sec-fetch-site")?.toLowerCase();
  if (secFetchSite === "cross-site") {
    return false;
  }

  const expectedHost = getExpectedHost(req);
  const origin = req.headers.get("origin");
  if (origin) {
    try {
      const originHost = new URL(origin).host.toLowerCase();
      return Boolean(expectedHost) && originHost === expectedHost;
    } catch {
      return false;
    }
  }

  const referer = req.headers.get("referer");
  if (referer) {
    try {
      const refererHost = new URL(referer).host.toLowerCase();
      return Boolean(expectedHost) && refererHost === expectedHost;
    } catch {
      return false;
    }
  }

  // No Origin/Referer and not Sec-Fetch-Site: cross-site (non-browser or same-origin client;
  // browsers still enforce SameSite=Strict on session cookies).
  return true;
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
  // Force login through the dedicated /api/auth/login BFF route so JWTs stay HttpOnly.
  if (path[2]?.toLowerCase() === "auth" && path[3]?.toLowerCase() === "login") {
    return NextResponse.json(
      { error_code: "FORBIDDEN_PROXY_PATH", message: "Use /api/auth/login for authentication." },
      { status: 403 }
    );
  }

  const targetUrl = `${getBackendInternalUrl()}/${path.map(encodeURIComponent).join("/")}${req.nextUrl.search}`;

  const headers = new Headers();
  const contentType = req.headers.get("content-type");
  if (contentType) headers.set("content-type", contentType);
  const contentLength = req.headers.get("content-length");
  if (contentLength) headers.set("content-length", contentLength);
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
  const isUpload =
    hasBody &&
    (Boolean(contentType?.toLowerCase().includes("multipart/form-data")) ||
      path[path.length - 1] === "upload");
  const timeoutMs = isUpload
    ? UPLOAD_TIMEOUT_MS
    : hasBody
      ? DEFAULT_MUTATION_TIMEOUT_MS
      : DEFAULT_GET_TIMEOUT_MS;
  const timeoutSignal = AbortSignal.timeout(timeoutMs);
  const combinedSignal =
    typeof AbortSignal.any === "function"
      ? AbortSignal.any([req.signal, timeoutSignal])
      : timeoutSignal;

  const init: RequestInit & { duplex?: "half" } = {
    method: req.method,
    headers,
    cache: "no-store",
    signal: combinedSignal,
  };
  if (hasBody && req.body) {
    // Stream raw request body directly to backend without buffering/truncating multipart payloads.
    init.body = req.body;
    init.duplex = "half";
  }

  let upstream: Response;
  try {
    upstream = await fetch(targetUrl, init);
  } catch (err) {
    if (req.signal.aborted) {
      return NextResponse.json(
        { error_code: "CLIENT_ABORTED", message: "Upload cancelled by client." },
        { status: 499 }
      );
    }
    if (
      timeoutSignal.aborted ||
      (err instanceof DOMException && (err.name === "TimeoutError" || err.name === "AbortError"))
    ) {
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
  // Always enforce nosniff on proxied responses even if upstream omits it.
  respHeaders.set("x-content-type-options", "nosniff");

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
