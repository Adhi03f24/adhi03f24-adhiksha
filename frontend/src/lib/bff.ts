import "server-only";

export const SESSION_COOKIE_NAME = "adhiksha_session";

export function getBackendInternalUrl(): string {
  return (
    process.env.BACKEND_INTERNAL_URL?.replace(/\/$/, "") ||
    "http://127.0.0.1:8000"
  );
}

export function shouldUseSecureCookie(): boolean {
  return process.env.ADHIKSHA_ENV === "production";
}
