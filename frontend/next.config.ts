import type { NextConfig } from "next";

const BASE_SECURITY_HEADERS = [
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
];

const PAGE_CSP_HEADER = {
  key: "Content-Security-Policy",
  // Compatible with Next.js dev/HMR, WebSockets, and Cytoscape while blocking framing/plugins/base hijacks.
  value: "frame-ancestors 'none'; base-uri 'self'; object-src 'none'; form-action 'self'",
};

const nextConfig: NextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  output: "standalone",
  async headers() {
    return [
      {
        source: "/((?!api/proxy/).*)",
        headers: [...BASE_SECURITY_HEADERS, PAGE_CSP_HEADER],
      },
      {
        // Keep backend's stricter CSP (e.g. default-src 'none' on artifact downloads) intact.
        source: "/api/proxy/:path*",
        headers: BASE_SECURITY_HEADERS,
      },
    ];
  },
};

export default nextConfig;
