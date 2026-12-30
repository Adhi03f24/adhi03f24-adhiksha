import type { Metadata, Viewport } from "next";

import { AppShell } from "@/components/layout/AppShell";

import "./globals.css";

export const metadata: Metadata = {
  title: "ADHIKSHA — Autonomous Cyber Forensics War Room",
  description:
    "Auditable, local-first multi-agent cybercrime investigation, knowledge-graph attribution, and court-ready forensic evidence platform.",
};

export const viewport: Viewport = {
  colorScheme: "dark",
  themeColor: "#090D16",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-obsidian font-sans text-slate-100 antialiased">
        <AppShell>{children}</AppShell>
      </body>
    </html>
  );
}
