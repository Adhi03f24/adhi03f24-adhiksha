"use client";

import { useCallback, useEffect, useState, type ReactNode } from "react";

import { api } from "@/lib/api";
import type { CaseSummary, HealthResponse } from "@/lib/types";

import { AuthProvider } from "@/components/auth/AuthContext";
import { ToastProvider } from "@/components/ui/ToastProvider";

import { CommandPalette } from "./CommandPalette";
import { TacticalSidebar } from "./TacticalSidebar";
import { TopCommandBar } from "./TopCommandBar";

export function AppShell({ children }: { children: ReactNode }) {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [apiReachable, setApiReachable] = useState(true);
  const [cases, setCases] = useState<CaseSummary[]>([]);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);

  const refreshShell = useCallback(async () => {
    try {
      const h = await api.getHealth();
      setHealth(h);
      setApiReachable(true);
    } catch {
      setApiReachable(false);
      return;
    }

    try {
      const c = await api.listCases({ limit: 50 });
      setCases(c.items);
    } catch {
      // Unauthenticated (401 on /login) or transient error: keep shell online.
    }
  }, []);

  useEffect(() => {
    void refreshShell();
    const timer = setInterval(() => {
      void refreshShell();
    }, 5000);
    return () => clearInterval(timer);
  }, [refreshShell]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  return (
    <AuthProvider>
      <ToastProvider>
        <div className="app-shell-root flex h-screen supports-[height:100dvh]:h-dvh flex-col overflow-hidden bg-obsidian text-slate-100 print:block print:h-auto print:overflow-visible print:bg-white print:text-slate-900">
          <TopCommandBar
            health={health}
            apiReachable={apiReachable}
            onOpenPalette={() => setPaletteOpen(true)}
            onToggleSidebar={() => setMobileOpen((p) => !p)}
          />
          <div className="app-shell-body flex min-h-0 flex-1 overflow-hidden print:block print:h-auto print:overflow-visible">
            <TacticalSidebar
              cases={cases}
              mobileOpen={mobileOpen}
              onCloseMobile={() => setMobileOpen(false)}
            />
            <main className="tactical-grid min-h-0 min-w-0 flex-1 overflow-y-auto overflow-x-hidden overscroll-y-contain px-4 pb-10 pt-4 sm:px-5 sm:pb-12 sm:pt-5 print:h-auto print:overflow-visible print:bg-none print:p-0">
              {children}
            </main>
          </div>
          <CommandPalette
            open={paletteOpen}
            onClose={() => setPaletteOpen(false)}
            cases={cases}
          />
        </div>
      </ToastProvider>
    </AuthProvider>
  );
}
