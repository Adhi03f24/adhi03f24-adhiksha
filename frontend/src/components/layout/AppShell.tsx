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
        <div className="flex min-h-screen flex-col bg-obsidian text-slate-100">
          <TopCommandBar
            health={health}
            apiReachable={apiReachable}
            onOpenPalette={() => setPaletteOpen(true)}
            onToggleSidebar={() => setMobileOpen((p) => !p)}
          />
          <div className="flex min-h-0 flex-1">
            <TacticalSidebar
              cases={cases}
              mobileOpen={mobileOpen}
              onCloseMobile={() => setMobileOpen(false)}
            />
            <main className="tactical-grid min-w-0 flex-1 overflow-x-hidden p-4 sm:p-5">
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
