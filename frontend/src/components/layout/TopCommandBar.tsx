"use client";

import Link from "next/link";
import { Cpu, Database, FlaskConical, LogIn, LogOut, Menu, Search, ShieldAlert, ShieldCheck, UserCheck } from "lucide-react";

import { useAuth } from "@/components/auth/AuthContext";
import type { HealthResponse } from "@/lib/types";
import { cn } from "@/lib/utils";

interface TopCommandBarProps {
  health: HealthResponse | null;
  apiReachable: boolean;
  onOpenPalette: () => void;
  onToggleSidebar: () => void;
}

export function TopCommandBar({
  health,
  apiReachable,
  onOpenPalette,
  onToggleSidebar,
}: TopCommandBarProps) {
  const { officer, authenticated, logout } = useAuth();
  const isDemo = health ? health.execution_mode === "demo" : false;
  const ledgerOk = health?.ledger_valid ?? false;
  const healthLoaded = health !== null;

  return (
    <header className="relative z-30 flex h-14 shrink-0 items-center justify-between gap-3 border-b border-hairline bg-panel/95 px-3 backdrop-blur print:hidden sm:px-4">
      <div className="flex shrink-0 items-center gap-2.5">
        <button
          type="button"
          onClick={onToggleSidebar}
          aria-label="Toggle navigation sidebar"
          className="rounded border border-hairline bg-elevated p-1.5 text-slate-300 hover:border-cyanIntel/60 hover:text-cyanIntel lg:hidden"
        >
          <Menu className="h-4 w-4" aria-hidden="true" />
        </button>

        <div className="flex items-center gap-2">
          <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded border border-cyanIntel/50 bg-cyanIntel/10 font-mono text-xs font-bold text-cyanIntel">
            AD
          </div>
          <div className="min-w-0 leading-tight">
            <div className="truncate font-mono text-xs font-bold tracking-[0.16em] text-slate-100">
              ADHIKSHA
            </div>
            <div className="hidden truncate font-mono text-[10px] text-slate-400 sm:block">
              Cyber Forensics War Room
            </div>
          </div>
        </div>
      </div>

      <div className="flex min-w-0 items-center gap-2 overflow-x-auto">
        {!apiReachable ? (
          <span className="inline-flex shrink-0 items-center gap-1.5 rounded border border-crimsonCrit/50 bg-crimsonCrit/10 px-2 py-1 font-mono text-[10px] font-semibold uppercase text-crimsonCrit">
            <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
            API Offline
          </span>
        ) : (
          <>
            <span
              className={cn(
                "inline-flex shrink-0 items-center gap-1.5 rounded border px-2 py-1 font-mono text-[10px] font-semibold uppercase tracking-wide",
                !healthLoaded
                  ? "border-hairline bg-elevated text-slate-300"
                  : isDemo
                    ? "border-amberWarn/40 bg-amberWarn/10 text-amberWarn"
                    : "border-emeraldOk/40 bg-emeraldOk/10 text-emeraldOk"
              )}
              title="Execution Mode"
            >
              <FlaskConical className="h-3 w-3" aria-hidden="true" />
              {!healthLoaded ? "ONLINE" : isDemo ? "SANDBOX" : "OPERATIONAL"}
            </span>

            <span className="hidden shrink-0 items-center gap-1.5 rounded border border-hairline bg-elevated px-2 py-1 font-mono text-[10px] text-slate-300 md:inline-flex">
              <Cpu className="h-3 w-3 text-cyanIntel" aria-hidden="true" />
              <span>{health?.llm_provider || "…"}</span>
            </span>

            <span className="hidden shrink-0 items-center gap-1.5 rounded border border-hairline bg-elevated px-2 py-1 font-mono text-[10px] text-slate-300 xl:inline-flex">
              <Database className="h-3 w-3 text-violetSyn" aria-hidden="true" />
              <span>{!healthLoaded ? "…" : health?.graph_backend === "neo4j" ? "Neo4j 5" : "SQLite+NX"}</span>
            </span>

            <span
              className={cn(
                "inline-flex shrink-0 items-center gap-1.5 rounded border px-2 py-1 font-mono text-[10px] font-semibold uppercase",
                !healthLoaded
                  ? "border-hairline bg-elevated text-slate-300"
                  : ledgerOk
                    ? "border-emeraldOk/40 bg-emeraldOk/10 text-emeraldOk"
                    : "border-crimsonCrit/50 bg-crimsonCrit/10 text-crimsonCrit"
              )}
            >
              {!healthLoaded || ledgerOk ? (
                <ShieldCheck className="h-3 w-3" aria-hidden="true" />
              ) : (
                <ShieldAlert className="h-3 w-3" aria-hidden="true" />
              )}
              <span className="tabular-nums">
                {!healthLoaded
                  ? "Ledger …"
                  : `Ledger ${ledgerOk ? `OK (${health?.ledger_checked_entries ?? 0})` : "ALERT"}`}
              </span>
            </span>
          </>
        )}

        {authenticated && officer ? (
          <button
            type="button"
            onClick={() => void logout()}
            title={`Signed in as ${officer.full_name} (${officer.role}) — click to sign out`}
            className="inline-flex shrink-0 items-center gap-1.5 rounded border border-emeraldOk/40 bg-emeraldOk/10 px-2 py-1 font-mono text-[10px] font-semibold text-emeraldOk hover:border-emeraldOk/70"
          >
            <UserCheck className="h-3 w-3" aria-hidden="true" />
            <span className="hidden sm:inline">{officer.badge_id}</span>
            <LogOut className="h-3 w-3" aria-hidden="true" />
          </button>
        ) : (
          <Link
            href="/login"
            className="inline-flex shrink-0 items-center gap-1 rounded border border-hairline bg-elevated px-2 py-1 font-mono text-[10px] text-slate-300 hover:border-cyanIntel/60 hover:text-cyanIntel"
          >
            <LogIn className="h-3 w-3" aria-hidden="true" />
            <span className="hidden sm:inline">Sign In</span>
          </Link>
        )}

        <button
          type="button"
          onClick={onOpenPalette}
          className="inline-flex shrink-0 items-center gap-1.5 rounded border border-hairline bg-obsidian px-2.5 py-1 font-mono text-[11px] text-slate-300 transition-colors hover:border-cyanIntel/60 hover:text-cyanIntel"
          aria-label="Open quick jump command palette"
        >
          <Search className="h-3.5 w-3.5" aria-hidden="true" />
          <span className="hidden sm:inline">Jump</span>
          <kbd className="hidden rounded border border-hairline bg-panel px-1 text-[10px] text-slate-400 sm:inline">
            ⌘K
          </kbd>
        </button>
      </div>
    </header>
  );
}
