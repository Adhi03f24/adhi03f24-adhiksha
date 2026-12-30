"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  FileCheck2,
  Fingerprint,
  LayoutDashboard,
  Network,
  PauseCircle,
  Scale,
  Settings,
  ShieldCheck,
  X,
} from "lucide-react";

import type { CaseSummary } from "@/lib/types";
import { cn } from "@/lib/utils";

interface TacticalSidebarProps {
  cases: CaseSummary[];
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

export function TacticalSidebar({ cases, mobileOpen, onCloseMobile }: TacticalSidebarProps) {
  const pathname = usePathname();
  const caseMatch = pathname.match(/^\/cases\/([^/]+)/);
  const activeCaseId = caseMatch ? decodeURIComponent(caseMatch[1]) : null;

  const mainLinks = [
    { href: "/", label: "Overview & Intake", icon: LayoutDashboard, active: pathname === "/" },
    { href: "/ledger", label: "Audit Ledger", icon: ShieldCheck, active: pathname === "/ledger" },
    {
      href: "/settings",
      label: "Adapters & System",
      icon: Settings,
      active: pathname === "/settings",
    },
  ];

  const caseSubLinks = activeCaseId
    ? [
        {
          href: `/cases/${encodeURIComponent(activeCaseId)}`,
          label: "Live War Room",
          icon: Activity,
          active: pathname === `/cases/${encodeURIComponent(activeCaseId)}` || pathname === `/cases/${activeCaseId}`,
        },
        {
          href: `/cases/${encodeURIComponent(activeCaseId)}/graph`,
          label: "Syndicate Graph",
          icon: Network,
          active: pathname.endsWith("/graph"),
        },
        {
          href: `/cases/${encodeURIComponent(activeCaseId)}/forensics`,
          label: "RE / OCR / OSINT",
          icon: Fingerprint,
          active: pathname.endsWith("/forensics"),
        },
        {
          href: `/cases/${encodeURIComponent(activeCaseId)}/action-plan`,
          label: "Action Plan & Export",
          icon: Scale,
          active: pathname.endsWith("/action-plan"),
        },
      ]
    : [];

  return (
    <>
      {mobileOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/60 lg:hidden"
          onClick={onCloseMobile}
          aria-hidden="true"
        />
      )}
      <aside
        className={cn(
          "fixed inset-y-0 left-0 z-50 flex h-full min-h-0 w-64 shrink-0 flex-col overflow-hidden border-r border-hairline bg-panel transition-transform lg:static lg:z-auto lg:h-full lg:translate-x-0",
          mobileOpen ? "translate-x-0" : "-translate-x-full"
        )}
      >
        <div className="flex items-center justify-between border-b border-hairline px-3 py-2 lg:hidden">
          <span className="font-mono text-xs font-semibold uppercase tracking-wider text-slate-400">
            Navigation
          </span>
          <button
            type="button"
            onClick={onCloseMobile}
            aria-label="Close navigation sidebar"
            className="rounded p-1 text-slate-400 hover:bg-elevated hover:text-slate-100"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <nav aria-label="Primary navigation" className="min-h-0 flex-1 overflow-y-auto overscroll-y-contain px-2 py-3">
          <div className="mb-1 px-2 font-mono text-[10px] font-semibold uppercase tracking-widest text-slate-500">
            Command
          </div>
          <ul className="space-y-0.5">
            {mainLinks.map(({ href, label, icon: Icon, active }) => (
              <li key={href}>
                <Link
                  href={href}
                  onClick={onCloseMobile}
                  className={cn(
                    "flex items-center gap-2.5 rounded-md border px-2.5 py-2 text-sm font-medium transition-colors",
                    active
                      ? "border-cyanIntel/40 bg-cyanIntel/10 text-cyanIntel"
                      : "border-transparent text-slate-300 hover:border-hairline hover:bg-elevated hover:text-slate-100"
                  )}
                >
                  <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span className="truncate">{label}</span>
                </Link>
              </li>
            ))}
          </ul>

          {activeCaseId && (
            <div className="mt-5">
              <div className="mb-1 flex items-center justify-between gap-2 px-2">
                <span className="shrink-0 font-mono text-[10px] font-semibold uppercase tracking-widest text-cyanIntel">
                  Case Focus
                </span>
                <span className="truncate font-mono text-[10px] text-slate-400">{activeCaseId}</span>
              </div>
              <ul className="space-y-0.5">
                {caseSubLinks.map(({ href, label, icon: Icon, active }) => (
                  <li key={href}>
                    <Link
                      href={href}
                      onClick={onCloseMobile}
                      className={cn(
                        "flex items-center gap-2.5 rounded-md border px-2.5 py-1.5 text-sm transition-colors",
                        active
                          ? "border-cyanIntel/40 bg-elevated font-medium text-cyanIntel"
                          : "border-transparent text-slate-300 hover:bg-elevated hover:text-slate-100"
                      )}
                    >
                      <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      <span className="truncate">{label}</span>
                    </Link>
                  </li>
                ))}
              </ul>
            </div>
          )}

          <div className="mt-6">
            <div className="mb-1.5 flex items-center justify-between px-2">
              <span className="font-mono text-[10px] font-semibold uppercase tracking-widest text-slate-500">
                Active Cases ({cases.length})
              </span>
            </div>
            {cases.length === 0 ? (
              <p className="px-2 py-2 text-xs text-slate-500">
                No active cases yet. Submit an artifact or URL to begin.
              </p>
            ) : (
              <ul className="space-y-1">
                {cases.slice(0, 12).map((c) => {
                  const isActive = activeCaseId === c.case_id;
                  const paused = c.status === "awaiting_approval";
                  return (
                    <li key={c.case_id}>
                      <Link
                        href={`/cases/${encodeURIComponent(c.case_id)}`}
                        onClick={onCloseMobile}
                        className={cn(
                          "block rounded-md border px-2.5 py-2 transition-colors",
                          isActive
                            ? "border-cyanIntel/40 bg-elevated"
                            : paused
                              ? "border-amberWarn/50 bg-amberWarn/5 hover:bg-amberWarn/10"
                              : "border-transparent hover:border-hairline hover:bg-elevated/70"
                        )}
                      >
                        <div className="flex items-center justify-between gap-1">
                          <span className="truncate font-mono text-[11px] font-semibold text-slate-100">
                            {c.case_id}
                          </span>
                          {paused ? (
                            <PauseCircle
                              className="h-3.5 w-3.5 shrink-0 text-amberWarn animate-pulse"
                              aria-label="Awaiting officer approval"
                            />
                          ) : c.primary_syndicate_id ? (
                            <span className="rounded bg-violetSyn/20 px-1 font-mono text-[9px] font-semibold text-violetSyn">
                              SYN
                            </span>
                          ) : c.status === "completed" || c.status === "partial" ? (
                            <FileCheck2
                              className="h-3.5 w-3.5 shrink-0 text-emeraldOk"
                              aria-label="Completed"
                            />
                          ) : null}
                        </div>
                        <div className="mt-0.5 truncate text-[11px] text-slate-400">{c.title}</div>
                      </Link>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        </nav>

        <div className="shrink-0 border-t border-hairline px-3 py-2.5 font-mono text-[10px] text-slate-500">
          BNSS Sec 94 · BSA Sec 63 · STIX 2.1
        </div>
      </aside>
    </>
  );
}
