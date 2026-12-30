"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { ArrowRight, Search } from "lucide-react";

import type { CaseSummary } from "@/lib/types";

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  cases: CaseSummary[];
}

export function CommandPalette({ open, onClose, cases }: CommandPaletteProps) {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const router = useRouter();
  const [query, setQuery] = useState("");

  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg) return;
    if (open && !dlg.open) {
      dlg.showModal();
      setQuery("");
      requestAnimationFrame(() => inputRef.current?.focus());
    } else if (!open && dlg.open) {
      dlg.close();
    }
  }, [open]);

  const entries = useMemo(() => {
    const base = [
      { id: "nav-home", label: "Overview & Intake Dropzone", sub: "/", href: "/" },
      { id: "nav-ledger", label: "Immutable Forensic Audit Ledger", sub: "/ledger", href: "/ledger" },
      { id: "nav-settings", label: "Adapters & System Settings", sub: "/settings", href: "/settings" },
    ];
    for (const c of cases) {
      base.push(
        {
          id: `case-${c.case_id}`,
          label: `${c.case_id} — ${c.title}`,
          sub: `War Room · ${c.status}`,
          href: `/cases/${encodeURIComponent(c.case_id)}`,
        },
        {
          id: `graph-${c.case_id}`,
          label: `${c.case_id} — Syndicate Graph`,
          sub: "Cytoscape.js",
          href: `/cases/${encodeURIComponent(c.case_id)}/graph`,
        },
        {
          id: `re-${c.case_id}`,
          label: `${c.case_id} — RE / OCR / OSINT Inspector`,
          sub: "Forensics",
          href: `/cases/${encodeURIComponent(c.case_id)}/forensics`,
        },
        {
          id: `act-${c.case_id}`,
          label: `${c.case_id} — Action Plan & Legal Export`,
          sub: "BNSS 94 / STIX 2.1",
          href: `/cases/${encodeURIComponent(c.case_id)}/action-plan`,
        }
      );
    }
    const q = query.trim().toLowerCase();
    if (!q) return base.slice(0, 12);
    return base.filter(
      (e) => e.label.toLowerCase().includes(q) || e.sub.toLowerCase().includes(q)
    );
  }, [cases, query]);

  const go = (href: string) => {
    onClose();
    router.push(href);
  };

  return (
    <dialog
      ref={dialogRef}
      onClose={onClose}
      onClick={(e) => {
        if (e.target === dialogRef.current) onClose();
      }}
      aria-label="Quick jump command palette"
      className="w-full max-w-xl rounded-lg border border-hairline bg-panel p-0 text-slate-100 shadow-2xl"
    >
      <div className="flex items-center gap-2 border-b border-hairline px-3.5 py-2.5">
        <Search className="h-4 w-4 text-cyanIntel" aria-hidden="true" />
        <input
          ref={inputRef}
          type="search"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Jump to case ID, graph, ledger, or settings…"
          className="w-full bg-transparent text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none"
        />
        <button
          type="button"
          onClick={onClose}
          className="rounded border border-hairline px-1.5 py-0.5 font-mono text-[10px] text-slate-400 hover:text-slate-100"
        >
          ESC
        </button>
      </div>
      <ul className="max-h-80 overflow-y-auto p-2">
        {entries.length === 0 ? (
          <li className="px-3 py-6 text-center text-xs text-slate-500">
            No matching cases or routes.
          </li>
        ) : (
          entries.map((item) => (
            <li key={item.id}>
              <button
                type="button"
                onClick={() => go(item.href)}
                className="flex w-full items-center justify-between gap-3 rounded-md px-3 py-2 text-left transition-colors hover:bg-elevated"
              >
                <div className="min-w-0">
                  <div className="truncate text-sm font-medium text-slate-100">{item.label}</div>
                  <div className="truncate font-mono text-[11px] text-slate-400">{item.sub}</div>
                </div>
                <ArrowRight className="h-3.5 w-3.5 shrink-0 text-cyanIntel" aria-hidden="true" />
              </button>
            </li>
          ))
        )}
      </ul>
    </dialog>
  );
}
