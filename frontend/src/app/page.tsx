"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import {
  ArrowRight,
  ArrowUpDown,
  FolderOpen,
  Network,
  PauseCircle,
  Search,
  ShieldCheck,
} from "lucide-react";

import { api } from "@/lib/api";
import type { CaseSummary, HealthResponse, SyndicateCluster } from "@/lib/types";
import { cn, formatUtcShort, humanizeLabel } from "@/lib/utils";
import { CaseSubmissionTabs } from "@/components/intake/CaseSubmissionTabs";
import { IntakeDropzone } from "@/components/intake/IntakeDropzone";
import { StatusChip } from "@/components/ui/StatusChip";

type SortKey = "updated" | "score" | "iocs";

const STATUS_FILTERS = [
  { id: "all", label: "All" },
  { id: "awaiting_approval", label: "Awaiting Approval" },
  { id: "running", label: "Running" },
  { id: "completed", label: "Completed" },
] as const;

export default function OverviewPage() {
  const [cases, setCases] = useState<CaseSummary[]>([]);
  const [syndicates, setSyndicates] = useState<SyndicateCluster[]>([]);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState<(typeof STATUS_FILTERS)[number]["id"]>("all");
  const [sortBy, setSortBy] = useState<SortKey>("updated");

  const loadData = useCallback(async () => {
    try {
      const [h, c, s] = await Promise.all([
        api.getHealth(),
        api.listCases({ limit: 100 }),
        api.listSyndicates(),
      ]);
      setHealth(h);
      setCases(c.items);
      setSyndicates(s.items);
    } catch {
      // handled gracefully by TopCommandBar offline indicator
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadData();
    const timer = setInterval(() => void loadData(), 5000);
    return () => clearInterval(timer);
  }, [loadData]);

  const awaitingCount = cases.filter((c) => c.status === "awaiting_approval").length;

  const visibleCases = useMemo(() => {
    const q = search.trim().toLowerCase();
    const filtered = cases.filter((c) => {
      if (statusFilter !== "all" && c.status !== statusFilter) return false;
      if (!q) return true;
      return (
        c.case_id.toLowerCase().includes(q) ||
        c.title.toLowerCase().includes(q) ||
        c.crime_category.toLowerCase().includes(q) ||
        (c.primary_syndicate_id ?? "").toLowerCase().includes(q)
      );
    });
    const sorted = [...filtered];
    sorted.sort((a, b) => {
      if (sortBy === "score") return (b.attribution_score ?? -1) - (a.attribution_score ?? -1);
      if (sortBy === "iocs") return b.ioc_count - a.ioc_count;
      return new Date(b.updated_at_utc).getTime() - new Date(a.updated_at_utc).getTime();
    });
    return sorted;
  }, [cases, search, statusFilter, sortBy]);

  return (
    <div className="mx-auto max-w-[1440px] space-y-4">
      {/* Header */}
      <div className="flex flex-col gap-1 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="font-mono text-[10px] font-semibold uppercase tracking-[0.22em] text-cyanIntel">
            Operations Command · Cyber Intelligence
          </p>
          <h1 className="text-xl font-semibold tracking-tight text-slate-100">
            Active Investigations &amp; Evidence Intake
          </h1>
        </div>
        <div className="font-mono text-[11px] text-slate-400">
          {health?.graph_backend === "neo4j" ? "Neo4j 5 Graph" : "SQLite + NetworkX Graph"} ·{" "}
          {health?.llm_provider || "mock_deterministic"}
        </div>
      </div>

      {/* Compact 4-KPI Strip */}
      <section aria-label="Operational metrics" className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-md border border-hairline bg-panel px-4 py-3">
          <div className="flex items-center justify-between text-[11px] font-medium text-slate-400">
            <span>Active Cases</span>
            <FolderOpen className="h-3.5 w-3.5 text-cyanIntel" aria-hidden="true" />
          </div>
          <div className="mt-1 font-mono text-2xl font-bold tabular-nums text-slate-100">
            {cases.length}
          </div>
        </div>

        <div className="rounded-md border border-hairline bg-panel px-4 py-3">
          <div className="flex items-center justify-between text-[11px] font-medium text-slate-400">
            <span>Linked Syndicates</span>
            <Network className="h-3.5 w-3.5 text-violetSyn" aria-hidden="true" />
          </div>
          <div className="mt-1 font-mono text-2xl font-bold tabular-nums text-violetSyn">
            {syndicates.length}
          </div>
        </div>

        <div
          className={cn(
            "rounded-md border px-4 py-3",
            awaitingCount > 0 ? "border-amberWarn/50 bg-amberWarn/5" : "border-hairline bg-panel"
          )}
        >
          <div className="flex items-center justify-between text-[11px] font-medium text-slate-400">
            <span>Awaiting Officer Approval</span>
            <PauseCircle
              className={cn("h-3.5 w-3.5", awaitingCount > 0 ? "text-amberWarn" : "text-slate-500")}
              aria-hidden="true"
            />
          </div>
          <div
            className={cn(
              "mt-1 font-mono text-2xl font-bold tabular-nums",
              awaitingCount > 0 ? "text-amberWarn" : "text-slate-200"
            )}
          >
            {awaitingCount}
          </div>
        </div>

        <div className="rounded-md border border-hairline bg-panel px-4 py-3">
          <div className="flex items-center justify-between text-[11px] font-medium text-slate-400">
            <span>Ledger Integrity</span>
            <ShieldCheck
              className={cn(
                "h-3.5 w-3.5",
                health?.ledger_valid === false ? "text-crimsonCrit" : "text-emeraldOk"
              )}
              aria-hidden="true"
            />
          </div>
          <div className="mt-1.5 flex items-center gap-2">
            <StatusChip
              status={health?.ledger_valid === false ? "tampered" : "valid"}
              size="xs"
            />
            <span className="font-mono text-xs tabular-nums text-slate-400">
              {health?.ledger_checked_entries ?? 0} entries
            </span>
          </div>
        </div>
      </section>

      {/* Operational Intake Panel */}
      <section aria-label="Operational Intake" className="grid gap-4 lg:grid-cols-2">
        <IntakeDropzone />
        <CaseSubmissionTabs />
      </section>

      {/* Sortable & Filterable Active Investigations Queue */}
      <section className="overflow-hidden rounded-md border border-hairline bg-panel">
        <div className="flex flex-col gap-2.5 border-b border-hairline px-4 py-3 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-sm font-semibold text-slate-100">
              Active Investigations &amp; Syndicate Queue
            </h2>
            <span className="rounded bg-elevated px-1.5 py-0.5 font-mono text-[10px] tabular-nums text-slate-400">
              {visibleCases.length}/{cases.length}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search
                className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500"
                aria-hidden="true"
              />
              <input
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter case ID, title, syndicate…"
                className="w-56 rounded border border-hairline bg-obsidian py-1 pl-8 pr-2.5 font-mono text-[11px] text-slate-100 placeholder:text-slate-500 focus:border-cyanIntel"
              />
            </div>

            <div className="flex items-center gap-1 rounded border border-hairline bg-obsidian p-0.5">
              {STATUS_FILTERS.map((f) => (
                <button
                  key={f.id}
                  type="button"
                  onClick={() => setStatusFilter(f.id)}
                  className={cn(
                    "rounded px-2 py-1 font-mono text-[10px] font-medium uppercase transition-colors",
                    statusFilter === f.id
                      ? "bg-elevated text-cyanIntel"
                      : "text-slate-400 hover:text-slate-200"
                  )}
                >
                  {f.label}
                </button>
              ))}
            </div>

            <label className="inline-flex items-center gap-1.5 rounded border border-hairline bg-obsidian px-2 py-1 font-mono text-[10px] text-slate-400">
              <ArrowUpDown className="h-3 w-3" aria-hidden="true" />
              <select
                value={sortBy}
                onChange={(e) => setSortBy(e.target.value as SortKey)}
                aria-label="Sort investigations"
                className="bg-transparent text-slate-200 focus:outline-none"
              >
                <option value="updated">Updated</option>
                <option value="score">Score</option>
                <option value="iocs">IOCs</option>
              </select>
            </label>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-hairline bg-obsidian/90 font-mono text-[10px] uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-2.5 py-2.5">Case ID</th>
                <th className="px-2.5 py-2.5">Title &amp; Classification</th>
                <th className="px-2.5 py-2.5">Status</th>
                <th className="px-2.5 py-2.5">Syndicate</th>
                <th className="px-2.5 py-2.5 text-right">IOCs</th>
                <th className="px-2.5 py-2.5 text-right">Score</th>
                <th className="hidden px-2.5 py-2.5 xl:table-cell">Updated (UTC)</th>
                <th className="px-2.5 py-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-hairline">
              {loading && cases.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-10 text-center font-mono text-xs text-slate-500">
                    Synchronizing investigation queue…
                  </td>
                </tr>
              ) : visibleCases.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-10 text-center text-xs text-slate-500">
                    {cases.length === 0
                      ? "No active investigations. Submit an APK, PDF, screenshot, URL, or IOC above to begin."
                      : "No investigations match the active filter."}
                  </td>
                </tr>
              ) : (
                visibleCases.map((c) => (
                  <tr key={c.case_id} className="transition-colors hover:bg-elevated/60">
                    <td className="whitespace-nowrap px-2.5 py-2.5 font-mono font-semibold tabular-nums text-cyanIntel">
                      <Link href={`/cases/${encodeURIComponent(c.case_id)}`} className="hover:underline">
                        {c.case_id}
                      </Link>
                    </td>
                    <td className="max-w-[230px] px-2.5 py-2.5">
                      <div className="truncate font-medium text-slate-100">{c.title}</div>
                      <div className="font-mono text-[10px] text-slate-400">
                        {humanizeLabel(c.crime_category)}
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-2.5 py-2.5">
                      <StatusChip status={c.status} size="xs" />
                    </td>
                    <td className="whitespace-nowrap px-2.5 py-2.5">
                      {c.primary_syndicate_id ? (
                        <span className="rounded border border-violetSyn/40 bg-violetSyn/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-violetSyn">
                          {c.primary_syndicate_id}
                        </span>
                      ) : (
                        <span className="font-mono text-slate-500">—</span>
                      )}
                    </td>
                    <td className="whitespace-nowrap px-2.5 py-2.5 text-right font-mono tabular-nums text-slate-200">
                      {c.ioc_count}
                    </td>
                    <td className="whitespace-nowrap px-2.5 py-2.5 text-right font-mono tabular-nums text-slate-200">
                      {c.attribution_score !== null ? `${c.attribution_score}/100` : "—"}
                    </td>
                    <td className="hidden whitespace-nowrap px-2.5 py-2.5 font-mono text-[10px] tabular-nums text-slate-400 xl:table-cell">
                      {formatUtcShort(c.updated_at_utc)}
                    </td>
                    <td className="whitespace-nowrap px-2.5 py-2.5 text-right">
                      <div className="inline-flex items-center gap-2">
                        <Link
                          href={`/cases/${encodeURIComponent(c.case_id)}/graph`}
                          className="font-mono text-[10px] uppercase text-slate-400 hover:text-violetSyn"
                        >
                          Graph
                        </Link>
                        <Link
                          href={`/cases/${encodeURIComponent(c.case_id)}`}
                          className="inline-flex items-center gap-1 font-mono text-[10px] font-semibold uppercase text-cyanIntel hover:underline"
                        >
                          Open <ArrowRight className="h-3 w-3" aria-hidden="true" />
                        </Link>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
