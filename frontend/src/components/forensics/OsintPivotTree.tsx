"use client";

import { useMemo } from "react";

import type { DataGapItem, OSINTPivotResult } from "@/lib/types";
import { HashPill } from "@/components/ui/HashPill";
import { StatusChip } from "@/components/ui/StatusChip";

export function OsintPivotTree({
  pivots,
  dataGaps,
}: {
  pivots: OSINTPivotResult[];
  dataGaps: DataGapItem[];
}) {
  const byDepth = useMemo(() => {
    const map = new Map<number, OSINTPivotResult[]>();
    for (const p of pivots) {
      const list = map.get(p.pivot_depth) ?? [];
      list.push(p);
      map.set(p.pivot_depth, list);
    }
    return Array.from(map.entries()).sort((a, b) => a[0] - b[0]);
  }, [pivots]);

  return (
    <div className="space-y-4">
      {byDepth.length === 0 ? (
        <div className="rounded-lg border border-hairline bg-obsidian/60 p-8 text-center text-xs text-slate-500">
          No OSINT pivots executed (gate may have been skipped or pending approval).
        </div>
      ) : (
        byDepth.map(([depth, items]) => (
          <details key={depth} open className="overflow-hidden rounded-lg border border-hairline bg-panel">
            <summary className="flex cursor-pointer items-center justify-between bg-obsidian/70 px-4 py-2.5 font-mono text-xs font-bold uppercase tracking-wider text-cyanIntel">
              <span>Pivot Depth {depth}</span>
              <span className="tabular-nums text-slate-400">{items.length} queries</span>
            </summary>
            <ul className="divide-y divide-hairline">
              {items.map((p) => (
                <li key={p.pivot_id} className="space-y-1 p-3.5 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono font-semibold text-slate-100">{p.tool_name}</span>
                      <span className="rounded bg-elevated px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                        {p.query_ioc_value}
                      </span>
                      <StatusChip status={p.provider_mode} size="xs" />
                    </div>
                    <div className="flex items-center gap-2 font-mono text-[10px] text-slate-400">
                      <span className="tabular-nums">{p.duration_ms}ms</span>
                      <HashPill prefix="SHA" value={p.raw_evidence_sha256} head={6} tail={4} />
                    </div>
                  </div>
                  <p className="text-slate-300">{p.summary}</p>
                </li>
              ))}
            </ul>
          </details>
        ))
      )}

      {dataGaps.length > 0 && (
        <div className="rounded-lg border border-amberWarn/40 bg-amberWarn/5 p-4">
          <h3 className="font-mono text-xs font-bold uppercase tracking-wider text-amberWarn">
            Recorded Intelligence Gaps &amp; Fail-Closed States ({dataGaps.length})
          </h3>
          <ul className="mt-2 space-y-1.5 text-xs">
            {dataGaps.map((g, i) => {
              const upper = `${g.source} ${g.reason}`.toUpperCase();
              const friendlyTag = upper.includes("SANDBOX_UNAVAILABLE")
                ? "Isolated Docker Sandbox Required (Fail-Closed)"
                : upper.includes("ADAPTER_UNCONFIGURED") ||
                    upper.includes("API_KEY_UNCONFIGURED") ||
                    upper.includes("NOT CONFIGURED")
                  ? "Adapter Ready — Awaiting Authorized Agency Key"
                  : upper.includes("PACKER_DETECTOR") || upper.includes("COMMERCIAL PACKER")
                    ? "Dynamic Unpacking Handoff Recommended"
                    : null;
              return (
                <li key={i} className="rounded border border-hairline bg-obsidian/70 px-3 py-2">
                  <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px]">
                    <span className="text-slate-100">{friendlyTag ?? g.source}</span>
                    <StatusChip status={g.impact} size="xs" />
                  </div>
                  <p className="mt-0.5 text-slate-300">{g.reason}</p>
                  <p className="mt-0.5 text-[11px] text-slate-400">
                    {friendlyTag ? `${g.source} · ` : ""}Action: {g.remediation_hint}
                  </p>
                </li>
              );
            })}
          </ul>
        </div>
      )}
    </div>
  );
}
