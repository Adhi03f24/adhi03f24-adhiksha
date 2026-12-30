"use client";

import Link from "next/link";
import { ArrowUpRight, Info, ShieldAlert, X } from "lucide-react";

import type { NodeDetailResponse, OpsecLink } from "@/lib/types";
import { HashPill } from "@/components/ui/HashPill";
import { StatusChip } from "@/components/ui/StatusChip";

interface NodeEvidenceDrawerProps {
  detail: NodeDetailResponse | null;
  loading: boolean;
  opsecMatch: OpsecLink | null;
  onClose: () => void;
}

export function NodeEvidenceDrawer({
  detail,
  loading,
  opsecMatch,
  onClose,
}: NodeEvidenceDrawerProps) {
  return (
    <aside className="flex w-full flex-col overflow-hidden rounded-lg border border-hairline bg-panel lg:w-80 lg:shrink-0">
      <div className="flex items-center justify-between border-b border-hairline px-3.5 py-2.5">
        <span className="inline-flex items-center gap-1.5 font-mono text-xs font-bold uppercase tracking-wider text-slate-100">
          <Info className="h-3.5 w-3.5 text-cyanIntel" aria-hidden="true" />
          Forensic Evidence
        </span>
        {detail && (
          <button
            type="button"
            onClick={onClose}
            aria-label="Close evidence drawer"
            className="rounded p-1 text-slate-400 hover:bg-elevated hover:text-slate-100"
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        )}
      </div>

      <div className="flex-1 overflow-y-auto p-3.5 text-xs">
        {loading ? (
          <p className="py-10 text-center font-mono text-slate-400">Querying graph evidence…</p>
        ) : !detail ? (
          <p className="py-10 text-center text-slate-500">
            Click any node in the Cytoscape.js canvas to inspect canonical hashes, properties, linked cases, and cited tool calls.
          </p>
        ) : (
          <div className="space-y-4">
            <div>
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="rounded border border-cyanIntel/40 bg-cyanIntel/10 px-1.5 py-0.5 font-mono text-[10px] font-bold uppercase text-cyanIntel">
                  {detail.node.label}
                </span>
                <StatusChip status={detail.node.provider_mode} size="xs" />
              </div>
              <div className="mt-1.5 break-all font-mono text-sm font-semibold text-slate-100">
                {detail.node.display_label}
              </div>
              <div className="mt-1">
                <HashPill prefix="ID" value={detail.node.node_id} head={14} tail={8} />
              </div>
            </div>

            {opsecMatch && (
              <div className="rounded-md border border-amberWarn/50 bg-amberWarn/10 p-2.5">
                <div className="flex items-center justify-between font-mono text-[10px] font-bold uppercase text-amberWarn">
                  <span className="inline-flex items-center gap-1">
                    <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                    OPSEC Score
                  </span>
                  <span className="tabular-nums">{Math.round(opsecMatch.opsec_score)}/100</span>
                </div>
                <p className="mt-1 text-[11px] text-slate-200">{opsecMatch.rationale}</p>
              </div>
            )}

            <div>
              <div className="mb-1 font-mono text-[10px] uppercase tracking-wider text-slate-400">
                Linked Cases ({detail.node.case_ids.length})
              </div>
              <div className="flex flex-wrap gap-1.5">
                {detail.node.case_ids.map((cid) => (
                  <Link
                    key={cid}
                    href={`/cases/${encodeURIComponent(cid)}`}
                    className="inline-flex items-center gap-1 rounded border border-hairline bg-obsidian px-2 py-0.5 font-mono text-[10px] text-cyanIntel hover:border-cyanIntel/60"
                  >
                    {cid}
                    <ArrowUpRight className="h-2.5 w-2.5" aria-hidden="true" />
                  </Link>
                ))}
              </div>
            </div>

            <div>
              <div className="mb-1 font-mono text-[10px] uppercase tracking-wider text-slate-400">
                Node Properties
              </div>
              <dl className="divide-y divide-hairline rounded border border-hairline bg-obsidian/70">
                {Object.entries(detail.node.properties).length === 0 ? (
                  <div className="px-2.5 py-2 text-[11px] text-slate-500">No extra properties.</div>
                ) : (
                  Object.entries(detail.node.properties).map(([k, v]) => (
                    <div key={k} className="px-2.5 py-1.5">
                      <dt className="font-mono text-[10px] text-slate-400">{k}</dt>
                      <dd className="mt-0.5 break-all font-mono text-[11px] text-slate-100">
                        {typeof v === "object" ? JSON.stringify(v) : String(v)}
                      </dd>
                    </div>
                  ))
                )}
              </dl>
            </div>

            <div>
              <div className="mb-1 font-mono text-[10px] uppercase tracking-wider text-slate-400">
                Connected Edges ({detail.edges.length})
              </div>
              <ul className="space-y-1">
                {detail.edges.slice(0, 15).map((e) => (
                  <li
                    key={e.edge_id}
                    className="rounded border border-hairline bg-obsidian/60 px-2 py-1 font-mono text-[10px] text-slate-300"
                  >
                    <span className="text-violetSyn">{e.label}</span> · w={e.weight.toFixed(2)} ·{" "}
                    <span className="text-slate-400">{e.confidence}</span>
                  </li>
                ))}
              </ul>
            </div>

            {detail.cited_tool_call_ids.length > 0 && (
              <div>
                <div className="mb-1 font-mono text-[10px] uppercase tracking-wider text-slate-400">
                  Cited Tool Calls
                </div>
                <div className="flex flex-wrap gap-1">
                  {detail.cited_tool_call_ids.map((tc) => (
                    <HashPill key={tc} value={tc} head={10} tail={4} />
                  ))}
                </div>
              </div>
            )}

            <Link
              href="/ledger"
              className="inline-flex w-full items-center justify-center gap-1 rounded border border-emeraldOk/40 bg-emeraldOk/10 px-3 py-1.5 font-mono text-[11px] font-semibold uppercase text-emeraldOk hover:bg-emeraldOk/20"
            >
              Verify in Immutable Ledger
              <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
            </Link>
          </div>
        )}
      </div>
    </aside>
  );
}
