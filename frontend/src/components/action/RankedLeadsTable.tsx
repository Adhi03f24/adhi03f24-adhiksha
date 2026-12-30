"use client";

import type { RankedLead } from "@/lib/types";
import { HashPill } from "@/components/ui/HashPill";
import { StatusChip } from "@/components/ui/StatusChip";

export function RankedLeadsTable({ leads }: { leads: RankedLead[] }) {
  return (
    <section className="overflow-hidden rounded-lg border border-hairline bg-panel">
      <div className="flex items-center justify-between border-b border-hairline px-4 py-3">
        <h2 className="text-sm font-semibold text-slate-100">
          Ranked &ldquo;Next-Best-Lead&rdquo; Unmasking Action Plan
        </h2>
        <span className="font-mono text-[11px] tabular-nums text-slate-400">
          {leads.length} lead(s)
        </span>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-hairline bg-obsidian/80 font-mono text-[10px] uppercase tracking-wider text-slate-400">
            <tr>
              <th className="px-3 py-2.5">#</th>
              <th className="px-3 py-2.5">Target Entity</th>
              <th className="px-3 py-2.5">Legal Recipient</th>
              <th className="px-3 py-2.5">Statutory Basis</th>
              <th className="px-3 py-2.5">Expected Unmasking</th>
              <th className="px-3 py-2.5">Effort</th>
              <th className="px-3 py-2.5">Evidence</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-hairline">
            {leads.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                  No ranked leads generated yet.
                </td>
              </tr>
            ) : (
              leads.map((lead) => (
                <tr key={`${lead.rank}-${lead.target_value}`} className="hover:bg-elevated/50">
                  <td className="px-3 py-2.5 font-mono font-bold tabular-nums text-amberWarn">
                    #{lead.rank}
                  </td>
                  <td className="px-3 py-2.5">
                    <div className="font-mono text-[10px] uppercase text-cyanIntel">
                      {lead.target_entity_type}
                    </div>
                    <div className="font-mono text-[11px] font-semibold text-slate-100">
                      {lead.target_value}
                    </div>
                    <div className="mt-0.5"><StatusChip status={lead.provider_mode} size="xs" /></div>
                  </td>
                  <td className="px-3 py-2.5 text-slate-200">{lead.legal_recipient}</td>
                  <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] text-emeraldOk">
                    {lead.legal_basis}
                  </td>
                  <td className="max-w-xs px-3 py-2.5 text-slate-300">
                    {lead.expected_unmasking_value}
                  </td>
                  <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[10px] uppercase text-slate-300">
                    {lead.effort_tier === "low_24h"
                      ? "24h"
                      : lead.effort_tier === "medium_3_7d"
                        ? "3–7d"
                        : "MLAT"}
                  </td>
                  <td className="px-3 py-2.5">
                    <div className="flex flex-wrap gap-1">
                      {lead.cited_tool_call_ids.slice(0, 2).map((tc) => (
                        <HashPill key={tc} value={tc} head={8} tail={4} />
                      ))}
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
