"use client";

import Link from "next/link";
import { ArrowRight, Network, ShieldAlert, Zap } from "lucide-react";

import type { CaseDetail, IOCRecord, OpsecLink } from "@/lib/types";
import { StatusChip } from "@/components/ui/StatusChip";

interface IocTickerCardProps {
  caseDetail: CaseDetail;
  iocs: IOCRecord[];
  topOpsec: OpsecLink | null;
}

export function IocTickerCard({ caseDetail, iocs, topOpsec }: IocTickerCardProps) {
  return (
    <div className="flex h-[520px] flex-col gap-3">
      {/* Compact Attribution KPI Card */}
      <section className="rounded-lg border border-hairline bg-panel p-3.5">
        <div className="flex items-center justify-between">
          <span className="font-mono text-[10px] uppercase tracking-widest text-slate-400">
            Attribution Snapshot
          </span>
          <StatusChip status={caseDetail.status} size="xs" />
        </div>

        <div className="mt-2.5 grid grid-cols-5 gap-2">
          <div className="col-span-2 rounded border border-hairline bg-obsidian/80 p-2.5">
            <div className="text-[10px] text-slate-400">Attribution</div>
            <div className="mt-0.5 font-mono text-xl font-bold tabular-nums text-cyanIntel">
              {caseDetail.attribution_score !== null ? `${caseDetail.attribution_score}` : "—"}
              <span className="text-xs font-normal text-slate-500">/100</span>
            </div>
          </div>
          <div className="col-span-3 rounded border border-hairline bg-obsidian/80 p-2.5">
            <div className="text-[10px] text-slate-400">Syndicate Match</div>
            <div className="mt-1 font-mono text-[11px] font-bold text-violetSyn break-words">
              {caseDetail.primary_syndicate_id || "Evaluating…"}
            </div>
          </div>
        </div>

        {topOpsec && (
          <div className="mt-2.5 rounded border border-amberWarn/40 bg-amberWarn/5 p-2.5">
            <div className="flex items-center justify-between gap-1">
              <span className="inline-flex items-center gap-1 font-mono text-[10px] font-semibold uppercase text-amberWarn">
                <ShieldAlert className="h-3 w-3" aria-hidden="true" />
                Weakest OPSEC Link
              </span>
              <span className="font-mono text-[11px] font-bold tabular-nums text-amberWarn">
                {Math.round(topOpsec.opsec_score)}/100
              </span>
            </div>
            <div className="mt-1 truncate font-mono text-xs text-slate-100">
              {topOpsec.display_label}
            </div>
            <div className="mt-0.5 font-mono text-[10px] text-slate-400">
              {topOpsec.jurisdiction_tier.replaceAll("_", " ")} · {topOpsec.linked_case_count} linked case(s)
            </div>
          </div>
        )}

        <div className="mt-2.5 flex flex-wrap gap-1.5">
          <Link
            href={`/cases/${encodeURIComponent(caseDetail.case_id)}/graph`}
            className="inline-flex flex-1 items-center justify-center gap-1 rounded border border-violetSyn/40 bg-violetSyn/10 px-2 py-1.5 font-mono text-[10px] font-semibold uppercase text-violetSyn hover:bg-violetSyn/20"
          >
            <Network className="h-3 w-3" aria-hidden="true" />
            Graph
          </Link>
          <Link
            href={`/cases/${encodeURIComponent(caseDetail.case_id)}/forensics`}
            className="inline-flex flex-1 items-center justify-center gap-1 rounded border border-cyanIntel/40 bg-cyanIntel/10 px-2 py-1.5 font-mono text-[10px] font-semibold uppercase text-cyanIntel hover:bg-cyanIntel/20"
          >
            RE / OCR
          </Link>
          <Link
            href={`/cases/${encodeURIComponent(caseDetail.case_id)}/action-plan`}
            className="inline-flex flex-1 items-center justify-center gap-1 rounded border border-emeraldOk/40 bg-emeraldOk/10 px-2 py-1.5 font-mono text-[10px] font-semibold uppercase text-emeraldOk hover:bg-emeraldOk/20"
          >
            Export <ArrowRight className="h-3 w-3" aria-hidden="true" />
          </Link>
        </div>
      </section>

      {/* Live IOC Ticker */}
      <section className="flex flex-1 min-h-0 flex-col overflow-hidden rounded-lg border border-hairline bg-panel">
        <div className="flex items-center justify-between border-b border-hairline px-3.5 py-2">
          <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-100">
            <Zap className="h-3.5 w-3.5 text-crimsonCrit" aria-hidden="true" />
            Discovered IOCs
          </span>
          <span className="font-mono text-[11px] tabular-nums text-slate-400">{iocs.length}</span>
        </div>
        <div className="flex-1 overflow-y-auto p-2.5">
          {iocs.length === 0 ? (
            <p className="py-6 text-center text-xs text-slate-500">No IOCs extracted yet.</p>
          ) : (
            <ul className="space-y-1.5">
              {iocs.slice(0, 40).map((ioc) => (
                <li
                  key={ioc.ioc_id}
                  className="rounded border border-hairline bg-obsidian/70 px-2.5 py-1.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[9px] font-bold uppercase tracking-wide text-cyanIntel">
                      {ioc.ioc_type.replaceAll("_", " ")}
                    </span>
                    <StatusChip status={ioc.provider_mode} size="xs" />
                  </div>
                  <div className="mt-0.5 truncate font-mono text-[11px] text-slate-100" title={ioc.display_value}>
                    {ioc.display_value}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>
      </section>
    </div>
  );
}
