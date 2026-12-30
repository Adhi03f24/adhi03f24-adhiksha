"use client";

import { AlertTriangle, ShieldAlert } from "lucide-react";

import type { AttributionHypothesis, OpsecLink } from "@/lib/types";
import { HashPill } from "@/components/ui/HashPill";
import { StatusChip } from "@/components/ui/StatusChip";

export function HypothesisCard({
  hypothesis,
  topOpsec,
}: {
  hypothesis: AttributionHypothesis | null;
  topOpsec: OpsecLink | null;
}) {
  if (!hypothesis) {
    return (
      <section className="rounded-lg border border-hairline bg-panel p-6 text-center text-xs text-slate-500">
        Attribution hypothesis will appear here once the action agent finishes synthesizing verified findings.
      </section>
    );
  }

  const score = hypothesis.score_0_to_100;
  const radius = 38;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (Math.max(0, Math.min(100, score)) / 100) * circumference;
  const strokeColor = score >= 80 ? "#10B981" : score >= 55 ? "#22D3EE" : "#F59E0B";

  return (
    <section className="space-y-4 rounded-lg border border-hairline bg-panel p-4">
      {hypothesis.uses_simulated_evidence && (
        <div
          role="alert"
          className="flex items-center gap-2 rounded border border-amberWarn/50 bg-amberWarn/10 px-3 py-2 text-xs text-amberWarn"
        >
          <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>
            <strong>SIMULATED / DEMO EVIDENCE:</strong> One or more citations in this hypothesis came from synthetic demo fixtures or mock government adapters. Do not ingest into live blocklists.
          </span>
        </div>
      )}

      <div className="flex flex-col gap-4 sm:flex-row sm:items-center">
        {/* Radial SVG Score Gauge */}
        <div className="relative flex h-24 w-24 shrink-0 items-center justify-center">
          <svg className="h-24 w-24 -rotate-90" viewBox="0 0 100 100" aria-hidden="true">
            <circle cx="50" cy="50" r={radius} fill="none" stroke="#1E293B" strokeWidth="8" />
            <circle
              cx="50"
              cy="50"
              r={radius}
              fill="none"
              stroke={strokeColor}
              strokeWidth="8"
              strokeLinecap="round"
              strokeDasharray={circumference}
              strokeDashoffset={offset}
            />
          </svg>
          <div className="absolute inset-0 flex flex-col items-center justify-center font-mono">
            <span className="text-xl font-bold tabular-nums text-slate-100">{score}</span>
            <span className="text-[9px] uppercase text-slate-400">/100</span>
          </div>
        </div>

        <div className="min-w-0 flex-1 space-y-2">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="font-mono text-xs font-bold uppercase tracking-wider text-cyanIntel">
              Attribution Hypothesis
            </h2>
            <StatusChip status={hypothesis.confidence_level} size="xs" />
          </div>
          <p className="text-sm leading-relaxed text-slate-100">{hypothesis.statement}</p>
          {hypothesis.supporting_tool_call_ids.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="font-mono text-[10px] uppercase text-slate-500">Citations:</span>
              {hypothesis.supporting_tool_call_ids.map((tc) => (
                <HashPill key={tc} value={tc} head={10} tail={4} />
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Weakest OPSEC Link Spotlight */}
      <div className="rounded-md border border-amberWarn/50 bg-amberWarn/10 p-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="inline-flex items-center gap-1.5 font-mono text-xs font-bold uppercase text-amberWarn">
            <ShieldAlert className="h-4 w-4" aria-hidden="true" />
            Weakest OPSEC Link Spotlight
          </span>
          {topOpsec && (
            <span className="font-mono text-xs font-bold tabular-nums text-amberWarn">
              Score {Math.round(topOpsec.opsec_score)}/100 · {topOpsec.jurisdiction_tier.replaceAll("_", " ")}
            </span>
          )}
        </div>
        <p className="mt-1.5 text-xs text-slate-100">
          {topOpsec ? `${topOpsec.display_label} — ${topOpsec.rationale}` : hypothesis.opsec_mistake_summary}
        </p>
      </div>
    </section>
  );
}
