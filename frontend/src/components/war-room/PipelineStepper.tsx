"use client";

import { CheckCircle2, PauseCircle, PlayCircle, Radio } from "lucide-react";

import type { CaseStatus, HitlGateRecord } from "@/lib/types";
import { cn } from "@/lib/utils";

const STAGES = [
  { key: "intake", label: "Intake & OCR", short: "Intake" },
  { key: "re", label: "RE Lab", short: "RE Lab" },
  { key: "hitl1", label: "HITL Gate #1", short: "Gate 1" },
  { key: "osint", label: "OSINT Pivot", short: "OSINT" },
  { key: "graph", label: "Syndicate Graph", short: "Graph" },
  { key: "hitl2", label: "HITL Gate #2", short: "Gate 2" },
  { key: "action", label: "Action & Export", short: "Action" },
] as const;

interface PipelineStepperProps {
  status: CaseStatus;
  pendingGate: HitlGateRecord | null;
  completedAgents: Set<string>;
  activeAgent: string | null;
}

export function PipelineStepper({
  status,
  pendingGate,
  completedAgents,
  activeAgent,
}: PipelineStepperProps) {
  const isDoneAll = status === "completed" || status === "partial";

  const getStageState = (key: string): "done" | "paused" | "active" | "pending" => {
    const atGate2 = pendingGate?.gate_name === "legal_notice_approval_gate";
    const pastOsint = atGate2 || completedAgents.has("graph_agent") || isDoneAll;

    if (key === "intake") {
      if (completedAgents.has("intake_agent") || pendingGate !== null || pastOsint) return "done";
      if (activeAgent === "intake_agent" || status === "running") return "active";
    }
    if (key === "re") {
      if (completedAgents.has("re_agent") || pendingGate !== null || pastOsint) return "done";
      if (activeAgent === "re_agent") return "active";
    }
    if (key === "hitl1") {
      if (pendingGate?.gate_name === "osint_approval_gate") return "paused";
      if (completedAgents.has("osint_agent") || pastOsint) return "done";
    }
    if (key === "osint") {
      if (completedAgents.has("osint_agent") || pastOsint) return "done";
      if (activeAgent === "osint_agent") return "active";
    }
    if (key === "graph") {
      if (pastOsint) return "done";
      if (activeAgent === "graph_agent") return "active";
    }
    if (key === "hitl2") {
      if (atGate2) return "paused";
      if (completedAgents.has("action_agent") || isDoneAll) return "done";
    }
    if (key === "action") {
      if (completedAgents.has("action_agent") || isDoneAll) return "done";
      if (activeAgent === "action_agent") return "active";
    }
    return "pending";
  };

  return (
    <nav aria-label="Investigation pipeline progress" className="overflow-x-auto rounded-lg border border-hairline bg-panel p-2.5">
      <ol className="flex min-w-0 items-center justify-between gap-1">
        {STAGES.map((stage, idx) => {
          const st = getStageState(stage.key);
          return (
            <li key={stage.key} className="flex min-w-0 flex-1 items-center gap-1">
              <div
                className={cn(
                  "flex min-w-0 flex-1 items-center gap-1.5 rounded-md border px-2 py-1.5 transition-colors",
                  st === "done" && "border-emeraldOk/40 bg-emeraldOk/10 text-emeraldOk",
                  st === "paused" && "animate-amber-pulse border-amberWarn/60 bg-amberWarn/15 text-amberWarn",
                  st === "active" && "animate-tactical-pulse border-cyanIntel/60 bg-cyanIntel/15 text-cyanIntel",
                  st === "pending" && "border-hairline bg-obsidian/70 text-slate-500"
                )}
              >
                {st === "done" && <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />}
                {st === "paused" && <PauseCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />}
                {st === "active" && <Radio className="h-3.5 w-3.5 shrink-0 animate-pulse" aria-hidden="true" />}
                {st === "pending" && <PlayCircle className="h-3.5 w-3.5 shrink-0 opacity-40" aria-hidden="true" />}
                <span className="truncate font-mono text-[10px] font-semibold">
                  <span className="2xl:hidden">{stage.short}</span>
                  <span className="hidden 2xl:inline">{stage.label}</span>
                </span>
              </div>
              {idx < STAGES.length - 1 && (
                <div
                  className={cn(
                    "h-px w-1.5 shrink-0",
                    st === "done" ? "bg-emeraldOk/60" : "bg-hairline"
                  )}
                  aria-hidden="true"
                />
              )}
            </li>
          );
        })}
      </ol>
    </nav>
  );
}
