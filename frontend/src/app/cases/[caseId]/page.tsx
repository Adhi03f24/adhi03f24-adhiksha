"use client";

import { use, useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { ArrowRight, Download, Network, Play, Square } from "lucide-react";

import { api } from "@/lib/api";
import { useCaseStream } from "@/lib/ws";
import type { CaseDetail, GraphResponse, IOCRecord } from "@/lib/types";
import { humanizeLabel } from "@/lib/utils";
import { AgentStreamPanel } from "@/components/war-room/AgentStreamPanel";
import { HitlApprovalBanner } from "@/components/war-room/HitlApprovalBanner";
import { IocTickerCard } from "@/components/war-room/IocTickerCard";
import { PipelineStepper } from "@/components/war-room/PipelineStepper";
import { HashPill } from "@/components/ui/HashPill";
import { StatusChip } from "@/components/ui/StatusChip";

export default function CaseWarRoomPage({
  params,
}: {
  params: Promise<{ caseId: string }>;
}) {
  const { caseId: rawCaseId } = use(params);
  const caseId = decodeURIComponent(rawCaseId);

  const [detail, setDetail] = useState<CaseDetail | null>(null);
  const [iocs, setIocs] = useState<IOCRecord[]>([]);
  const [graph, setGraph] = useState<GraphResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);

  const fetchAll = useCallback(async () => {
    try {
      const [c, i, g] = await Promise.all([
        api.getCase(caseId),
        api.getCaseIocs(caseId),
        api.getCaseGraph(caseId, 2, true),
      ]);
      setDetail(c);
      setIocs(i.items);
      setGraph(g);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load case.");
    }
  }, [caseId]);

  const { events, connectionState, lastSeq } = useCaseStream(caseId, (evt) => {
    if (
      evt.type === "case.status_changed" ||
      evt.type === "hitl.interrupt_required" ||
      evt.type === "ioc.discovered" ||
      evt.type === "graph.updated" ||
      evt.type === "report.ready" ||
      evt.type === "run.completed"
    ) {
      void fetchAll();
    }
  });

  const isTerminalStatus =
    detail?.status === "completed" ||
    detail?.status === "failed" ||
    detail?.status === "cancelled";

  useEffect(() => {
    void fetchAll();
  }, [fetchAll]);

  useEffect(() => {
    if (isTerminalStatus) return;
    let timer: ReturnType<typeof setInterval> | null = null;
    const startPolling = () => {
      if (timer || document.hidden) return;
      timer = setInterval(() => {
        if (!document.hidden) void fetchAll();
      }, 4000);
    };
    const stopPolling = () => {
      if (timer) {
        clearInterval(timer);
        timer = null;
      }
    };
    const handleVisibility = () => {
      if (document.hidden) {
        stopPolling();
      } else {
        void fetchAll();
        startPolling();
      }
    };
    startPolling();
    document.addEventListener("visibilitychange", handleVisibility);
    return () => {
      stopPolling();
      document.removeEventListener("visibilitychange", handleVisibility);
    };
  }, [fetchAll, isTerminalStatus]);

  const { completedAgents, activeAgent } = useMemo(() => {
    const done = new Set<string>();
    const started = new Set<string>();
    let lastActive: string | null = null;
    for (const e of events) {
      if (e.type === "agent.started") {
        started.add(e.agent);
        lastActive = e.agent;
      } else if (e.type === "agent.completed") {
        done.add(e.agent);
        if (lastActive === e.agent) lastActive = null;
      }
    }
    return { completedAgents: done, activeAgent: lastActive };
  }, [events]);

  const handleRun = async () => {
    setActionMsg(null);
    try {
      await api.runCase(caseId);
      setActionMsg("Investigation queued.");
      await fetchAll();
    } catch (err) {
      setActionMsg(err instanceof Error ? err.message : "Unable to start run.");
    }
  };

  const handleCancel = async () => {
    try {
      await api.cancelCase(caseId);
      setActionMsg("Cancel signal sent.");
      await fetchAll();
    } catch (err) {
      setActionMsg(err instanceof Error ? err.message : "Unable to cancel run.");
    }
  };

  if (error && !detail) {
    return (
      <div className="mx-auto max-w-3xl rounded-lg border border-crimsonCrit/50 bg-crimsonCrit/10 p-6 text-sm text-crimsonCrit">
        <h1 className="font-mono font-bold uppercase">Case Not Available</h1>
        <p className="mt-1">{error}</p>
        <Link href="/" className="mt-3 inline-block font-mono text-xs text-cyanIntel underline">
          Return to Overview
        </Link>
      </div>
    );
  }

  if (!detail) {
    return (
      <div className="mx-auto max-w-7xl py-16 text-center font-mono text-xs text-slate-400">
        Loading War Room telemetry for {caseId}…
      </div>
    );
  }

  const topOpsec = graph?.weakest_opsec_links?.[0] ?? null;

  return (
    <div className="mx-auto max-w-7xl space-y-4">
      {/* Header */}
      <div className="flex flex-col gap-3 rounded-lg border border-hairline bg-panel p-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-xs font-bold text-cyanIntel">{detail.case_id}</span>
            <StatusChip status={detail.status} size="xs" />
            <StatusChip status={detail.execution_mode} size="xs" />
            <span className="rounded border border-hairline bg-obsidian px-2 py-0.5 font-mono text-[10px] text-slate-300">
              {humanizeLabel(detail.crime_category)}
            </span>
          </div>
          <h1 className="mt-1 truncate text-xl font-bold text-slate-100">{detail.title}</h1>
          <div className="mt-1 flex flex-wrap items-center gap-3 font-mono text-[11px] text-slate-400">
            <span>Officer: {detail.officer_id}</span>
            <span>Artifacts: {detail.artifacts.length}</span>
            <HashPill prefix="HEAD" value={detail.ledger_head_hash} head={8} tail={6} />
          </div>
        </div>

        <div className="flex shrink-0 flex-wrap gap-2">
          {(detail.status === "created" || detail.status === "failed" || detail.status === "cancelled") && (
            <button
              type="button"
              onClick={() => void handleRun()}
              className="inline-flex items-center gap-1.5 rounded border border-cyanIntel/60 bg-cyanIntel/15 px-3 py-1.5 font-mono text-xs font-semibold uppercase text-cyanIntel hover:bg-cyanIntel/25"
            >
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
              Run Pipeline
            </button>
          )}
          {detail.status === "partial" && (
            <button
              type="button"
              onClick={() => {
                void api
                  .recoverResumeCase(caseId)
                  .then(() => {
                    setActionMsg("Resuming case from latest LangGraph checkpoint…");
                    void fetchAll();
                  })
                  .catch((err) => {
                    setActionMsg(err instanceof Error ? err.message : "Recovery failed.");
                  });
              }}
              className="inline-flex items-center gap-1.5 rounded border border-amberWarn/60 bg-amberWarn/15 px-3 py-1.5 font-mono text-xs font-semibold uppercase text-amberWarn hover:bg-amberWarn/25"
            >
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
              Resume from Checkpoint
            </button>
          )}
          {(detail.status === "running" || detail.status === "queued") && (
            <button
              type="button"
              onClick={() => void handleCancel()}
              className="inline-flex items-center gap-1.5 rounded border border-crimsonCrit/50 bg-crimsonCrit/10 px-3 py-1.5 font-mono text-xs font-semibold uppercase text-crimsonCrit hover:bg-crimsonCrit/20"
            >
              <Square className="h-3.5 w-3.5" aria-hidden="true" />
              Cancel
            </button>
          )}
          <Link
            href={`/cases/${encodeURIComponent(caseId)}/action-plan`}
            className="inline-flex items-center gap-1.5 rounded border border-emeraldOk/50 bg-emeraldOk/10 px-3 py-1.5 font-mono text-xs font-semibold uppercase text-emeraldOk hover:bg-emeraldOk/20"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            Reports &amp; Notices
          </Link>
        </div>
      </div>

      {actionMsg && (
        <div className="rounded border border-cyanIntel/40 bg-cyanIntel/10 px-3 py-1.5 font-mono text-xs text-cyanIntel">
          {actionMsg}
        </div>
      )}

      {/* Split-Pane War Room: Left = Stepper + Live Stream, Right = Officer Gate + IOC Ticker */}
      <div className="grid gap-4 xl:grid-cols-12">
        <div className="space-y-4 xl:col-span-8">
          <PipelineStepper
            status={detail.status}
            pendingGate={detail.pending_hitl_gate}
            completedAgents={completedAgents}
            activeAgent={activeAgent}
          />
          <AgentStreamPanel
            events={events}
            connectionState={connectionState}
            lastSeq={lastSeq}
          />
        </div>

        <div className="space-y-4 xl:col-span-4">
          {detail.status === "awaiting_approval" && detail.pending_hitl_gate && (
            <HitlApprovalBanner
              key={detail.pending_hitl_gate.gate_name}
              caseId={caseId}
              gate={detail.pending_hitl_gate}
              onResumed={() => void fetchAll()}
            />
          )}
          <IocTickerCard caseDetail={detail} iocs={iocs} topOpsec={topOpsec} />
        </div>
      </div>

      {/* Bottom Quick-Link Strip */}
      <section className="grid gap-3 md:grid-cols-3">
        <Link
          href={`/cases/${encodeURIComponent(caseId)}/graph`}
          className="group flex items-center justify-between rounded-lg border border-hairline bg-panel p-4 transition-colors hover:border-violetSyn/50"
        >
          <div>
            <div className="flex items-center gap-2 font-mono text-xs font-semibold text-violetSyn">
              <Network className="h-4 w-4" aria-hidden="true" />
              Interactive Syndicate Graph
            </div>
            <p className="mt-1 text-xs text-slate-400">
              {graph?.nodes.length ?? 0} nodes · {graph?.edges.length ?? 0} edges ·{" "}
              {graph?.clusters.length ?? 0} cluster(s)
            </p>
          </div>
          <ArrowRight className="h-4 w-4 text-slate-500 transition-transform group-hover:translate-x-0.5 group-hover:text-violetSyn" aria-hidden="true" />
        </Link>

        <Link
          href={`/cases/${encodeURIComponent(caseId)}/forensics`}
          className="group flex items-center justify-between rounded-lg border border-hairline bg-panel p-4 transition-colors hover:border-cyanIntel/50"
        >
          <div>
            <div className="font-mono text-xs font-semibold text-cyanIntel">
              RE / Screenshot OCR / OSINT
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Permissions, C2s, redirect chain, OCR UTRs, and Prompt-Injection Firewall logs
            </p>
          </div>
          <ArrowRight className="h-4 w-4 text-slate-500 transition-transform group-hover:translate-x-0.5 group-hover:text-cyanIntel" aria-hidden="true" />
        </Link>

        <Link
          href={`/cases/${encodeURIComponent(caseId)}/action-plan`}
          className="group flex items-center justify-between rounded-lg border border-hairline bg-panel p-4 transition-colors hover:border-emeraldOk/50"
        >
          <div>
            <div className="font-mono text-xs font-semibold text-emeraldOk">
              Unmasking Plan &amp; Legal Export
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Ranked leads, draft BNSS Sec 94 notices, BSA Sec 63 PDF, JSON &amp; STIX 2.1
            </p>
          </div>
          <ArrowRight className="h-4 w-4 text-slate-500 transition-transform group-hover:translate-x-0.5 group-hover:text-emeraldOk" aria-hidden="true" />
        </Link>
      </section>
    </div>
  );
}
