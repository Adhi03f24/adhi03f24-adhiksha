"use client";

import { useMemo, useState } from "react";
import { AlertTriangle, ChevronRight, Radio, ShieldAlert, Terminal, Wrench } from "lucide-react";

import type { WSEventEnvelope } from "@/lib/types";
import { cn, formatUtcShort } from "@/lib/utils";
import { HashPill } from "@/components/ui/HashPill";
import { SafeCodeBlock } from "@/components/ui/SafeCodeBlock";
import { StatusChip } from "@/components/ui/StatusChip";

interface AgentStreamPanelProps {
  events: WSEventEnvelope[];
  connectionState: "connecting" | "open" | "reconnecting" | "closed";
  lastSeq: number;
}

const FILTERS = [
  { id: "all", label: "All" },
  { id: "tools", label: "Tools" },
  { id: "hitl", label: "HITL" },
  { id: "security", label: "Firewall" },
  { id: "graph", label: "Graph & Action" },
] as const;

export function AgentStreamPanel({ events, connectionState, lastSeq }: AgentStreamPanelProps) {
  const [filter, setFilter] = useState<(typeof FILTERS)[number]["id"]>("all");

  const filtered = useMemo(() => {
    if (filter === "all") return events;
    return events.filter((e) => {
      if (filter === "tools") return e.type.startsWith("tool.") || e.type.startsWith("osint.");
      if (filter === "hitl") return e.type.startsWith("hitl.");
      if (filter === "security") return e.type.startsWith("security.");
      if (filter === "graph")
        return (
          e.type.startsWith("graph.") ||
          e.type.startsWith("syndicate.") ||
          e.type.startsWith("action.") ||
          e.type.startsWith("report.")
        );
      return true;
    });
  }, [events, filter]);

  return (
    <section className="flex h-[560px] flex-col overflow-hidden rounded-md border border-hairline bg-panel">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-hairline px-3.5 py-2.5">
        <div className="flex items-center gap-2">
          <Terminal className="h-4 w-4 text-cyanIntel" aria-hidden="true" />
          <h2 className="text-sm font-semibold text-slate-100">Live Agent &amp; Tool Telemetry</h2>
          <span
            className={cn(
              "inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase tabular-nums",
              connectionState === "open"
                ? "border-emeraldOk/40 bg-emeraldOk/10 text-emeraldOk"
                : "border-amberWarn/40 bg-amberWarn/10 text-amberWarn"
            )}
          >
            <Radio
              className={cn("h-2.5 w-2.5", connectionState === "open" && "animate-pulse")}
              aria-hidden="true"
            />
            {connectionState} · seq #{lastSeq}
          </span>
        </div>

        <div className="flex flex-wrap gap-1">
          {FILTERS.map((f) => (
            <button
              key={f.id}
              type="button"
              onClick={() => setFilter(f.id)}
              className={cn(
                "rounded border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase transition-colors",
                filter === f.id
                  ? "border-cyanIntel/60 bg-cyanIntel/15 text-cyanIntel"
                  : "border-hairline bg-obsidian text-slate-400 hover:text-slate-200"
              )}
            >
              {f.label}
            </button>
          ))}
        </div>
      </div>

      {/* Explicit WebSocket Reconnect Banner */}
      {connectionState === "reconnecting" && (
        <div
          role="status"
          className="flex items-center gap-2 border-b border-amberWarn/40 bg-amberWarn/10 px-3.5 py-1.5 font-mono text-[11px] text-amberWarn"
        >
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>
            WebSocket interrupted — reconnecting with <code className="text-slate-100">?last_seq={lastSeq}</code> replay (zero dropped events).
          </span>
        </div>
      )}

      <div className="flex-1 overflow-y-auto p-3 font-mono text-xs">
        {filtered.length === 0 ? (
          <div className="flex h-full items-center justify-center text-center text-slate-500">
            Waiting for telemetry events on stream (?last_seq={lastSeq})…
          </div>
        ) : (
          <ol className="space-y-1.5">
            {filtered.map((evt) => {
              const errCode =
                typeof evt.payload?.error_code === "string"
                  ? evt.payload.error_code.toUpperCase()
                  : "";
              const rawMsg =
                typeof evt.payload?.message === "string"
                  ? evt.payload.message
                  : typeof evt.payload?.error === "string"
                    ? evt.payload.error
                    : "";
              const combined = `${errCode} ${rawMsg}`.toUpperCase();
              const isSandboxGated =
                evt.type === "tool.failed" && combined.includes("SANDBOX_UNAVAILABLE");
              const isUnconfiguredAdapter =
                evt.type === "tool.failed" &&
                (combined.includes("ADAPTER_UNCONFIGURED") ||
                  combined.includes("API_KEY_UNCONFIGURED") ||
                  combined.includes("NOT CONFIGURED"));
              const isSsrfBlocked =
                evt.type === "tool.failed" && combined.includes("SSRF_BLOCKED");
              const isIntentionalGate =
                isSandboxGated || isUnconfiguredAdapter || isSsrfBlocked;
              const isAlert =
                evt.type === "security.injection_detected" ||
                evt.type === "run.error" ||
                (evt.type === "tool.failed" && !isIntentionalGate);
              const isHitl = evt.type.startsWith("hitl.");
              const providerMode =
                typeof evt.payload?.provider_mode === "string" ? evt.payload.provider_mode : null;
              const toolLabel =
                typeof evt.payload?.tool === "string"
                  ? `${evt.payload.server ?? ""} · ${evt.payload.tool}`
                  : "";
              const summary = isSandboxGated
                ? `${toolLabel ? `${toolLabel} — ` : ""}Isolated Docker Sandbox Required (Fail-Closed)`
                : isUnconfiguredAdapter
                  ? `${toolLabel ? `${toolLabel} — ` : ""}Adapter Ready — Awaiting Authorized Agency Key`
                  : isSsrfBlocked
                    ? `${toolLabel ? `${toolLabel} — ` : ""}Blocked by SSRF Protection (Fail-Closed)`
                    : typeof evt.payload?.summary === "string"
                      ? evt.payload.summary
                      : toolLabel
                        ? toolLabel
                        : typeof evt.payload?.message === "string"
                          ? evt.payload.message
                          : typeof evt.payload?.source_id === "string"
                            ? `Neutralized injection flags in ${evt.payload.source_id}`
                            : "";

              return (
                <li
                  key={evt.event_id}
                  className={cn(
                    "rounded border px-3 py-2",
                    isAlert
                      ? "border-crimsonCrit/50 bg-crimsonCrit/10"
                      : isHitl || isIntentionalGate
                        ? "border-amberWarn/40 bg-amberWarn/5"
                        : "border-hairline bg-obsidian/80"
                  )}
                >
                  <details className="group">
                    <summary className="flex cursor-pointer list-none flex-wrap items-center justify-between gap-2">
                      <div className="flex min-w-0 items-center gap-2">
                        <ChevronRight
                          className="h-3 w-3 shrink-0 text-slate-500 transition-transform group-open:rotate-90"
                          aria-hidden="true"
                        />
                        <span className="tabular-nums text-[10px] text-slate-500">#{evt.seq}</span>
                        {isAlert ? (
                          <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-crimsonCrit" aria-hidden="true" />
                        ) : isIntentionalGate ? (
                          <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-amberWarn" aria-hidden="true" />
                        ) : evt.type.startsWith("tool.") ? (
                          <Wrench className="h-3.5 w-3.5 shrink-0 text-cyanIntel" aria-hidden="true" />
                        ) : null}
                        <span
                          className={cn(
                            "truncate text-[11px] font-bold",
                            isAlert
                              ? "text-crimsonCrit"
                              : isHitl || isIntentionalGate
                                ? "text-amberWarn"
                                : "text-cyanIntel"
                          )}
                        >
                          {isSandboxGated
                            ? "sandbox.gated"
                            : isUnconfiguredAdapter
                              ? "adapter.unconfigured"
                              : isSsrfBlocked
                                ? "ssrf.blocked"
                                : evt.type}
                        </span>
                        <span className="rounded bg-elevated px-1.5 py-0.5 text-[10px] text-slate-300">
                          {evt.agent}
                        </span>
                        {providerMode && <StatusChip status={providerMode} size="xs" />}
                      </div>
                      <div className="flex items-center gap-2">
                        {evt.ledger_entry_hash && (
                          <HashPill prefix="TX" value={evt.ledger_entry_hash} head={6} tail={4} />
                        )}
                        <span className="tabular-nums text-[10px] text-slate-500">
                          {formatUtcShort(evt.timestamp_utc).slice(11, 19)}Z
                        </span>
                      </div>
                    </summary>

                    {summary && (
                      <p className="mt-1.5 pl-5 break-words text-[11px] text-slate-200">{summary}</p>
                    )}
                    {Array.isArray(evt.payload?.flags) && evt.payload.flags.length > 0 && (
                      <div className="mt-1.5 flex flex-wrap gap-1 pl-5">
                        {(evt.payload.flags as string[]).map((flag) => (
                          <span
                            key={flag}
                            className="rounded border border-crimsonCrit/40 bg-crimsonCrit/20 px-1.5 py-0.5 text-[10px] text-crimsonCrit"
                          >
                            {flag}
                          </span>
                        ))}
                      </div>
                    )}

                    <div className="mt-2 pl-5">
                      <SafeCodeBlock
                        label="Raw Event & Tool Envelope (Escaped)"
                        content={JSON.stringify(evt, null, 2)}
                        maxHeightClass="max-h-48"
                      />
                    </div>
                  </details>
                </li>
              );
            })}
          </ol>
        )}
      </div>
    </section>
  );
}
