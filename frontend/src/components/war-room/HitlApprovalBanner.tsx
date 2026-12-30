"use client";

import { useMemo, useState } from "react";
import { CheckCircle2, Loader2, PauseCircle, ShieldAlert, SkipForward } from "lucide-react";

import { useAuth } from "@/components/auth/AuthContext";
import { api } from "@/lib/api";
import type { HitlGateRecord } from "@/lib/types";
import { useToast } from "@/components/ui/ToastProvider";

interface HitlApprovalBannerProps {
  caseId: string;
  gate: HitlGateRecord;
  onResumed: () => void;
}

function getItemKey(item: Record<string, unknown>, idx: number): string {
  return String(item.ioc_id ?? item.id ?? item.target_value ?? item.value ?? item.recipient ?? `item_${idx}`);
}

function getItemLabel(item: Record<string, unknown>): string {
  const type = item.ioc_type ?? item.node_type ?? item.type ?? item.legal_basis ?? "";
  const val = item.value ?? item.display_label ?? item.display_value ?? item.target_value ?? item.recipient ?? item.label ?? item.id ?? "";
  const extra = item.opsec_score !== undefined ? ` (OPSEC ${Math.round(Number(item.opsec_score))})` : item.legal_recipient ? ` — ${String(item.legal_recipient)}` : "";
  if (val) {
    return `${type ? `${String(type).toUpperCase()}: ` : ""}${String(val)}${extra}`;
  }
  return Object.entries(item)
    .slice(0, 3)
    .map(([k, v]) => `${k}=${String(v)}`)
    .join(" · ");
}

export function HitlApprovalBanner({ caseId, gate, onResumed }: HitlApprovalBannerProps) {
  const { notify } = useToast();
  const { officer, authenticated } = useAuth();
  const candidates = useMemo(() => gate.candidate_items ?? [], [gate.candidate_items]);
  const allKeys = useMemo(
    () => candidates.map((item, idx) => getItemKey(item, idx)),
    [candidates]
  );

  const [selectedIds, setSelectedIds] = useState<string[]>(allKeys);
  const [hopScope, setHopScope] = useState<"depth_0_only" | "up_to_max_depth">("depth_0_only");
  const [officerId, setOfficerId] = useState("IO-KL-CYBERDOME-01");
  const [note, setNote] = useState("");
  const [submitting, setSubmitting] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const effectiveOfficerId = authenticated && officer ? officer.ledger_actor_id : officerId.trim() || "IO-LOCAL";
  const isOsintGate = gate.gate_name === "osint_approval_gate";

  const toggleItem = (id: string) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const submitDecision = async (decision: "approve" | "approve_partial" | "skip") => {
    setSubmitting(decision);
    setError(null);
    try {
      await api.resumeHitl(caseId, {
        gate_name: gate.gate_name,
        decision,
        approved_item_ids:
          decision === "skip"
            ? []
            : decision === "approve_partial"
              ? selectedIds
              : allKeys,
        osint_hop_approval_scope: isOsintGate ? hopScope : "depth_0_only",
        officer_id: effectiveOfficerId,
        note: note.trim() || undefined,
      });
      notify({
        kind: decision === "skip" ? "warning" : "success",
        title: `HITL ${decision.replace("_", " ").toUpperCase()} recorded`,
        description: `${gate.gate_name} decision logged for ${caseId}.`,
      });
      onResumed();
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to resume investigation.";
      setError(msg);
      notify({ kind: "error", title: "HITL resume failed", description: msg });
    } finally {
      setSubmitting(null);
    }
  };

  return (
    <section
      role="alert"
      aria-label="Human-in-the-Loop Approval Gate"
      className="animate-amber-pulse rounded-lg border-2 border-amberWarn/70 bg-gradient-to-r from-amberWarn/15 via-panel to-panel p-4"
    >
      <div className="flex flex-col gap-2">
        <div className="flex items-start gap-2.5">
          <PauseCircle className="mt-0.5 h-5 w-5 shrink-0 text-amberWarn" aria-hidden="true" />
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="font-mono text-xs font-bold uppercase tracking-wider text-amberWarn">
                HITL Compliance Pause ·{" "}
                {isOsintGate ? "External OSINT Approval Gate" : "Draft Legal Notice Approval Gate"}
              </h2>
              <span className="rounded border border-amberWarn/50 bg-amberWarn/10 px-1.5 py-0.5 font-mono text-[10px] whitespace-nowrap text-amberWarn">
                LangGraph interrupt()
              </span>
            </div>
            <p className="mt-1 text-xs text-slate-200">
              {isOsintGate
                ? "Review the exact IOCs queued for external/active OSINT & adapter queries before resuming the agent graph."
                : "Authorize drafting of BNSS Section 94 legal data-production notices (marked DRAFT for officer signature) or skip for report-only output."}
            </p>
          </div>
        </div>
        <span className="inline-flex w-fit shrink-0 items-center gap-1 rounded border border-amberWarn/30 bg-amberWarn/5 px-2 py-0.5 font-mono text-[10px] whitespace-nowrap text-amberWarn">
          <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
          Logged to Immutable Ledger
        </span>
      </div>

      {candidates.length > 0 && (
        <div className="mt-3 max-h-44 overflow-y-auto rounded-md border border-hairline bg-obsidian/80 p-2.5">
          <div className="mb-1.5 flex items-center justify-between text-[11px]">
            <span className="font-mono uppercase tracking-wider text-slate-400">
              Queued Items ({selectedIds.length}/{candidates.length} selected)
            </span>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => setSelectedIds(allKeys)}
                className="font-mono text-[10px] text-cyanIntel hover:underline"
              >
                Select all
              </button>
              <button
                type="button"
                onClick={() => setSelectedIds([])}
                className="font-mono text-[10px] text-slate-400 hover:text-slate-200"
              >
                Clear
              </button>
            </div>
          </div>
          <ul className="space-y-1">
            {candidates.map((item, idx) => {
              const key = getItemKey(item, idx);
              const checked = selectedIds.includes(key);
              return (
                <li key={key}>
                  <label className="flex cursor-pointer items-center gap-2 rounded px-1.5 py-1 text-xs hover:bg-elevated">
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => toggleItem(key)}
                      className="h-3.5 w-3.5 rounded border-slate-600 bg-obsidian text-amberWarn"
                    />
                    <span className="truncate font-mono text-[11px] text-slate-200">
                      {getItemLabel(item)}
                    </span>
                  </label>
                </li>
              );
            })}
          </ul>
        </div>
      )}

      {isOsintGate && (
        <fieldset className="mt-3 rounded-md border border-hairline bg-obsidian/80 p-2.5">
          <legend className="px-1 font-mono text-[10px] uppercase tracking-wider text-amberWarn">
            Anti-Canary Pivot Scope (Logged to Ledger)
          </legend>
          <div className="mt-1 flex flex-col gap-1.5 text-[11px] text-slate-200">
            <label className="flex cursor-pointer items-center gap-2">
              <input
                type="radio"
                name={`hop_scope_${caseId}`}
                checked={hopScope === "depth_0_only"}
                onChange={() => setHopScope("depth_0_only")}
                className="h-3.5 w-3.5 accent-amberWarn"
              />
              <span>
                <strong>Selected hop only</strong>{" "}
                <span className="text-slate-400">(anti-canary safe — pauses again before depth + 1 IOCs)</span>
              </span>
            </label>
            <label className="flex cursor-pointer items-center gap-2">
              <input
                type="radio"
                name={`hop_scope_${caseId}`}
                checked={hopScope === "up_to_max_depth"}
                onChange={() => setHopScope("up_to_max_depth")}
                className="h-3.5 w-3.5 accent-amberWarn"
              />
              <span>
                <strong>Authorize passive follow-up hops up to max depth</strong>{" "}
                <span className="text-slate-400">(no direct active fetch of attacker URLs)</span>
              </span>
            </label>
          </div>
        </fieldset>
      )}

      <div className="mt-3 grid gap-2.5 sm:grid-cols-2">
        <label className="block space-y-1">
          <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
            {authenticated ? "Verified Officer (JWT-Bound)" : "Authorizing Officer ID"}
          </span>
          <input
            type="text"
            value={effectiveOfficerId}
            readOnly={authenticated}
            onChange={(e) => setOfficerId(e.target.value)}
            className="w-full rounded border border-hairline bg-obsidian px-2.5 py-1.5 font-mono text-xs text-slate-100 read-only:border-emeraldOk/40 read-only:text-emeraldOk focus:border-amberWarn"
          />
        </label>
        <label className="block space-y-1">
          <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
            Decision Rationale (Optional)
          </span>
          <input
            type="text"
            value={note}
            onChange={(e) => setNote(e.target.value)}
            placeholder="e.g., Authorized passive OSINT scope for FIR #2026-01"
            className="w-full rounded border border-hairline bg-obsidian px-2.5 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-amberWarn"
          />
        </label>
      </div>

      {error && (
        <div
          role="alert"
          className="mt-2.5 rounded border border-crimsonCrit/50 bg-crimsonCrit/10 px-3 py-2 text-xs text-crimsonCrit"
        >
          {error}
        </div>
      )}

      <div className="mt-3 flex flex-wrap items-center justify-end gap-2">
        <button
          type="button"
          disabled={submitting !== null}
          onClick={() => void submitDecision("skip")}
          className="inline-flex items-center gap-1.5 rounded border border-slate-600 bg-elevated px-3 py-1.5 font-mono text-xs font-semibold uppercase text-slate-200 transition-colors hover:border-slate-400 disabled:opacity-50"
        >
          {submitting === "skip" ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
          ) : (
            <SkipForward className="h-3.5 w-3.5" aria-hidden="true" />
          )}
          {isOsintGate ? "Skip External OSINT" : "Skip Notices (Report Only)"}
        </button>

        {candidates.length > 0 && selectedIds.length > 0 && selectedIds.length < candidates.length && (
          <button
            type="button"
            disabled={submitting !== null}
            onClick={() => void submitDecision("approve_partial")}
            className="inline-flex items-center gap-1.5 rounded border border-cyanIntel/60 bg-cyanIntel/15 px-3 py-1.5 font-mono text-xs font-semibold uppercase text-cyanIntel transition-colors hover:bg-cyanIntel/25 disabled:opacity-50"
          >
            {submitting === "approve_partial" && (
              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
            )}
            Approve Selected ({selectedIds.length})
          </button>
        )}

        <button
          type="button"
          disabled={submitting !== null}
          onClick={() => void submitDecision("approve")}
          className="inline-flex items-center gap-1.5 rounded border border-emeraldOk/60 bg-emeraldOk/20 px-4 py-1.5 font-mono text-xs font-semibold uppercase text-emeraldOk transition-colors hover:bg-emeraldOk/30 disabled:opacity-50"
        >
          {submitting === "approve" ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
          ) : (
            <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
          )}
          Approve &amp; Resume
        </button>
      </div>
    </section>
  );
}
