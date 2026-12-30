"use client";

import { useState } from "react";
import ReactMarkdown from "react-markdown";
import { Check, CheckCircle2, Code2, Copy, Eye, Loader2, Printer, ShieldAlert } from "lucide-react";

import { useAuth } from "@/components/auth/AuthContext";
import { api } from "@/lib/api";
import type { DraftLegalNotice } from "@/lib/types";
import { AccessibleTabs } from "@/components/ui/AccessibleTabs";
import { HashPill } from "@/components/ui/HashPill";
import { SafeCodeBlock } from "@/components/ui/SafeCodeBlock";

export function LegalNoticeViewer({
  caseId,
  notices,
  onApproved,
}: {
  caseId: string;
  notices: DraftLegalNotice[];
  onApproved: () => void;
}) {
  const { officer, authenticated } = useAuth();
  const [activeId, setActiveId] = useState<string>(notices[0]?.notice_id ?? "");
  const [viewMode, setViewMode] = useState<"preview" | "raw">("preview");
  const [copied, setCopied] = useState(false);
  const [officerName, setOfficerName] = useState("SI Demo Investigating Officer");
  const [badgeId, setBadgeId] = useState("KL-DEMO-404");
  const [stationName, setStationName] = useState("Cyber Crime Police Station");
  const [submitting, setSubmitting] = useState(false);
  const [feedback, setFeedback] = useState<{ hash?: string; error?: string } | null>(null);

  const boundName = authenticated && officer ? officer.full_name : officerName;
  const boundBadge = authenticated && officer ? officer.badge_id : badgeId;
  const boundStation = authenticated && officer ? officer.unit_name : stationName;

  if (notices.length === 0) {
    return (
      <section className="rounded-lg border border-hairline bg-panel p-6 text-center text-xs text-slate-400">
        No draft BNSS Section 94 legal notices were generated (either HITL Gate #2 was skipped for report-only output, or the pipeline is still running).
      </section>
    );
  }

  const current = notices.find((n) => n.notice_id === activeId) ?? notices[0];

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(current.body_markdown);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // ignore clipboard errors
    }
  };

  const handlePrint = () => {
    window.print();
  };

  const handleApprove = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setFeedback(null);
    try {
      const res = await api.approveLegalNotice(caseId, current.notice_id, {
        officer_name: boundName.trim(),
        officer_badge_id: boundBadge.trim(),
        station_name: boundStation.trim(),
      });
      setFeedback({ hash: res.ledger_entry_hash });
      onApproved();
    } catch (err) {
      setFeedback({ error: err instanceof Error ? err.message : "Approval failed." });
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <section className="printable-notice overflow-hidden rounded-lg border border-amberWarn/40 bg-panel">
      <div className="draft-watermark flex flex-wrap items-center justify-between gap-2 border-b border-amberWarn/40 bg-amberWarn/10 px-4 py-2.5">
        <div className="flex items-center gap-2 font-mono text-xs font-bold uppercase tracking-wide text-amberWarn">
          <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{current.watermark}</span>
        </div>
        <div className="print-hide flex flex-wrap items-center gap-1.5">
          <div role="group" aria-label="Notice display mode" className="flex rounded border border-hairline bg-obsidian p-0.5">
            <button
              type="button"
              onClick={() => setViewMode("preview")}
              className={`inline-flex items-center gap-1 rounded px-2 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                viewMode === "preview" ? "bg-elevated text-cyanIntel" : "text-slate-400 hover:text-slate-200"
              }`}
            >
              <Eye className="h-3 w-3" aria-hidden="true" />
              Preview
            </button>
            <button
              type="button"
              onClick={() => setViewMode("raw")}
              className={`inline-flex items-center gap-1 rounded px-2 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                viewMode === "raw" ? "bg-elevated text-cyanIntel" : "text-slate-400 hover:text-slate-200"
              }`}
            >
              <Code2 className="h-3 w-3" aria-hidden="true" />
              Raw MD
            </button>
          </div>
          <button
            type="button"
            onClick={handlePrint}
            className="inline-flex items-center gap-1.5 rounded border border-amberWarn/40 bg-obsidian px-2.5 py-1 font-mono text-[10px] font-semibold uppercase text-amberWarn hover:border-amberWarn"
          >
            <Printer className="h-3 w-3" aria-hidden="true" />
            Print / Save Notice
          </button>
          <button
            type="button"
            onClick={() => void handleCopy()}
            className="inline-flex items-center gap-1.5 rounded border border-hairline bg-obsidian px-2.5 py-1 font-mono text-[10px] font-semibold uppercase text-slate-200 hover:border-cyanIntel/60 hover:text-cyanIntel"
          >
            {copied ? <Check className="h-3 w-3 text-emeraldOk" aria-hidden="true" /> : <Copy className="h-3 w-3" aria-hidden="true" />}
            {copied ? "Copied" : "Copy Markdown"}
          </button>
        </div>
      </div>

      <div className="print-hide">
        <AccessibleTabs
          ariaLabel="Draft legal notices"
          activeId={current.notice_id}
          onChange={(id) => {
            setActiveId(id);
            setFeedback(null);
          }}
          tabs={notices.map((n, idx) => {
            const shortIoc = n.cited_iocs[0]
              ? n.cited_iocs[0].length > 14
                ? `${n.cited_iocs[0].slice(0, 12)}…`
                : n.cited_iocs[0]
              : `#${idx + 1}`;
            const shortCat = n.recipient_category.replace(" Legal Desk", "").replace(" / Cloud Platform", "");
            return {
              id: n.notice_id,
              label: `${shortCat} (${shortIoc})`,
              badge: n.approved_by_officer ? "SIGNED" : "DRAFT",
            };
          })}
        />
      </div>

      <div className="space-y-4 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <div>
            <div className="font-semibold text-slate-100">{current.subject}</div>
            <div className="font-mono text-[11px] text-slate-400">
              To: {current.recipient_placeholder} · Authority: {current.authority_type}
            </div>
          </div>
          {current.approved_by_officer && (
            <span className="inline-flex items-center gap-1 rounded border border-emeraldOk/50 bg-emeraldOk/10 px-2 py-1 font-mono text-[10px] font-semibold text-emeraldOk">
              <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
              Approved by {current.approved_by_officer} ({current.officer_badge_id})
            </span>
          )}
        </div>

        {viewMode === "preview" ? (
          <div className="notice-markdown max-h-96 overflow-y-auto rounded-md border border-hairline bg-obsidian/90 p-4 text-xs leading-relaxed text-slate-200 print:max-h-none print:overflow-visible print:border-slate-400 print:bg-white print:text-black">
            <ReactMarkdown
              skipHtml
              components={{
                h1: ({ children }) => <h1 className="mb-2 border-b border-hairline pb-1 font-mono text-sm font-bold text-slate-100 print:text-black">{children}</h1>,
                h2: ({ children }) => <h2 className="mb-1.5 mt-4 font-mono text-xs font-bold uppercase tracking-wider text-cyanIntel print:text-black">{children}</h2>,
                h3: ({ children }) => <h3 className="mb-1 mt-3 font-mono text-xs font-semibold text-slate-100 print:text-black">{children}</h3>,
                p: ({ children }) => <p className="mb-2">{children}</p>,
                ul: ({ children }) => <ul className="mb-2 list-disc space-y-1 pl-5">{children}</ul>,
                ol: ({ children }) => <ol className="mb-2 list-decimal space-y-1 pl-5">{children}</ol>,
                code: ({ children }) => <code className="rounded bg-elevated px-1 py-0.5 font-mono text-[11px] text-cyanIntel print:bg-slate-100 print:text-black">{children}</code>,
                strong: ({ children }) => <strong className="font-semibold text-slate-100 print:text-black">{children}</strong>,
                hr: () => <hr className="my-3 border-hairline print:border-slate-300" />,
                blockquote: ({ children }) => <blockquote className="my-2 border-l-2 border-amberWarn/60 pl-3 text-slate-300 print:text-slate-700">{children}</blockquote>,
              }}
            >
              {current.body_markdown}
            </ReactMarkdown>
          </div>
        ) : (
          <SafeCodeBlock
            label="Notice Body (Raw Markdown — Does Not Transmit Externally)"
            content={current.body_markdown}
            maxHeightClass="max-h-72"
          />
        )}

        <form onSubmit={handleApprove} className="print-hide grid gap-2.5 rounded-md border border-hairline bg-obsidian/80 p-3 sm:grid-cols-4">
          <label className="block space-y-1">
            <span className="font-mono text-[9px] uppercase text-slate-400">
              {authenticated ? "Officer (JWT-Bound)" : "Officer Name"}
            </span>
            <input
              type="text"
              required
              readOnly={authenticated}
              value={boundName}
              onChange={(e) => setOfficerName(e.target.value)}
              className="w-full rounded border border-hairline bg-panel px-2 py-1.5 text-xs text-slate-100 read-only:text-emeraldOk focus:border-emeraldOk"
            />
          </label>
          <label className="block space-y-1">
            <span className="font-mono text-[9px] uppercase text-slate-400">
              {authenticated ? "Badge ID (JWT-Bound)" : "Badge ID"}
            </span>
            <input
              type="text"
              required
              readOnly={authenticated}
              value={boundBadge}
              onChange={(e) => setBadgeId(e.target.value)}
              className="w-full rounded border border-hairline bg-panel px-2 py-1.5 font-mono text-xs text-slate-100 read-only:text-emeraldOk focus:border-emeraldOk"
            />
          </label>
          <label className="block space-y-1">
            <span className="font-mono text-[9px] uppercase text-slate-400">
              {authenticated ? "Station (JWT-Bound)" : "Station / Unit"}
            </span>
            <input
              type="text"
              required
              readOnly={authenticated}
              value={boundStation}
              onChange={(e) => setStationName(e.target.value)}
              className="w-full rounded border border-hairline bg-panel px-2 py-1.5 text-xs text-slate-100 read-only:text-emeraldOk focus:border-emeraldOk"
            />
          </label>
          <div className="flex items-end">
            <button
              type="submit"
              disabled={submitting}
              className="inline-flex w-full items-center justify-center gap-1.5 rounded border border-emeraldOk/60 bg-emeraldOk/15 px-3 py-1.5 font-mono text-[11px] font-semibold uppercase text-emeraldOk hover:bg-emeraldOk/25 disabled:opacity-50"
            >
              {submitting ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              Record Sign-Off
            </button>
          </div>
        </form>

        {feedback?.hash && (
          <div className="flex flex-wrap items-center gap-2 rounded border border-emeraldOk/40 bg-emeraldOk/10 px-3 py-2 text-xs text-emeraldOk">
            <span>Sign-off recorded in immutable audit ledger:</span>
            <HashPill value={feedback.hash} head={12} tail={8} />
          </div>
        )}
        {feedback?.error && (
          <div role="alert" className="rounded border border-crimsonCrit/50 bg-crimsonCrit/10 px-3 py-2 text-xs text-crimsonCrit">
            {feedback.error}
          </div>
        )}
      </div>
    </section>
  );
}
