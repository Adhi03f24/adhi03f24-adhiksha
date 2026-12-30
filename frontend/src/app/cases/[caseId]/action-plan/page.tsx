"use client";

import { use, useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { ArrowLeft } from "lucide-react";

import { api } from "@/lib/api";
import type { ActionPlanResponse, DraftLegalNotice, OpsecLink } from "@/lib/types";
import { HypothesisCard } from "@/components/action/HypothesisCard";
import { LegalNoticeViewer } from "@/components/action/LegalNoticeViewer";
import { RankedLeadsTable } from "@/components/action/RankedLeadsTable";
import { ReportExportBar } from "@/components/action/ReportExportBar";

export default function ActionPlanPage({
  params,
}: {
  params: Promise<{ caseId: string }>;
}) {
  const { caseId: rawCaseId } = use(params);
  const caseId = decodeURIComponent(rawCaseId);

  const [plan, setPlan] = useState<ActionPlanResponse | null>(null);
  const [notices, setNotices] = useState<DraftLegalNotice[]>([]);
  const [topOpsec, setTopOpsec] = useState<OpsecLink | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [p, n, g] = await Promise.all([
        api.getActionPlan(caseId),
        api.listLegalNotices(caseId),
        api.getCaseGraph(caseId, 2, true),
      ]);
      setPlan(p);
      setNotices(n.items);
      setTopOpsec(g.weakest_opsec_links?.[0] ?? null);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load action plan.");
    }
  }, [caseId]);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="mx-auto max-w-7xl space-y-4">
      <div>
        <Link
          href={`/cases/${encodeURIComponent(caseId)}`}
          className="inline-flex items-center gap-1 font-mono text-[11px] text-cyanIntel hover:underline"
        >
          <ArrowLeft className="h-3 w-3" aria-hidden="true" />
          Back to {caseId} War Room
        </Link>
        <h1 className="mt-0.5 text-xl font-bold text-slate-100">
          Unmasking Plan, Draft Notices &amp; Forensic Exports
        </h1>
      </div>

      {error && (
        <div role="alert" className="rounded border border-crimsonCrit/50 bg-crimsonCrit/10 px-4 py-2 text-xs text-crimsonCrit">
          {error}
        </div>
      )}

      <ReportExportBar caseId={caseId} />

      <HypothesisCard hypothesis={plan?.hypothesis ?? null} topOpsec={topOpsec} />

      <RankedLeadsTable leads={plan?.ranked_leads ?? []} />

      <LegalNoticeViewer caseId={caseId} notices={notices} onApproved={() => void load()} />
    </div>
  );
}
