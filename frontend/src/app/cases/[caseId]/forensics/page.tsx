"use client";

import { use, useEffect, useState } from "react";
import Link from "next/link";
import { ArrowLeft, FileCode2, Globe, Image as ImageIcon, Search, ShieldAlert } from "lucide-react";

import { api } from "@/lib/api";
import type { DataGapItem, OSINTPivotResult, REReportResponse } from "@/lib/types";
import { ApkArtifactsView } from "@/components/forensics/ApkArtifactsView";
import { FirewallLogPanel } from "@/components/forensics/FirewallLogPanel";
import { ImageOcrView } from "@/components/forensics/ImageOcrView";
import { OsintPivotTree } from "@/components/forensics/OsintPivotTree";
import { WebDetonationView } from "@/components/forensics/WebDetonationView";
import { AccessibleTabs } from "@/components/ui/AccessibleTabs";

export default function ForensicsPage({
  params,
}: {
  params: Promise<{ caseId: string }>;
}) {
  const { caseId: rawCaseId } = use(params);
  const caseId = decodeURIComponent(rawCaseId);

  const [tab, setTab] = useState("apk");
  const [reReport, setReReport] = useState<REReportResponse | null>(null);
  const [pivots, setPivots] = useState<OSINTPivotResult[]>([]);
  const [gaps, setGaps] = useState<DataGapItem[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    const load = async () => {
      try {
        const [re, os] = await Promise.all([
          api.getReReport(caseId),
          api.getOsintPivots(caseId),
        ]);
        if (!active) return;
        setReReport(re);
        setPivots(os.items);
        setGaps(os.data_gaps);
        // Smart default tab for single-artifact demo cases!
        if (re.apk_results.length === 0 && re.web_results.length > 0) setTab("web");
        else if (re.apk_results.length === 0 && re.image_ocr_results.length > 0) setTab("ocr");
      } catch (err) {
        if (active) setError(err instanceof Error ? err.message : "Failed to load forensic report.");
      }
    };
    void load();
    return () => {
      active = false;
    };
  }, [caseId]);

  const injectionHits =
    reReport?.untrusted_firewall_events.filter((e) => e.injection_flags.length > 0).length ?? 0;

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
          Reverse-Engineering, Screenshot OCR &amp; OSINT Inspector
        </h1>
      </div>

      {error && (
        <div role="alert" className="rounded border border-crimsonCrit/50 bg-crimsonCrit/10 px-4 py-2 text-xs text-crimsonCrit">
          {error}
        </div>
      )}

      <div className="overflow-hidden rounded-lg border border-hairline bg-panel">
        <AccessibleTabs
          ariaLabel="Forensic inspection views"
          activeId={tab}
          onChange={setTab}
          tabs={[
            {
              id: "apk",
              label: "APK Analysis",
              badge: reReport?.apk_results.length ?? 0,
              icon: <FileCode2 className="h-3.5 w-3.5" aria-hidden="true" />,
            },
            {
              id: "web",
              label: "Web Detonation",
              badge: reReport?.web_results.length ?? 0,
              icon: <Globe className="h-3.5 w-3.5" aria-hidden="true" />,
            },
            {
              id: "ocr",
              label: "Screenshot OCR",
              badge: reReport?.image_ocr_results.length ?? 0,
              icon: <ImageIcon className="h-3.5 w-3.5" aria-hidden="true" />,
            },
            {
              id: "osint",
              label: "OSINT Pivot Log",
              badge: pivots.length,
              icon: <Search className="h-3.5 w-3.5" aria-hidden="true" />,
            },
            {
              id: "firewall",
              label: "Injection Firewall",
              badge: injectionHits > 0 ? `${injectionHits} ALERT` : reReport?.untrusted_firewall_events.length ?? 0,
              icon: <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />,
            },
          ]}
        />

        <div className="p-4">
          {!reReport ? (
            <div className="py-12 text-center font-mono text-xs text-slate-400">
              Loading forensic telemetry…
            </div>
          ) : tab === "apk" ? (
            <ApkArtifactsView results={reReport.apk_results} />
          ) : tab === "web" ? (
            <WebDetonationView caseId={caseId} results={reReport.web_results} />
          ) : tab === "ocr" ? (
            <ImageOcrView caseId={caseId} results={reReport.image_ocr_results} />
          ) : tab === "osint" ? (
            <OsintPivotTree pivots={pivots} dataGaps={gaps} />
          ) : (
            <FirewallLogPanel events={reReport.untrusted_firewall_events} />
          )}
        </div>
      </div>
    </div>
  );
}
