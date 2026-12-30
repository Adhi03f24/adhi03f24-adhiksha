"use client";

import { useState } from "react";
import { Download, FileJson, FileText, Loader2, Share2 } from "lucide-react";

import { api } from "@/lib/api";
import { useToast } from "@/components/ui/ToastProvider";

export function ReportExportBar({ caseId }: { caseId: string }) {
  const { notify } = useToast();
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleDownload = async (fmt: "pdf" | "json" | "stix") => {
    setBusy(fmt);
    setError(null);
    try {
      await api.downloadReport(caseId, fmt);
      notify({
        kind: "success",
        title: `${fmt.toUpperCase()} packet exported`,
        description: `Downloaded ${caseId} forensic export.`,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : `${fmt.toUpperCase()} download failed.`;
      setError(msg);
      notify({ kind: "error", title: "Export failed", description: msg });
    } finally {
      setBusy(null);
    }
  };

  return (
    <section className="rounded-lg border border-hairline bg-panel p-4">
      <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
        <div>
          <h2 className="text-sm font-semibold text-slate-100">
            Court-Ready Evidence Packet &amp; Threat-Intel Export
          </h2>
          <p className="mt-0.5 text-xs text-slate-400">
            Includes BSA 2023 Section 63(4)(c) hash certificate template, ledger verification digest, and OASIS STIX 2.1 bundle (<span className="font-mono text-amberWarn">simulated-demo</span> labeled when synthetic).
          </p>
        </div>

        <div className="flex flex-wrap gap-2 lg:shrink-0 lg:flex-nowrap">
          <button
            type="button"
            disabled={busy !== null}
            onClick={() => void handleDownload("pdf")}
            className="inline-flex items-center gap-1.5 rounded-md border border-crimsonCrit/50 bg-crimsonCrit/15 px-3.5 py-2 font-mono text-xs font-semibold uppercase text-crimsonCrit hover:bg-crimsonCrit/25 disabled:opacity-50"
          >
            {busy === "pdf" ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <FileText className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            PDF (BSA Sec 63)
          </button>

          <button
            type="button"
            disabled={busy !== null}
            onClick={() => void handleDownload("json")}
            className="inline-flex items-center gap-1.5 rounded-md border border-cyanIntel/50 bg-cyanIntel/15 px-3.5 py-2 font-mono text-xs font-semibold uppercase text-cyanIntel hover:bg-cyanIntel/25 disabled:opacity-50"
          >
            {busy === "json" ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <FileJson className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            Evidence JSON
          </button>

          <button
            type="button"
            disabled={busy !== null}
            onClick={() => void handleDownload("stix")}
            className="inline-flex items-center gap-1.5 rounded-md border border-violetSyn/50 bg-violetSyn/15 px-3.5 py-2 font-mono text-xs font-semibold uppercase text-violetSyn hover:bg-violetSyn/25 disabled:opacity-50"
          >
            {busy === "stix" ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <Share2 className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            STIX 2.1 Bundle
            <Download className="h-3 w-3" aria-hidden="true" />
          </button>
        </div>
      </div>

      {error && (
        <div role="alert" className="mt-3 rounded border border-amberWarn/50 bg-amberWarn/10 px-3 py-2 text-xs text-amberWarn">
          {error}
        </div>
      )}
    </section>
  );
}
