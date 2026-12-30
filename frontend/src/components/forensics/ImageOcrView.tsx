"use client";

import { api } from "@/lib/api";
import type { ImageOCRRecord } from "@/lib/types";
import { HashPill } from "@/components/ui/HashPill";
import { SafeCodeBlock } from "@/components/ui/SafeCodeBlock";
import { StatusChip } from "@/components/ui/StatusChip";

export function ImageOcrView({
  caseId,
  results,
}: {
  caseId: string;
  results: ImageOCRRecord[];
}) {
  if (results.length === 0) {
    return (
      <div className="rounded-lg border border-hairline bg-obsidian/60 p-8 text-center text-xs text-slate-500">
        No WhatsApp or fake-UPI receipt screenshots processed for this case.
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {results.map((rec) => (
        <div
          key={rec.artifact_id}
          className="grid gap-4 rounded-lg border border-hairline bg-panel p-4 lg:grid-cols-5"
        >
          <div className="space-y-2 lg:col-span-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-xs font-bold text-slate-100">{rec.filename}</span>
              <StatusChip status={rec.provider_mode} size="xs" />
            </div>
            <img
              src={api.artifactDownloadUrl(caseId, rec.artifact_id)}
              alt={`Uploaded complaint screenshot ${rec.filename}`}
              className="max-h-72 w-full rounded border border-hairline bg-obsidian object-contain"
            />
            <div className="flex flex-wrap items-center gap-2 font-mono text-[10px] text-slate-400">
              <span>Engine: {rec.engine}</span>
              <HashPill prefix="TEXT" value={rec.text_sha256} head={8} tail={6} />
            </div>
          </div>

          <div className="space-y-3 lg:col-span-3">
            <div className="grid gap-2 sm:grid-cols-3">
              <div className="rounded border border-hairline bg-obsidian/70 p-2.5">
                <div className="font-mono text-[9px] uppercase text-emeraldOk">Extracted UTRs</div>
                <ul className="mt-1 space-y-0.5 font-mono text-[11px] text-slate-100">
                  {rec.extracted_utrs.length > 0 ? (
                    rec.extracted_utrs.map((u) => <li key={u}>{u}</li>)
                  ) : (
                    <li className="text-slate-500">—</li>
                  )}
                </ul>
              </div>
              <div className="rounded border border-hairline bg-obsidian/70 p-2.5">
                <div className="font-mono text-[9px] uppercase text-crimsonCrit">Extracted UPI IDs</div>
                <ul className="mt-1 space-y-0.5 font-mono text-[11px] text-slate-100">
                  {rec.extracted_upis.length > 0 ? (
                    rec.extracted_upis.map((u) => <li key={u} className="break-all">{u}</li>)
                  ) : (
                    <li className="text-slate-500">—</li>
                  )}
                </ul>
              </div>
              <div className="rounded border border-hairline bg-obsidian/70 p-2.5">
                <div className="font-mono text-[9px] uppercase text-cyanIntel">Phones / URLs</div>
                <ul className="mt-1 space-y-0.5 font-mono text-[11px] text-slate-100">
                  {rec.extracted_phones.map((p) => (
                    <li key={p}>{p}</li>
                  ))}
                  {rec.extracted_urls.map((u) => (
                    <li key={u} className="break-all text-cyanIntel">{u}</li>
                  ))}
                  {rec.extracted_phones.length === 0 && rec.extracted_urls.length === 0 && (
                    <li className="text-slate-500">—</li>
                  )}
                </ul>
              </div>
            </div>

            <SafeCodeBlock
              label="Sanitized OCR / Vision Transcript"
              content={rec.sanitized_text}
              tainted
              maxHeightClass="max-h-56"
            />
          </div>
        </div>
      ))}
    </div>
  );
}
