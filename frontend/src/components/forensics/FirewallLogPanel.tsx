"use client";

import { ShieldAlert, ShieldCheck } from "lucide-react";

import type { UntrustedWrapperEvent } from "@/lib/types";
import { HashPill } from "@/components/ui/HashPill";
import { SafeCodeBlock } from "@/components/ui/SafeCodeBlock";

export function FirewallLogPanel({ events }: { events: UntrustedWrapperEvent[] }) {
  if (events.length === 0) {
    return (
      <div className="flex items-center justify-center gap-2 rounded-lg border border-hairline bg-obsidian/60 p-8 text-xs text-slate-400">
        <ShieldCheck className="h-4 w-4 text-emeraldOk" aria-hidden="true" />
        No untrusted text wrappers recorded for this case yet.
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {events.map((ev, idx) => {
        const flagged = ev.injection_flags.length > 0;
        return (
          <div
            key={`${ev.source_id}-${idx}`}
            className={`space-y-2.5 rounded-lg border p-4 ${
              flagged
                ? "border-crimsonCrit/60 bg-crimsonCrit/5"
                : "border-hairline bg-panel"
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                {flagged ? (
                  <ShieldAlert className="h-4 w-4 text-crimsonCrit" aria-hidden="true" />
                ) : (
                  <ShieldCheck className="h-4 w-4 text-emeraldOk" aria-hidden="true" />
                )}
                <span className="font-mono text-xs font-bold text-slate-100">{ev.source_id}</span>
                {ev.redacted_secret_count > 0 && (
                  <span className="rounded border border-amberWarn/50 bg-amberWarn/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-amberWarn">
                    {ev.redacted_secret_count} secret(s) redacted
                  </span>
                )}
              </div>
              <HashPill prefix="RAW SHA" value={ev.raw_sha256} head={8} tail={6} />
            </div>

            {flagged && (
              <div className="flex flex-wrap gap-1.5">
                {ev.injection_flags.map((flag) => (
                  <span
                    key={flag}
                    className="rounded border border-crimsonCrit/50 bg-crimsonCrit/20 px-2 py-0.5 font-mono text-[10px] font-bold uppercase text-crimsonCrit"
                  >
                    Neutralized: {flag}
                  </span>
                ))}
              </div>
            )}

            <SafeCodeBlock
              label="Sanitized <untrusted_artifact> Envelope (Escaped)"
              content={ev.wrapped_xml || ev.sanitized_text}
              tainted
              maxHeightClass="max-h-56"
            />
          </div>
        );
      })}
    </div>
  );
}
