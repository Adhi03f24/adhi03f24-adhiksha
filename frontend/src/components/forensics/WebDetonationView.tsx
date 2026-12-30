"use client";

import { api } from "@/lib/api";
import type { WebAnalysisResult } from "@/lib/types";
import { HashPill } from "@/components/ui/HashPill";
import { SafeCodeBlock } from "@/components/ui/SafeCodeBlock";

export function WebDetonationView({
  caseId,
  results,
}: {
  caseId: string;
  results: WebAnalysisResult[];
}) {
  if (results.length === 0) {
    return (
      <div className="rounded-lg border border-hairline bg-obsidian/60 p-8 text-center text-xs text-slate-500">
        No web URLs detonated for this case.
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {results.map((web, idx) => (
        <div key={`${web.seed_url}-${idx}`} className="space-y-4 rounded-lg border border-hairline bg-panel p-4">
          <div className="flex flex-wrap items-start justify-between gap-2 border-b border-hairline pb-3">
            <div className="min-w-0">
              <div className="truncate font-mono text-sm font-bold text-cyanIntel">{web.final_url}</div>
              <div className="mt-0.5 text-xs text-slate-400">
                Title: <span className="text-slate-200">{web.page_title_sanitized || "—"}</span> · HTTP{" "}
                <span className="font-mono text-slate-100">{web.http_status}</span>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {web.favicon_mmh3 && (
                <HashPill prefix="MMH3" value={web.favicon_mmh3} head={16} tail={0} />
              )}
              {web.sandbox_container_id_prefix && (
                <span className="rounded border border-hairline bg-obsidian px-2 py-0.5 font-mono text-[10px] text-slate-300">
                  Sandbox: {web.sandbox_container_id_prefix}
                </span>
              )}
            </div>
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            <div>
              <h3 className="mb-2 font-mono text-xs font-semibold uppercase tracking-wider text-slate-300">
                HTTP Redirect Chain ({web.redirect_chain.length})
              </h3>
              <ol className="space-y-1.5">
                {web.redirect_chain.length === 0 ? (
                  <li className="rounded border border-hairline bg-obsidian/60 p-3 font-mono text-xs text-slate-400">
                    Direct 200 response: {web.final_url}
                  </li>
                ) : (
                  web.redirect_chain.map((hop) => (
                    <li
                      key={hop.hop_index}
                      className="rounded border border-hairline bg-obsidian/70 px-3 py-2 font-mono text-[11px]"
                    >
                      <span className="text-amberWarn">[{hop.status_code}]</span>{" "}
                      <span className="break-all text-slate-100">{hop.url}</span>
                    </li>
                  ))
                )}
              </ol>

              {web.tracker_ids.length > 0 && (
                <div className="mt-3">
                  <h4 className="mb-1 font-mono text-[10px] font-bold uppercase text-violetSyn">
                    Analytics / Tracker IDs
                  </h4>
                  <div className="flex flex-wrap gap-1.5">
                    {web.tracker_ids.map((tid) => (
                      <span
                        key={tid}
                        className="rounded border border-violetSyn/40 bg-violetSyn/10 px-2 py-0.5 font-mono text-[11px] text-violetSyn"
                      >
                        {tid}
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </div>

            <div>
              <h3 className="mb-2 font-mono text-xs font-semibold uppercase tracking-wider text-slate-300">
                Sandboxed Screenshot
              </h3>
              {web.screenshot_artifact_id ? (
                <img
                  src={api.artifactDownloadUrl(caseId, web.screenshot_artifact_id)}
                  alt={`Sandboxed screenshot of ${web.final_url}`}
                  className="max-h-64 w-full rounded border border-hairline bg-obsidian object-contain"
                />
              ) : (
                <div className="flex h-36 items-center justify-center rounded border border-dashed border-hairline bg-obsidian/60 font-mono text-xs text-slate-500">
                  Demo / lightweight capture (no PNG screenshot vaulted)
                </div>
              )}
            </div>
          </div>

          <div className="grid gap-3 md:grid-cols-2">
            <SafeCodeBlock
              label={`Intercepted XHR / Fetch (${web.intercepted_xhr_endpoints.length})`}
              content={JSON.stringify(web.intercepted_xhr_endpoints, null, 2)}
              tainted
              maxHeightClass="max-h-52"
            />
            <SafeCodeBlock
              label={`Static JS Bundle Findings (${web.js_bundle_findings.length})`}
              content={JSON.stringify(web.js_bundle_findings, null, 2)}
              tainted
              maxHeightClass="max-h-52"
            />
          </div>
        </div>
      ))}
    </div>
  );
}
