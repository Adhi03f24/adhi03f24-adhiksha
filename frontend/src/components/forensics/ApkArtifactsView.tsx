"use client";

import type { APKAnalysisResult } from "@/lib/types";
import { HashPill } from "@/components/ui/HashPill";
import { SafeCodeBlock } from "@/components/ui/SafeCodeBlock";

import { ApkPermissionsMatrix } from "./ApkPermissionsMatrix";

export function ApkArtifactsView({ results }: { results: APKAnalysisResult[] }) {
  if (results.length === 0) {
    return (
      <div className="rounded-lg border border-hairline bg-obsidian/60 p-8 text-center text-xs text-slate-500">
        No Android APK artifacts analyzed for this case.
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {results.map((apk) => (
        <div key={apk.artifact_id} className="space-y-4 rounded-lg border border-hairline bg-panel p-4">
          <div className="flex flex-wrap items-start justify-between gap-3 border-b border-hairline pb-3">
            <div>
              <div className="font-mono text-sm font-bold text-slate-100">{apk.package_name}</div>
              <div className="mt-1 flex flex-wrap items-center gap-2 font-mono text-[11px] text-slate-400">
                <span>Decompiler: {apk.decompiler_used}</span>
                {apk.version_name && <span>· v{apk.version_name}</span>}
                <HashPill prefix="SHA-256" value={apk.sha256} head={10} tail={6} />
              </div>
            </div>
            <div className="rounded border border-crimsonCrit/50 bg-crimsonCrit/15 px-3 py-1.5 text-center">
              <div className="font-mono text-[9px] uppercase text-crimsonCrit">Risk Score</div>
              <div className="font-mono text-lg font-bold tabular-nums text-crimsonCrit">
                {apk.risk_score}/100
              </div>
            </div>
          </div>

          <div>
            <h3 className="mb-2 font-mono text-xs font-semibold uppercase tracking-wider text-slate-300">
              AndroidManifest Permission Risk Matrix
            </h3>
            <ApkPermissionsMatrix permissions={apk.permissions} />
          </div>

          <div className="grid gap-3 md:grid-cols-2">
            <div className="rounded border border-hairline bg-obsidian/70 p-3 text-xs">
              <h4 className="font-mono text-[10px] font-bold uppercase tracking-wider text-amberWarn">
                Signing Certificate
              </h4>
              <dl className="mt-2 space-y-1 font-mono text-[11px]">
                <div>
                  <span className="text-slate-500">Issuer: </span>
                  <span className="text-slate-200">{apk.signing_cert_issuer || "—"}</span>
                </div>
                <div>
                  <span className="text-slate-500">Subject: </span>
                  <span className="text-slate-200">{apk.signing_cert_subject || "—"}</span>
                </div>
                <div className="pt-1">
                  <HashPill prefix="CERT" value={apk.signing_cert_sha256} head={10} tail={8} />
                </div>
              </dl>
            </div>

            <div className="rounded border border-hairline bg-obsidian/70 p-3 text-xs">
              <h4 className="font-mono text-[10px] font-bold uppercase tracking-wider text-cyanIntel">
                Extracted Infrastructure &amp; Masked Bots
              </h4>
              <ul className="mt-2 space-y-1 font-mono text-[11px] text-slate-200">
                {apk.hardcoded_urls.map((u) => (
                  <li key={u} className="truncate text-cyanIntel">URL: {u}</li>
                ))}
                {apk.firebase_urls.map((f) => (
                  <li key={f} className="truncate text-amberWarn">Firebase: {f}</li>
                ))}
                {apk.telegram_bots_masked.map((b, i) => (
                  <li key={i} className="truncate text-violetSyn">
                    Telegram: {String(b.masked ?? "redacted")} (sha256: {String(b.token_sha256 ?? "").slice(0, 10)}…)
                  </li>
                ))}
                {apk.developer_build_paths.map((dp) => (
                  <li key={dp} className="break-all text-crimsonCrit">Dev Path: {dp}</li>
                ))}
                {apk.hardcoded_urls.length === 0 &&
                  apk.firebase_urls.length === 0 &&
                  apk.telegram_bots_masked.length === 0 &&
                  apk.developer_build_paths.length === 0 && (
                    <li className="text-slate-500">No C2/bot/Firebase indicators found.</li>
                  )}
              </ul>
            </div>
          </div>

          <div className="grid gap-3 md:grid-cols-2">
            <div className="rounded border border-hairline bg-obsidian/70 p-3 text-xs">
              <div className="mb-1.5 flex items-center justify-between">
                <h4 className="font-mono text-[10px] font-bold uppercase tracking-wider text-slate-300">
                  Native .so Libraries ({apk.native_libraries.length})
                </h4>
                <span className="rounded border border-hairline bg-elevated px-1.5 py-0.5 font-mono text-[9px] text-slate-400">
                  Ghidra Stub Ready
                </span>
              </div>
              <SafeCodeBlock
                content={
                  apk.native_libraries.length > 0
                    ? JSON.stringify(apk.native_libraries, null, 2)
                    : "No native .so libraries present."
                }
                tainted
                maxHeightClass="max-h-44"
              />
            </div>

            <div className="rounded border border-hairline bg-obsidian/70 p-3 text-xs">
              <h4 className="mb-1.5 font-mono text-[10px] font-bold uppercase tracking-wider text-emeraldOk">
                YARA &amp; Structural Fingerprint ({apk.yara_matches.length} hits)
              </h4>
              <div className="mb-2">
                <HashPill prefix="KIT" value={apk.code_fingerprint_sha256} head={12} tail={8} />
              </div>
              <SafeCodeBlock
                content={
                  apk.yara_matches.length > 0
                    ? JSON.stringify(apk.yara_matches, null, 2)
                    : "No YARA rule matches."
                }
                maxHeightClass="max-h-36"
              />
            </div>
          </div>
        </div>
      ))}
    </div>
  );
}
