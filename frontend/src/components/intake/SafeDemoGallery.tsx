"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import {
  FileCode2,
  FlaskConical,
  Globe,
  Image as ImageIcon,
  Layers,
  Loader2,
  Play,
} from "lucide-react";

import { api } from "@/lib/api";
import { useToast } from "@/components/ui/ToastProvider";

const DEMO_CASES = [
  {
    id: "DEMO-2026-001",
    title: "Fake Utility KYC APK",
    subtitle: "kseb_bill_kyc_demo.apk · SMS steal perms + prompt-injection test",
    tag: "APK RE + Firewall",
    icon: FileCode2,
    accent: "text-crimsonCrit border-crimsonCrit/40 bg-crimsonCrit/10",
  },
  {
    id: "DEMO-2026-002",
    title: "e-Challan Phishing URL",
    subtitle: "demo-phish:8090/echallan-pay · Shared favicon MMH3 & Firebase",
    tag: "Web Sandbox",
    icon: Globe,
    accent: "text-cyanIntel border-cyanIntel/40 bg-cyanIntel/10",
  },
  {
    id: "DEMO-2026-003",
    title: "Task Scam + UPI Receipt",
    subtitle: "demo_003_upi_receipt.png · Local OCR extracts UTR, UPI & phone",
    tag: "Screenshot OCR",
    icon: ImageIcon,
    accent: "text-amberWarn border-amberWarn/40 bg-amberWarn/10",
  },
];

export function SafeDemoGallery({ onLoaded }: { onLoaded?: () => void }) {
  const router = useRouter();
  const { notify } = useToast();
  const [loadingId, setLoadingId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const launchSingle = async (fixtureId: string) => {
    setLoadingId(fixtureId);
    setError(null);
    try {
      const res = await api.loadDemoFixture(fixtureId, true);
      onLoaded?.();
      notify({
        kind: "info",
        title: `Loaded ${res.case_id}`,
        description: "Synthetic training fixture queued in sandbox.",
      });
      router.push(`/cases/${encodeURIComponent(res.case_id)}`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to load demo fixture.";
      setError(msg);
      notify({ kind: "error", title: "Sandbox launch failed", description: msg });
    } finally {
      setLoadingId(null);
    }
  };

  const launchAll = async () => {
    setLoadingId("ALL");
    setError(null);
    try {
      const res = await api.loadAllDemoSyndicate(true);
      onLoaded?.();
      notify({
        kind: "success",
        title: "3-Case Syndicate Sandbox Loaded",
        description: "Queued DEMO-2026-001, 002, and 003 for cross-case clustering.",
      });
      const target = res.case_ids[0] ?? "DEMO-2026-001";
      router.push(`/cases/${encodeURIComponent(target)}`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to load syndicate demo.";
      setError(msg);
      notify({ kind: "error", title: "Sandbox launch failed", description: msg });
    } finally {
      setLoadingId(null);
    }
  };

  return (
    <section
      aria-label="Safe Demo Fixture Gallery"
      className="rounded-lg border border-amberWarn/35 bg-gradient-to-br from-panel via-panel to-amberWarn/5 p-4"
    >
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <div className="flex items-center gap-2">
            <FlaskConical className="h-4 w-4 text-amberWarn" aria-hidden="true" />
            <h2 className="text-sm font-semibold text-slate-100">
              Safe Demo Case &amp; Syndicate Gallery
            </h2>
            <span className="rounded border border-amberWarn/40 bg-amberWarn/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-amberWarn">
              100% Synthetic
            </span>
          </div>
          <p className="mt-0.5 text-xs text-slate-400">
            Harmless RFC 5737 / local fixtures linking 3 cases into{" "}
            <span className="font-mono text-violetSyn">SYNDICATE-DEMO-01</span> with zero live malware contact.
          </p>
        </div>

        <button
          type="button"
          onClick={() => void launchAll()}
          disabled={loadingId !== null}
          className="inline-flex shrink-0 items-center justify-center gap-2 rounded-md border border-violetSyn/60 bg-violetSyn/20 px-4 py-2 font-mono text-xs font-semibold uppercase tracking-wide text-violetSyn transition-colors hover:bg-violetSyn/30 disabled:opacity-50"
        >
          {loadingId === "ALL" ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
          ) : (
            <Layers className="h-3.5 w-3.5" aria-hidden="true" />
          )}
          Load Safe Demo Syndicate (All 3)
        </button>
      </div>

      {error && (
        <div
          role="alert"
          className="mt-3 rounded border border-crimsonCrit/50 bg-crimsonCrit/10 px-3 py-2 text-xs text-crimsonCrit"
        >
          {error}
        </div>
      )}

      <div className="mt-3 grid gap-3 md:grid-cols-3">
        {DEMO_CASES.map(({ id, title, subtitle, tag, icon: Icon, accent }) => (
          <div
            key={id}
            className="flex flex-col justify-between rounded-md border border-hairline bg-obsidian/80 p-3 transition-colors hover:border-cyanIntel/40"
          >
            <div>
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-xs font-bold text-slate-100">{id}</span>
                <span className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] ${accent}`}>
                  <Icon className="h-3 w-3" aria-hidden="true" />
                  {tag}
                </span>
              </div>
              <div className="mt-1.5 text-xs font-semibold text-slate-200">{title}</div>
              <p className="mt-1 text-[11px] leading-snug text-slate-400">{subtitle}</p>
            </div>
            <button
              type="button"
              onClick={() => void launchSingle(id)}
              disabled={loadingId !== null}
              className="mt-3 inline-flex w-full items-center justify-center gap-1.5 rounded border border-hairline bg-elevated px-3 py-1.5 font-mono text-[11px] font-semibold uppercase tracking-wide text-cyanIntel transition-colors hover:border-cyanIntel/60 hover:bg-cyanIntel/10 disabled:opacity-50"
            >
              {loadingId === id ? (
                <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
              ) : (
                <Play className="h-3 w-3" aria-hidden="true" />
              )}
              Launch {id}
            </button>
          </div>
        ))}
      </div>
    </section>
  );
}
