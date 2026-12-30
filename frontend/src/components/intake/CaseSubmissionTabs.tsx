"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Globe, Hash, Loader2, MessageSquareWarning } from "lucide-react";

import { api } from "@/lib/api";
import { AccessibleTabs } from "@/components/ui/AccessibleTabs";
import { useToast } from "@/components/ui/ToastProvider";

const IOC_TYPES = [
  { value: "upi_id", label: "UPI ID (VPA)" },
  { value: "utr_number", label: "12-digit UTR Number" },
  { value: "phone", label: "Phone Number (+91)" },
  { value: "domain", label: "Domain" },
  { value: "ip", label: "IP Address" },
  { value: "bank_account", label: "Bank Account (IFSC:Acct)" },
  { value: "crypto_trc20", label: "Crypto Wallet (TRC-20)" },
  { value: "crypto_btc", label: "Crypto Wallet (BTC)" },
  { value: "crypto_eth", label: "Crypto Wallet (ETH)" },
];

export function CaseSubmissionTabs() {
  const router = useRouter();
  const { notify } = useToast();
  const [tab, setTab] = useState("url");
  const [title, setTitle] = useState("");
  const [seedUrl, setSeedUrl] = useState("");
  const [iocType, setIocType] = useState("upi_id");
  const [iocValue, setIocValue] = useState("");
  const [complaint, setComplaint] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (tab === "url" && !seedUrl.trim()) {
      setError("Enter a suspicious URL to detonate inside the sandbox.");
      return;
    }
    if (tab === "ioc" && !iocValue.trim()) {
      setError("Enter an IOC value to investigate.");
      return;
    }
    if (tab === "text" && !complaint.trim()) {
      setError("Enter complaint text to triage.");
      return;
    }

    setSubmitting(true);
    try {
      const res = await api.createCase({
        title:
          title.trim() ||
          (tab === "url"
            ? `Phishing URL: ${seedUrl.trim().slice(0, 40)}`
            : tab === "ioc"
              ? `IOC Pivot: ${iocValue.trim()}`
              : "Text Complaint Triage"),
        seed_url: tab === "url" ? seedUrl.trim() : null,
        seed_iocs: tab === "ioc" ? [{ type: iocType, value: iocValue.trim() }] : [],
        complaint_text: tab === "text" ? complaint.trim() : "",
        auto_run: true,
      });
      notify({
        kind: "success",
        title: `Case ${res.case_id} created`,
        description: `Autonomous pipeline queued at ledger seq #${res.ledger_seq}.`,
      });
      router.push(`/cases/${encodeURIComponent(res.case_id)}`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to create case.";
      setError(msg);
      notify({ kind: "error", title: "Case creation failed", description: msg });
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="overflow-hidden rounded-lg border border-hairline bg-panel">
      <AccessibleTabs
        ariaLabel="Quick intake method"
        activeId={tab}
        onChange={(id) => {
          setTab(id);
          setError(null);
        }}
        tabs={[
          { id: "url", label: "Phishing URL", icon: <Globe className="h-3.5 w-3.5" aria-hidden="true" /> },
          { id: "ioc", label: "Direct IOC", icon: <Hash className="h-3.5 w-3.5" aria-hidden="true" /> },
          {
            id: "text",
            label: "Complaint Text",
            icon: <MessageSquareWarning className="h-3.5 w-3.5" aria-hidden="true" />,
          },
        ]}
      />

      <form onSubmit={handleSubmit} className="space-y-3 p-4">
        <label className="block space-y-1">
          <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
            Case Title (Optional)
          </span>
          <input
            type="text"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="Brief case reference…"
            className="w-full rounded border border-hairline bg-obsidian px-2.5 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyanIntel"
          />
        </label>

        {tab === "url" && (
          <label className="block space-y-1">
            <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
              Target URL (Detonated in Isolated Sandbox)
            </span>
            <input
              type="url"
              value={seedUrl}
              onChange={(e) => setSeedUrl(e.target.value)}
              placeholder="http://demo-phish:8090/echallan-pay"
              className="w-full rounded border border-hairline bg-obsidian px-2.5 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyanIntel"
            />
          </label>
        )}

        {tab === "ioc" && (
          <div className="grid gap-2.5 sm:grid-cols-3">
            <label className="block space-y-1">
              <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
                IOC Type
              </span>
              <select
                value={iocType}
                onChange={(e) => setIocType(e.target.value)}
                className="w-full rounded border border-hairline bg-obsidian px-2 py-1.5 text-xs text-slate-100 focus:border-cyanIntel"
              >
                {IOC_TYPES.map((t) => (
                  <option key={t.value} value={t.value}>
                    {t.label}
                  </option>
                ))}
              </select>
            </label>
            <label className="block space-y-1 sm:col-span-2">
              <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
                IOC Value
              </span>
              <input
                type="text"
                value={iocValue}
                onChange={(e) => setIocValue(e.target.value)}
                placeholder="e.g., demo.task.mule@okfake or 436300001234"
                className="w-full rounded border border-hairline bg-obsidian px-2.5 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyanIntel"
              />
            </label>
          </div>
        )}

        {tab === "text" && (
          <label className="block space-y-1">
            <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
              Raw Complaint / WhatsApp Chat Text
            </span>
            <textarea
              rows={3}
              value={complaint}
              onChange={(e) => setComplaint(e.target.value)}
              placeholder="Paste victim complaint containing phone numbers, UPI IDs, UTRs, or phishing links…"
              className="w-full rounded border border-hairline bg-obsidian px-2.5 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyanIntel"
            />
          </label>
        )}

        {error && (
          <div
            role="alert"
            className="rounded border border-crimsonCrit/50 bg-crimsonCrit/10 px-3 py-2 text-xs text-crimsonCrit"
          >
            {error}
          </div>
        )}

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={submitting}
            className="inline-flex items-center gap-2 rounded-md border border-slate-600 bg-elevated px-4 py-2 font-mono text-xs font-semibold uppercase tracking-wide text-slate-100 transition-colors hover:border-cyanIntel/60 hover:text-cyanIntel disabled:opacity-50"
          >
            {submitting && <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />}
            Start Investigation
          </button>
        </div>
      </form>
    </div>
  );
}
