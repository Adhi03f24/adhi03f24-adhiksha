"use client";

import { useCallback, useEffect, useState } from "react";
import { Loader2, ShieldAlert, ShieldCheck } from "lucide-react";

import { api } from "@/lib/api";
import type { CaseSummary, LedgerEntry, LedgerVerificationResult } from "@/lib/types";
import { formatUtcShort } from "@/lib/utils";
import { HashPill } from "@/components/ui/HashPill";
import { StatusChip } from "@/components/ui/StatusChip";

export default function LedgerPage() {
  const [cases, setCases] = useState<CaseSummary[]>([]);
  const [selectedCase, setSelectedCase] = useState<string>("");
  const [entries, setEntries] = useState<LedgerEntry[]>([]);
  const [verification, setVerification] = useState<LedgerVerificationResult | null>(null);
  const [verifying, setVerifying] = useState(false);

  const verifyAll = useCallback(async () => {
    setVerifying(true);
    try {
      const res = await api.verifyLedger(selectedCase || undefined);
      setVerification(res);
    } catch {
      setVerification(null);
    } finally {
      setVerifying(false);
    }
  }, [selectedCase]);

  useEffect(() => {
    const init = async () => {
      try {
        const list = await api.listCases({ includeArchived: true, limit: 100 });
        setCases(list.items);
        if (list.items.length > 0 && !selectedCase) {
          setSelectedCase(list.items[0].case_id);
        }
      } catch {
        // ignore
      }
    };
    void init();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (!selectedCase) {
      setEntries([]);
      return;
    }
    const loadEntries = async () => {
      try {
        const res = await api.getCaseLedger(selectedCase, 300);
        setEntries(res.items);
      } catch {
        setEntries([]);
      }
    };
    void loadEntries();
    void verifyAll();
  }, [selectedCase, verifyAll]);

  return (
    <div className="mx-auto max-w-7xl space-y-4">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <p className="font-mono text-[11px] uppercase tracking-[0.2em] text-emeraldOk">
            SHA-256 Hash-Chained Append-Only SQLite Ledger
          </p>
          <h1 className="text-xl font-bold text-slate-100">Immutable Chain-of-Custody Audit Ledger</h1>
        </div>

        <button
          type="button"
          disabled={verifying}
          onClick={() => void verifyAll()}
          className="inline-flex items-center gap-2 rounded-md border border-emeraldOk/60 bg-emeraldOk/15 px-4 py-2 font-mono text-xs font-semibold uppercase text-emeraldOk hover:bg-emeraldOk/25 disabled:opacity-50"
        >
          {verifying ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
          ) : (
            <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
          )}
          Verify Full Hash Chain
        </button>
      </div>

      {verification && (
        <div
          className={`flex flex-wrap items-center justify-between gap-3 rounded-lg border p-3.5 text-xs ${
            verification.valid
              ? "border-emeraldOk/50 bg-emeraldOk/10 text-emeraldOk"
              : "border-crimsonCrit/60 bg-crimsonCrit/10 text-crimsonCrit"
          }`}
        >
          <div className="flex items-center gap-2">
            {verification.valid ? (
              <ShieldCheck className="h-5 w-5" aria-hidden="true" />
            ) : (
              <ShieldAlert className="h-5 w-5" aria-hidden="true" />
            )}
            <span className="font-mono font-bold uppercase">
              {verification.valid ? "Cryptographic Chain Verified" : `Tamper Detected at seq #${verification.first_tampered_seq}`}
            </span>
            <span className="font-mono tabular-nums text-slate-200">
              ({verification.checked_entries} entries checked)
            </span>
          </div>
          <HashPill prefix="HEAD" value={verification.head_hash} head={12} tail={8} />
        </div>
      )}

      <div className="flex flex-wrap items-center gap-3 rounded-lg border border-hairline bg-panel p-3">
        <label className="flex items-center gap-2 text-xs">
          <span className="font-mono uppercase tracking-wider text-slate-400">Case Filter</span>
          <select
            value={selectedCase}
            onChange={(e) => setSelectedCase(e.target.value)}
            className="rounded border border-hairline bg-obsidian px-2.5 py-1.5 font-mono text-xs text-slate-100 focus:border-cyanIntel"
          >
            <option value="">Select a case…</option>
            {cases.map((c) => (
              <option key={c.case_id} value={c.case_id}>
                {c.case_id} — {c.title}
              </option>
            ))}
          </select>
        </label>
        <span className="font-mono text-[11px] text-slate-400">
          Showing {entries.length} immutable record(s)
        </span>
      </div>

      <section className="overflow-hidden rounded-lg border border-hairline bg-panel">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-hairline bg-obsidian/80 font-mono text-[10px] uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-3 py-2.5">Seq</th>
                <th className="px-3 py-2.5">Timestamp (UTC)</th>
                <th className="px-3 py-2.5">Event Type</th>
                <th className="px-3 py-2.5">Actor</th>
                <th className="px-3 py-2.5">Tool Call ID</th>
                <th className="px-3 py-2.5">Prev Hash</th>
                <th className="px-3 py-2.5">Entry Hash</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-hairline">
              {entries.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                    Select a case above to inspect its SHA-256 hash-chained audit entries.
                  </td>
                </tr>
              ) : (
                entries.map((entry) => (
                  <tr key={entry.seq_id} className="hover:bg-elevated/50">
                    <td className="px-3 py-2 font-mono font-bold tabular-nums text-cyanIntel">
                      #{entry.seq_id}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-[10px] text-slate-400">
                      {formatUtcShort(entry.timestamp_utc)}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2">
                      <StatusChip status={entry.event_type} size="xs" />
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-[11px] text-slate-200">
                      {entry.actor_id}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-[10px] text-slate-300">
                      {entry.tool_call_id}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2">
                      <HashPill value={entry.prev_hash} head={6} tail={4} />
                    </td>
                    <td className="whitespace-nowrap px-3 py-2">
                      <HashPill value={entry.entry_hash} head={8} tail={6} />
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
