"use client";

import type { PermissionRiskItem } from "@/lib/types";
import { StatusChip } from "@/components/ui/StatusChip";

export function ApkPermissionsMatrix({ permissions }: { permissions: PermissionRiskItem[] }) {
  if (permissions.length === 0) {
    return (
      <p className="rounded border border-hairline bg-obsidian/60 p-4 text-xs text-slate-500">
        No permissions extracted.
      </p>
    );
  }

  return (
    <div className="overflow-x-auto rounded-lg border border-hairline bg-obsidian/70">
      <table className="w-full text-left text-xs">
        <thead className="border-b border-hairline bg-panel font-mono text-[10px] uppercase tracking-wider text-slate-400">
          <tr>
            <th className="px-3 py-2">Permission</th>
            <th className="px-3 py-2">Risk</th>
            <th className="px-3 py-2">Category</th>
            <th className="px-3 py-2">Forensic Rationale</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-hairline">
          {permissions.map((p, idx) => (
            <tr key={`${p.permission}-${idx}`} className="hover:bg-elevated/50">
              <td className="px-3 py-2 font-mono text-[11px] font-medium text-slate-100">
                {p.permission}
              </td>
              <td className="whitespace-nowrap px-3 py-2">
                <StatusChip status={p.risk_level} size="xs" />
              </td>
              <td className="whitespace-nowrap px-3 py-2 font-mono text-[10px] uppercase text-slate-300">
                {p.category}
              </td>
              <td className="px-3 py-2 text-[11px] text-slate-300">{p.rationale}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
