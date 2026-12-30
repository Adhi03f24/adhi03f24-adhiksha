"use client";

import { Filter, ShieldBan } from "lucide-react";

import { NODE_VISUALS } from "@/lib/graphStyles";
import type { NodeLabel } from "@/lib/types";

interface GraphFilterDrawerProps {
  viewScope: "case" | "global";
  onChangeScope: (scope: "case" | "global") => void;
  excludeSupernodes: boolean;
  onToggleSupernodes: (val: boolean) => void;
  enabledTypes: Set<NodeLabel>;
  onToggleType: (type: NodeLabel) => void;
  onEnableAllTypes: () => void;
  excludedCount: number;
  backendUsed: string;
}

export function GraphFilterDrawer({
  viewScope,
  onChangeScope,
  excludeSupernodes,
  onToggleSupernodes,
  enabledTypes,
  onToggleType,
  onEnableAllTypes,
  excludedCount,
  backendUsed,
}: GraphFilterDrawerProps) {
  const allTypes = Object.keys(NODE_VISUALS) as NodeLabel[];

  return (
    <aside className="flex w-full flex-col gap-3 rounded-lg border border-hairline bg-panel p-3 lg:w-56 lg:shrink-0">
      <div className="flex items-center justify-between border-b border-hairline pb-2">
        <span className="inline-flex items-center gap-1.5 font-mono text-xs font-bold uppercase tracking-wider text-slate-100">
          <Filter className="h-3.5 w-3.5 text-cyanIntel" aria-hidden="true" />
          Filters
        </span>
        <span className="font-mono text-[10px] text-violetSyn">
          {backendUsed === "neo4j" ? "Neo4j 5" : "SQLite+NX"}
        </span>
      </div>

      {/* View Scope */}
      <div>
        <div className="mb-1.5 font-mono text-[10px] uppercase tracking-wider text-slate-400">
          Scope
        </div>
        <div className="grid grid-cols-2 gap-1 rounded bg-obsidian p-1">
          <button
            type="button"
            onClick={() => onChangeScope("case")}
            className={`whitespace-nowrap rounded px-1.5 py-1.5 font-mono text-[10px] font-semibold transition-colors ${
              viewScope === "case"
                ? "bg-cyanIntel/20 text-cyanIntel"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            Case Ego
          </button>
          <button
            type="button"
            onClick={() => onChangeScope("global")}
            className={`whitespace-nowrap rounded px-1.5 py-1.5 font-mono text-[10px] font-semibold transition-colors ${
              viewScope === "global"
                ? "bg-violetSyn/20 text-violetSyn"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            Global Gang
          </button>
        </div>
      </div>

      {/* Supernode exclusion */}
      <label className="flex cursor-pointer items-start gap-2 rounded border border-hairline bg-obsidian/70 p-2.5">
        <input
          type="checkbox"
          checked={excludeSupernodes}
          onChange={(e) => onToggleSupernodes(e.target.checked)}
          className="mt-0.5 h-3.5 w-3.5 rounded border-slate-600 bg-obsidian text-cyanIntel"
        />
        <div className="min-w-0 text-xs">
          <div className="flex items-center gap-1 font-medium text-slate-200">
            <ShieldBan className="h-3 w-3 text-amberWarn" aria-hidden="true" />
            Hide CDN Supernodes
          </div>
          <p className="mt-0.5 text-[10px] text-slate-400">
            Excludes Cloudflare, debug certs &amp; high-degree noise ({excludedCount} detected).
          </p>
        </div>
      </label>

      {/* Node Types Legend & Filter */}
      <div className="flex-1 overflow-y-auto">
        <div className="mb-1.5 flex items-center justify-between">
          <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
            Ontology Types ({enabledTypes.size}/{allTypes.length})
          </span>
          <button
            type="button"
            onClick={onEnableAllTypes}
            className="font-mono text-[10px] text-cyanIntel hover:underline"
          >
            All
          </button>
        </div>
        <ul className="space-y-1">
          {allTypes.map((t) => {
            const spec = NODE_VISUALS[t];
            const active = enabledTypes.has(t);
            return (
              <li key={t}>
                <label className="flex cursor-pointer items-center gap-2 rounded px-1.5 py-1 text-xs hover:bg-elevated">
                  <input
                    type="checkbox"
                    checked={active}
                    onChange={() => onToggleType(t)}
                    className="h-3 w-3 rounded border-slate-600 bg-obsidian"
                  />
                  <span
                    className="h-2.5 w-2.5 shrink-0 rounded-sm border"
                    style={{ backgroundColor: spec.color, borderColor: spec.border }}
                    aria-hidden="true"
                  />
                  <span className="truncate font-mono text-[11px] text-slate-200">{spec.label}</span>
                </label>
              </li>
            );
          })}
        </ul>
      </div>
    </aside>
  );
}
