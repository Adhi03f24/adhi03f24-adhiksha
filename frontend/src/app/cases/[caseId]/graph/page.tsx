"use client";

import { use, useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { ArrowLeft, PanelLeftClose, PanelLeftOpen, RefreshCw, Search } from "lucide-react";

import { api } from "@/lib/api";
import { NODE_VISUALS } from "@/lib/graphStyles";
import type { GraphResponse, NodeDetailResponse, NodeLabel } from "@/lib/types";
import { GraphFilterDrawer } from "@/components/graph/GraphFilterDrawer";
import { NodeEvidenceDrawer } from "@/components/graph/NodeEvidenceDrawer";
import {
  SyndicateGraphCanvas,
  type GraphLayoutMode,
} from "@/components/graph/SyndicateGraphCanvas";

const ALL_TYPES = Object.keys(NODE_VISUALS) as NodeLabel[];
const LAYOUTS: Array<{ id: GraphLayoutMode; label: string }> = [
  { id: "force", label: "Force" },
  { id: "concentric", label: "Concentric" },
  { id: "breadthfirst", label: "Breadthfirst" },
];

export default function SyndicateGraphPage({
  params,
}: {
  params: Promise<{ caseId: string }>;
}) {
  const { caseId: rawCaseId } = use(params);
  const caseId = decodeURIComponent(rawCaseId);

  const [viewScope, setViewScope] = useState<"case" | "global">("global");
  const [excludeSupernodes, setExcludeSupernodes] = useState(true);
  const [enabledTypes, setEnabledTypes] = useState<Set<NodeLabel>>(() => new Set(ALL_TYPES));
  const [showFilters, setShowFilters] = useState(true);
  const [layoutMode, setLayoutMode] = useState<GraphLayoutMode>("force");
  const [searchQuery, setSearchQuery] = useState("");
  const [graph, setGraph] = useState<GraphResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [nodeDetail, setNodeDetail] = useState<NodeDetailResponse | null>(null);
  const [nodeLoading, setNodeLoading] = useState(false);
  const [highlightOpsecPath, setHighlightOpsecPath] = useState(false);

  const loadGraph = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data =
        viewScope === "global"
          ? await api.getGlobalGraph(excludeSupernodes, 300)
          : await api.getCaseGraph(caseId, 3, excludeSupernodes);
      setGraph(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load knowledge graph.");
    } finally {
      setLoading(false);
    }
  }, [caseId, viewScope, excludeSupernodes]);

  useEffect(() => {
    void loadGraph();
  }, [loadGraph]);

  const handleSelectNode = useCallback(async (nodeId: string) => {
    setSelectedNodeId(nodeId);
    setHighlightOpsecPath(false);
    setNodeLoading(true);
    try {
      const d = await api.getNodeDetail(nodeId);
      setNodeDetail(d);
    } catch {
      setNodeDetail(null);
    } finally {
      setNodeLoading(false);
    }
  }, []);

  const filteredNodes = useMemo(
    () => (graph?.nodes ?? []).filter((n) => enabledTypes.has(n.label)),
    [graph, enabledTypes]
  );

  const filteredNodeIds = useMemo(
    () => new Set(filteredNodes.map((n) => n.node_id)),
    [filteredNodes]
  );

  const filteredEdges = useMemo(
    () =>
      (graph?.edges ?? []).filter(
        (e) => filteredNodeIds.has(e.source_id) && filteredNodeIds.has(e.target_id)
      ),
    [graph, filteredNodeIds]
  );

  const topOpsec = graph?.weakest_opsec_links?.[0] ?? null;
  const selectedOpsecMatch = useMemo(
    () =>
      selectedNodeId
        ? (graph?.weakest_opsec_links ?? []).find((o) => o.node_id === selectedNodeId) ?? null
        : null,
    [graph, selectedNodeId]
  );

  return (
    <div className="mx-auto max-w-[1600px] space-y-3">
      <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
        <div>
          <Link
            href={`/cases/${encodeURIComponent(caseId)}`}
            className="inline-flex items-center gap-1 font-mono text-[11px] text-cyanIntel hover:underline"
          >
            <ArrowLeft className="h-3 w-3" aria-hidden="true" />
            Back to {caseId} War Room
          </Link>
          <h1 className="mt-0.5 text-xl font-semibold tracking-tight text-slate-100">
            Attribution &amp; Syndicate Knowledge Graph
          </h1>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <div className="relative">
            <Search
              className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500"
              aria-hidden="true"
            />
            <input
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Find node / UPI / IP…"
              className="w-40 rounded border border-hairline bg-panel py-1.5 pl-8 pr-2 font-mono text-[11px] text-slate-100 placeholder:text-slate-500 focus:border-cyanIntel xl:w-48"
            />
          </div>

          <div
            role="group"
            aria-label="Graph layout mode"
            className="flex shrink-0 items-center gap-0.5 rounded border border-hairline bg-panel p-0.5"
          >
            {LAYOUTS.map((l) => (
              <button
                key={l.id}
                type="button"
                onClick={() => setLayoutMode(l.id)}
                className={`whitespace-nowrap rounded px-2 py-1 font-mono text-[10px] font-semibold uppercase transition-colors ${
                  layoutMode === l.id
                    ? "bg-elevated text-cyanIntel"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                {l.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => setShowFilters((p) => !p)}
            className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded border border-hairline bg-panel px-2 py-1.5 font-mono text-[10px] font-semibold uppercase text-slate-200 hover:border-cyanIntel/60 hover:text-cyanIntel"
          >
            {showFilters ? (
              <PanelLeftClose className="h-3.5 w-3.5" aria-hidden="true" />
            ) : (
              <PanelLeftOpen className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            Legend
          </button>

          <button
            type="button"
            onClick={() => void loadGraph()}
            className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded border border-hairline bg-panel px-2 py-1.5 font-mono text-[10px] font-semibold uppercase text-slate-200 hover:border-cyanIntel/60 hover:text-cyanIntel"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} aria-hidden="true" />
            Refresh
          </button>
        </div>
      </div>

      {error && (
        <div role="alert" className="rounded border border-crimsonCrit/50 bg-crimsonCrit/10 px-4 py-2 text-xs text-crimsonCrit">
          {error}
        </div>
      )}

      {graph && graph.clusters.length > 0 && (
        <div className="flex flex-wrap items-center gap-2 rounded-md border border-violetSyn/40 bg-violetSyn/10 px-3.5 py-2">
          <span className="font-mono text-[10px] font-bold uppercase tracking-wider text-violetSyn">
            Detected Syndicate Clusters:
          </span>
          {graph.clusters.map((c) => (
            <span
              key={c.cluster_id}
              className="rounded border border-violetSyn/40 bg-obsidian/80 px-2 py-0.5 font-mono text-[11px] tabular-nums text-violetSyn"
            >
              {c.cluster_id} · {c.case_count} cases · cohesion {Math.round(c.cohesion_score)}%
            </span>
          ))}
        </div>
      )}

      <div className="flex flex-col gap-3 lg:flex-row">
        {showFilters && (
          <GraphFilterDrawer
            viewScope={viewScope}
            onChangeScope={setViewScope}
            excludeSupernodes={excludeSupernodes}
            onToggleSupernodes={setExcludeSupernodes}
            enabledTypes={enabledTypes}
            onToggleType={(t) => {
              setEnabledTypes((prev) => {
                const next = new Set(prev);
                if (next.has(t)) next.delete(t);
                else next.add(t);
                return next;
              });
            }}
            onEnableAllTypes={() => setEnabledTypes(new Set(ALL_TYPES))}
            excludedCount={graph?.excluded_supernodes.length ?? 0}
            backendUsed={graph?.backend_used ?? "sqlite_networkx"}
          />
        )}

        <SyndicateGraphCanvas
          nodes={filteredNodes}
          edges={filteredEdges}
          clusters={graph?.clusters ?? []}
          excludedSupernodes={graph?.excluded_supernodes ?? []}
          topOpsecNodeId={topOpsec?.node_id ?? null}
          focusCaseId={caseId}
          selectedNodeId={selectedNodeId}
          layoutMode={layoutMode}
          searchQuery={searchQuery}
          highlightOpsecPath={highlightOpsecPath}
          onSelectNode={(id) => void handleSelectNode(id)}
          onClearHighlight={() => {
            setSelectedNodeId(null);
            setNodeDetail(null);
            setHighlightOpsecPath(false);
          }}
          onToggleHighlightPath={() => setHighlightOpsecPath((p) => !p)}
        />

        {(nodeLoading || nodeDetail) && (
          <NodeEvidenceDrawer
            detail={nodeDetail}
            loading={nodeLoading}
            opsecMatch={selectedOpsecMatch}
            onClose={() => {
              setSelectedNodeId(null);
              setNodeDetail(null);
            }}
          />
        )}
      </div>
    </div>
  );
}
