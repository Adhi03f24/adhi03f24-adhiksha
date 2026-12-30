"use client";

import { useEffect, useRef } from "react";
import cytoscape, { type Core, type ElementDefinition, type LayoutOptions } from "cytoscape";
import fcose from "cytoscape-fcose";
import { Download, Maximize2, Route, ZoomIn, ZoomOut } from "lucide-react";

import { CYTOSCAPE_STYLESHEET, EDGE_COLORS, NODE_VISUALS } from "@/lib/graphStyles";
import type { GraphEdge, GraphNode, NodeLabel, SyndicateCluster } from "@/lib/types";
import { useToast } from "@/components/ui/ToastProvider";

export type GraphLayoutMode = "force" | "concentric" | "breadthfirst";

let fcoseRegistered = false;
if (typeof window !== "undefined" && !fcoseRegistered) {
  try {
    cytoscape.use(fcose);
    fcoseRegistered = true;
  } catch {
    // fallback to built-in cose layout
  }
}

function makeLayout(mode: GraphLayoutMode, rootCaseId: string): LayoutOptions {
  if (mode === "concentric") {
    return {
      name: "concentric",
      animate: false,
      padding: 48,
      spacingFactor: 1.15,
      concentric: (node: cytoscape.NodeSingular) => {
        if (node.id() === `case:${rootCaseId}`) return 10;
        if (node.data("nodeType") === "SyndicateCluster") return 8;
        if (node.data("nodeType") === "BankAccount" || node.data("nodeType") === "UPI_ID") return 6;
        return 3;
      },
      levelWidth: () => 2,
    } as unknown as LayoutOptions;
  }
  if (mode === "breadthfirst") {
    return {
      name: "breadthfirst",
      animate: false,
      directed: false,
      padding: 48,
      spacingFactor: 1.15,
      roots: `#case\\:${rootCaseId}`,
    } as unknown as LayoutOptions;
  }
  if (fcoseRegistered) {
    return {
      name: "fcose",
      animate: false,
      randomize: true,
      quality: "default",
      nodeSeparation: 110,
      idealEdgeLength: 130,
      padding: 44,
    } as unknown as LayoutOptions;
  }
  return { name: "cose", animate: false, padding: 44 } as LayoutOptions;
}

interface SyndicateGraphCanvasProps {
  nodes: GraphNode[];
  edges: GraphEdge[];
  clusters: SyndicateCluster[];
  excludedSupernodes: string[];
  topOpsecNodeId: string | null;
  focusCaseId: string;
  selectedNodeId: string | null;
  layoutMode: GraphLayoutMode;
  searchQuery: string;
  highlightOpsecPath: boolean;
  onSelectNode: (nodeId: string) => void;
  onClearHighlight: () => void;
  onToggleHighlightPath: () => void;
}

export function SyndicateGraphCanvas({
  nodes,
  edges,
  clusters,
  excludedSupernodes,
  topOpsecNodeId,
  focusCaseId,
  selectedNodeId,
  layoutMode,
  searchQuery,
  highlightOpsecPath,
  onSelectNode,
  onClearHighlight,
  onToggleHighlightPath,
}: SyndicateGraphCanvasProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const cyRef = useRef<Core | null>(null);
  const { notify } = useToast();

  useEffect(() => {
    if (!containerRef.current) return;

    const superSet = new Set(excludedSupernodes);
    const nodeIds = new Set(nodes.map((n) => n.node_id));

    const elements: ElementDefinition[] = [];
    const clusterParentByNode = new Map<string, string>();
    for (const c of clusters) {
      const hullId = `hull:${c.cluster_id}`;
      let members = 0;
      for (const cid of c.case_ids) {
        const nid = `case:${cid}`;
        if (nodeIds.has(nid) && !clusterParentByNode.has(nid)) {
          clusterParentByNode.set(nid, hullId);
          members += 1;
        }
      }
      if (members >= 1) {
        elements.push({
          data: {
            id: hullId,
            shortLabel: `${c.cluster_id} (${c.case_count} cases)`,
          },
          classes: "cluster-hull",
        });
      }
    }

    for (const n of nodes) {
      const visual = NODE_VISUALS[n.label as NodeLabel] ?? NODE_VISUALS.Alias;
      const classes: string[] = [];
      if (n.node_id === topOpsecNodeId) classes.push("opsec-top");
      if (superSet.has(n.node_id)) classes.push("supernode");

      elements.push({
        data: {
          id: n.node_id,
          shortLabel:
            n.display_label.length > 22
              ? `${n.display_label.slice(0, 19)}…`
              : n.display_label,
          fullLabel: n.display_label,
          nodeType: n.label,
          shape: visual.shape,
          bgColor: visual.color,
          borderColor: visual.border,
          size: visual.size,
          parent: clusterParentByNode.get(n.node_id),
        },
        classes: classes.join(" "),
      });
    }

    for (const e of edges) {
      if (!nodeIds.has(e.source_id) || !nodeIds.has(e.target_id)) continue;
      elements.push({
        data: {
          id: e.edge_id,
          source: e.source_id,
          target: e.target_id,
          edgeLabel: e.label.replaceAll("_", " "),
          edgeColor: EDGE_COLORS[e.label] ?? "#64748B",
          strokeWidth: Math.max(1.5, Math.min(4, 1.5 + e.weight)),
        },
      });
    }

    const cy = cytoscape({
      container: containerRef.current,
      elements,
      style: CYTOSCAPE_STYLESHEET,
      minZoom: 0.2,
      maxZoom: 3.0,
      wheelSensitivity: 0.22,
      layout: makeLayout(layoutMode, focusCaseId),
    });

    cy.on("tap", "node", (evt) => {
      const id = evt.target.id();
      if (id.startsWith("hull:")) return;
      onSelectNode(id);
    });

    cy.on("tap", (evt) => {
      if (evt.target === cy) onClearHighlight();
    });

    cyRef.current = cy;
    return () => {
      cy.destroy();
      cyRef.current = null;
    };
  }, [nodes, edges, clusters, excludedSupernodes, topOpsecNodeId, focusCaseId, layoutMode, onSelectNode, onClearHighlight]);

  // Apply selection, search focus, and OPSEC shortest path highlights cleanly.
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.elements().removeClass("dimmed highlighted");

    const q = searchQuery.trim().toLowerCase();
    if (q) {
      const matches = cy.nodes().filter((n) => {
        if (n.id().startsWith("hull:")) return false;
        const full = String(n.data("fullLabel") ?? "").toLowerCase();
        return full.includes(q) || n.id().toLowerCase().includes(q);
      });
      if (matches.nonempty()) {
        cy.elements().not(matches.closedNeighborhood()).not(".cluster-hull").addClass("dimmed");
        matches.addClass("highlighted");
        cy.animate({ fit: { eles: matches.closedNeighborhood(), padding: 70 }, duration: 240 });
        return;
      }
    }

    if (highlightOpsecPath && topOpsecNodeId) {
      const src = cy.getElementById(`case:${focusCaseId}`);
      const dst = cy.getElementById(topOpsecNodeId);
      if (src.nonempty() && dst.nonempty()) {
        const dijkstra = cy.elements().dijkstra({ root: src, directed: false });
        const path = dijkstra.pathTo(dst);
        if (path.nonempty()) {
          cy.elements().addClass("dimmed");
          path.removeClass("dimmed").addClass("highlighted");
          return;
        }
      }
    }

    if (selectedNodeId) {
      const target = cy.getElementById(selectedNodeId);
      if (target.nonempty()) {
        cy.elements().not(target.closedNeighborhood()).not(".cluster-hull").addClass("dimmed");
        target.closedNeighborhood().removeClass("dimmed");
        target.select();
      }
    }
  }, [selectedNodeId, highlightOpsecPath, topOpsecNodeId, focusCaseId, searchQuery]);

  const handleExportPng = () => {
    const cy = cyRef.current;
    if (!cy) return;
    try {
      const dataUrl = cy.png({ full: true, bg: "#090B10", scale: 2 });
      const a = document.createElement("a");
      a.href = dataUrl;
      a.download = `${focusCaseId}_syndicate_graph.png`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      notify({
        kind: "success",
        title: "Graph PNG exported",
        description: `Saved ${focusCaseId}_syndicate_graph.png`,
      });
    } catch {
      notify({ kind: "error", title: "PNG export failed", description: "Unable to serialize canvas." });
    }
  };

  return (
    <div className="relative flex h-[640px] flex-1 flex-col overflow-hidden rounded-md border border-hairline bg-obsidian">
      <div className="pointer-events-none absolute left-3 top-3 z-10 flex flex-wrap items-center gap-2">
        <span className="rounded border border-hairline bg-panel/90 px-2 py-1 font-mono text-[10px] tabular-nums text-slate-300 backdrop-blur">
          {nodes.length} nodes · {edges.length} edges
        </span>
        {topOpsecNodeId && (
          <span className="rounded border border-amberWarn/40 bg-amberWarn/10 px-2 py-1 font-mono text-[10px] font-semibold text-amberWarn backdrop-blur">
            Amber Ring = Weakest OPSEC Link
          </span>
        )}
      </div>

      <div className="absolute right-3 top-3 z-10 flex items-center gap-1.5">
        {topOpsecNodeId && (
          <button
            type="button"
            onClick={onToggleHighlightPath}
            className={`inline-flex items-center gap-1 rounded border px-2.5 py-1.5 font-mono text-[10px] font-semibold uppercase backdrop-blur transition-colors ${
              highlightOpsecPath
                ? "border-amberWarn bg-amberWarn/25 text-amberWarn"
                : "border-hairline bg-panel/90 text-slate-200 hover:border-amberWarn/60 hover:text-amberWarn"
            }`}
          >
            <Route className="h-3.5 w-3.5" aria-hidden="true" />
            {highlightOpsecPath ? "Clear Path" : "OPSEC Path"}
          </button>
        )}
        <button
          type="button"
          onClick={handleExportPng}
          title="Export Graph PNG"
          className="inline-flex items-center gap-1 rounded border border-hairline bg-panel/90 px-2.5 py-1.5 font-mono text-[10px] font-semibold uppercase text-slate-200 backdrop-blur hover:border-cyanIntel/60 hover:text-cyanIntel"
        >
          <Download className="h-3.5 w-3.5" aria-hidden="true" />
          PNG
        </button>
        <button
          type="button"
          aria-label="Zoom in"
          onClick={() => {
            const cy = cyRef.current;
            if (cy) cy.zoom(cy.zoom() * 1.25);
          }}
          className="rounded border border-hairline bg-panel/90 p-1.5 text-slate-300 backdrop-blur hover:border-cyanIntel/60 hover:text-cyanIntel"
        >
          <ZoomIn className="h-3.5 w-3.5" aria-hidden="true" />
        </button>
        <button
          type="button"
          aria-label="Zoom out"
          onClick={() => {
            const cy = cyRef.current;
            if (cy) cy.zoom(cy.zoom() * 0.8);
          }}
          className="rounded border border-hairline bg-panel/90 p-1.5 text-slate-300 backdrop-blur hover:border-cyanIntel/60 hover:text-cyanIntel"
        >
          <ZoomOut className="h-3.5 w-3.5" aria-hidden="true" />
        </button>
        <button
          type="button"
          aria-label="Zoom to fit"
          onClick={() => cyRef.current?.fit(undefined, 40)}
          className="rounded border border-hairline bg-panel/90 p-1.5 text-slate-300 backdrop-blur hover:border-cyanIntel/60 hover:text-cyanIntel"
        >
          <Maximize2 className="h-3.5 w-3.5" aria-hidden="true" />
        </button>
      </div>

      <div ref={containerRef} className="h-full w-full" aria-label="Interactive Syndicate Knowledge Graph" />

      {nodes.length === 0 && (
        <div className="pointer-events-none absolute inset-0 flex items-center justify-center text-xs text-slate-500">
          No graph nodes match the current filters.
        </div>
      )}
    </div>
  );
}
