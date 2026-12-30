"""Abstract GraphStore interface shared by SQLite+NetworkX and Neo4j backends."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Sequence
from typing import Any, Literal

from adhiksha.schemas.enums import ConfidenceLevel, EdgeLabel, NodeLabel, ProviderMode
from adhiksha.schemas.graph import GraphEdge, GraphNode, SyndicateCluster

BackendName = Literal["neo4j", "sqlite_networkx"]

CONFIDENCE_RANK: dict[ConfidenceLevel, int] = {
    ConfidenceLevel.UNVERIFIED: 0,
    ConfidenceLevel.MEDIUM: 1,
    ConfidenceLevel.HIGH: 2,
    ConfidenceLevel.CONFIRMED: 3,
}

# Prefer retaining LIVE provenance metadata when merging duplicate observations;
# if a node only ever came from mock/demo_fixture, keep that transparency flag.
_PROVIDER_RANK: dict[ProviderMode, int] = {
    ProviderMode.UNCONFIGURED: 0,
    ProviderMode.CACHE: 1,
    ProviderMode.MOCK: 2,
    ProviderMode.DEMO_FIXTURE: 3,
    ProviderMode.LIVE: 4,
}


def merge_node_records(existing: GraphNode, incoming: GraphNode) -> GraphNode:
    """Deterministically merge two observations of the same canonical node_id."""
    merged_props: dict[str, Any] = dict(existing.properties)
    for key, val in incoming.properties.items():
        if val is None or val == "" or val == []:
            continue
        if isinstance(val, list) and isinstance(merged_props.get(key), list):
            combined = list(merged_props[key])
            for item in val:
                if item not in combined:
                    combined.append(item)
            merged_props[key] = combined
        elif key == "is_cloud_or_cdn" or key == "is_debug_cert":
            merged_props[key] = bool(merged_props.get(key, False) or val)
        else:
            merged_props[key] = val

    merged_cases = sorted(set(existing.case_ids) | set(incoming.case_ids))
    # Never overwrite demo/mock flag silently unless real live evidence also confirmed it.
    provider_mode = (
        incoming.provider_mode
        if _PROVIDER_RANK[incoming.provider_mode] >= _PROVIDER_RANK[existing.provider_mode]
        else existing.provider_mode
    )
    display_label = incoming.display_label or existing.display_label
    return GraphNode(
        node_id=existing.node_id,
        label=existing.label,
        display_label=display_label,
        properties=merged_props,
        case_ids=merged_cases,
        provider_mode=provider_mode,
    )


def merge_edge_records(existing: GraphEdge, incoming: GraphEdge) -> GraphEdge:
    """Deterministically merge two observations of the same canonical edge_id."""
    merged_props: dict[str, Any] = dict(existing.properties)
    for key, val in incoming.properties.items():
        if val is None or val == "" or val == []:
            continue
        if isinstance(val, list) and isinstance(merged_props.get(key), list):
            combined = list(merged_props[key])
            for item in val:
                if item not in combined:
                    combined.append(item)
            merged_props[key] = combined
        else:
            merged_props[key] = val

    confidence = (
        incoming.confidence
        if CONFIDENCE_RANK[incoming.confidence] >= CONFIDENCE_RANK[existing.confidence]
        else existing.confidence
    )
    provider_mode = (
        incoming.provider_mode
        if _PROVIDER_RANK[incoming.provider_mode] >= _PROVIDER_RANK[existing.provider_mode]
        else existing.provider_mode
    )
    return GraphEdge(
        edge_id=existing.edge_id,
        source_id=existing.source_id,
        target_id=existing.target_id,
        label=existing.label,
        weight=max(existing.weight, incoming.weight),
        confidence=confidence,
        source_tool_call_id=existing.source_tool_call_id or incoming.source_tool_call_id,
        provider_mode=provider_mode,
        properties=merged_props,
    )


class GraphStore(ABC):
    """Unified contract for Neo4j and SQLite+NetworkX knowledge graph backends."""

    backend_name: BackendName

    @abstractmethod
    def upsert_node(self, node: GraphNode) -> GraphNode:
        """Insert or deterministically merge a canonical GraphNode."""

    @abstractmethod
    def upsert_edge(self, edge: GraphEdge) -> GraphEdge:
        """Insert or deterministically merge a canonical GraphEdge."""

    def upsert_many(
        self,
        nodes: Sequence[GraphNode],
        edges: Sequence[GraphEdge],
    ) -> tuple[int, int]:
        """Upsert batches of nodes and edges; return (nodes_upserted, edges_upserted)."""
        for node in nodes:
            self.upsert_node(node)
        for edge in edges:
            self.upsert_edge(edge)
        return len(nodes), len(edges)

    @abstractmethod
    def get_node(self, node_id: str) -> GraphNode | None:
        """Fetch a node by canonical node_id."""

    @abstractmethod
    def get_edge(self, edge_id: str) -> GraphEdge | None:
        """Fetch an edge by canonical edge_id."""

    @abstractmethod
    def list_nodes(
        self,
        labels: Sequence[NodeLabel] | None = None,
        limit: int = 500,
    ) -> list[GraphNode]:
        """List stored nodes optionally filtered by NodeLabel."""

    @abstractmethod
    def list_edges(
        self,
        labels: Sequence[EdgeLabel] | None = None,
        limit: int = 2000,
    ) -> list[GraphEdge]:
        """List stored edges optionally filtered by EdgeLabel."""

    @abstractmethod
    def get_case_subgraph(
        self,
        case_id: str,
        hops: int = 2,
        exclude_supernodes: bool = True,
    ) -> tuple[list[GraphNode], list[GraphEdge]]:
        """Return bounded BFS neighborhood around case:{case_id}."""

    @abstractmethod
    def get_global_subgraph(
        self,
        node_types: Sequence[NodeLabel] | None = None,
        min_weight: float = 0.0,
        exclude_supernodes: bool = True,
        limit_nodes: int = 300,
    ) -> tuple[list[GraphNode], list[GraphEdge]]:
        """Return global syndicate canvas subset."""

    @abstractmethod
    def get_node_neighborhood(
        self,
        node_id: str,
    ) -> tuple[GraphNode | None, list[GraphNode], list[GraphEdge]]:
        """Return target node, adjacent neighbor nodes, and incident edges."""

    @abstractmethod
    def shortest_path(
        self,
        source_node_id: str,
        target_node_id: str,
        exclude_supernodes: bool = True,
    ) -> list[str]:
        """Return ordered canonical node_ids along shortest undirected path, or []."""

    @abstractmethod
    def upsert_cluster(self, cluster: SyndicateCluster) -> SyndicateCluster:
        """Persist a SyndicateCluster record."""

    @abstractmethod
    def list_clusters(self) -> list[SyndicateCluster]:
        """List all persisted SyndicateCluster records ordered by cluster_id."""

    @abstractmethod
    def get_cluster(self, cluster_id: str) -> SyndicateCluster | None:
        """Fetch a single SyndicateCluster by cluster_id."""

    @abstractmethod
    def clear_clusters(self) -> None:
        """Remove materialized SyndicateCluster records & LINKED_TO_CASE edges prior to re-clustering."""

    @abstractmethod
    def export_all(self) -> tuple[list[GraphNode], list[GraphEdge]]:
        """Export complete stored graph for deterministic analytics and testing."""

    @abstractmethod
    def count(self) -> tuple[int, int]:
        """Return (node_count, edge_count)."""

    @abstractmethod
    def close(self) -> None:
        """Release underlying connections/handles."""
