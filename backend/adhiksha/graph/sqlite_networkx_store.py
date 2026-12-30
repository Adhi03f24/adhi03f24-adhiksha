"""Default zero-config SQLite WAL + NetworkX MultiDiGraph knowledge graph backend."""

from __future__ import annotations

import json
from collections import deque
from collections.abc import Sequence
from datetime import UTC, datetime

import networkx as nx

from adhiksha.db.database import AppDatabase
from adhiksha.graph.base import GraphStore, merge_edge_records, merge_node_records
from adhiksha.graph.clustering import is_supernode
from adhiksha.schemas.enums import ConfidenceLevel, EdgeLabel, NodeLabel, ProviderMode
from adhiksha.schemas.graph import GraphEdge, GraphNode, SyndicateCluster


class SQLiteNetworkXGraphStore(GraphStore):
    """Persists kg_nodes/kg_edges/kg_clusters in SQLite WAL and mirrors into NetworkX."""

    backend_name = "sqlite_networkx"

    def __init__(self, app_db: AppDatabase) -> None:
        self._db = app_db
        self._graph: nx.MultiDiGraph = nx.MultiDiGraph()
        self._nodes: dict[str, GraphNode] = {}
        self._edges: dict[str, GraphEdge] = {}
        self._hydrate()

    def _hydrate(self) -> None:
        self._graph.clear()
        self._nodes.clear()
        self._edges.clear()
        with self._db.session() as conn:
            node_rows = conn.execute("SELECT * FROM kg_nodes").fetchall()
            for r in node_rows:
                node = GraphNode(
                    node_id=str(r["node_id"]),
                    label=NodeLabel(str(r["label"])),
                    display_label=str(r["display_label"]),
                    properties=json.loads(str(r["properties_json"])),
                    case_ids=json.loads(str(r["case_ids_json"])),
                    provider_mode=ProviderMode(str(r["provider_mode"])),
                )
                self._nodes[node.node_id] = node
                self._graph.add_node(node.node_id, label=node.label.value)

            edge_rows = conn.execute("SELECT * FROM kg_edges").fetchall()
            for r in edge_rows:
                edge = GraphEdge(
                    edge_id=str(r["edge_id"]),
                    source_id=str(r["source_id"]),
                    target_id=str(r["target_id"]),
                    label=EdgeLabel(str(r["label"])),
                    weight=float(r["weight"]),
                    confidence=ConfidenceLevel(str(r["confidence"])),
                    source_tool_call_id=str(r["source_tool_call_id"]),
                    provider_mode=ProviderMode(str(r["provider_mode"])),
                    properties=json.loads(str(r["properties_json"])),
                )
                self._edges[edge.edge_id] = edge
                self._graph.add_edge(edge.source_id, edge.target_id, key=edge.edge_id)

    def upsert_node(self, node: GraphNode) -> GraphNode:
        existing = self._nodes.get(node.node_id)
        merged = merge_node_records(existing, node) if existing else node
        now_utc = datetime.now(UTC).isoformat()
        with self._db.session() as conn:
            conn.execute(
                """
                INSERT INTO kg_nodes (
                    node_id, label, display_label, properties_json,
                    case_ids_json, provider_mode, updated_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(node_id) DO UPDATE SET
                    label = excluded.label,
                    display_label = excluded.display_label,
                    properties_json = excluded.properties_json,
                    case_ids_json = excluded.case_ids_json,
                    provider_mode = excluded.provider_mode,
                    updated_at_utc = excluded.updated_at_utc
                """,
                (
                    merged.node_id,
                    merged.label.value,
                    merged.display_label,
                    json.dumps(merged.properties, sort_keys=True, default=str),
                    json.dumps(merged.case_ids),
                    merged.provider_mode.value,
                    now_utc,
                ),
            )
        self._nodes[merged.node_id] = merged
        self._graph.add_node(merged.node_id, label=merged.label.value)
        return merged

    def upsert_edge(self, edge: GraphEdge) -> GraphEdge:
        existing = self._edges.get(edge.edge_id)
        merged = merge_edge_records(existing, edge) if existing else edge
        now_utc = datetime.now(UTC).isoformat()
        with self._db.session() as conn:
            conn.execute(
                """
                INSERT INTO kg_edges (
                    edge_id, source_id, target_id, label, weight, confidence,
                    source_tool_call_id, provider_mode, properties_json, updated_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(edge_id) DO UPDATE SET
                    weight = excluded.weight,
                    confidence = excluded.confidence,
                    source_tool_call_id = excluded.source_tool_call_id,
                    provider_mode = excluded.provider_mode,
                    properties_json = excluded.properties_json,
                    updated_at_utc = excluded.updated_at_utc
                """,
                (
                    merged.edge_id,
                    merged.source_id,
                    merged.target_id,
                    merged.label.value,
                    merged.weight,
                    merged.confidence.value,
                    merged.source_tool_call_id,
                    merged.provider_mode.value,
                    json.dumps(merged.properties, sort_keys=True, default=str),
                    now_utc,
                ),
            )
        self._edges[merged.edge_id] = merged
        self._graph.add_edge(merged.source_id, merged.target_id, key=merged.edge_id)
        return merged

    def get_node(self, node_id: str) -> GraphNode | None:
        return self._nodes.get(node_id)

    def get_edge(self, edge_id: str) -> GraphEdge | None:
        return self._edges.get(edge_id)

    def list_nodes(
        self,
        labels: Sequence[NodeLabel] | None = None,
        limit: int = 500,
    ) -> list[GraphNode]:
        label_set = set(labels) if labels else None
        out = [
            node
            for node in self._nodes.values()
            if label_set is None or node.label in label_set
        ]
        out.sort(key=lambda n: n.node_id)
        return out[:limit]

    def list_edges(
        self,
        labels: Sequence[EdgeLabel] | None = None,
        limit: int = 2000,
    ) -> list[GraphEdge]:
        label_set = set(labels) if labels else None
        out = [
            edge
            for edge in self._edges.values()
            if label_set is None or edge.label in label_set
        ]
        out.sort(key=lambda e: e.edge_id)
        return out[:limit]

    def _excluded_set(self) -> set[str]:
        return {
            nid for nid, node in self._nodes.items() if is_supernode(node)[0]
        }

    def get_case_subgraph(
        self,
        case_id: str,
        hops: int = 2,
        exclude_supernodes: bool = True,
    ) -> tuple[list[GraphNode], list[GraphEdge]]:
        start = f"case:{case_id}"
        if start not in self._nodes:
            return [], []
        excluded = self._excluded_set() if exclude_supernodes else set()
        undirected = self._graph.to_undirected(as_view=True)

        visited: set[str] = {start}
        queue: deque[tuple[str, int]] = deque([(start, 0)])
        while queue:
            cur, depth = queue.popleft()
            if depth >= hops:
                continue
            for nxt in sorted(undirected.neighbors(cur)):
                if nxt in visited or nxt in excluded:
                    continue
                visited.add(nxt)
                queue.append((nxt, depth + 1))

        nodes = sorted((self._nodes[nid] for nid in visited if nid in self._nodes), key=lambda n: n.node_id)
        edges = sorted(
            (e for e in self._edges.values() if e.source_id in visited and e.target_id in visited),
            key=lambda e: e.edge_id,
        )
        return nodes, edges

    def get_global_subgraph(
        self,
        node_types: Sequence[NodeLabel] | None = None,
        min_weight: float = 0.0,
        exclude_supernodes: bool = True,
        limit_nodes: int = 300,
    ) -> tuple[list[GraphNode], list[GraphEdge]]:
        excluded = self._excluded_set() if exclude_supernodes else set()
        allowed_labels = set(node_types) if node_types else None
        kept_nodes = sorted(
            (
                n
                for n in self._nodes.values()
                if n.node_id not in excluded and (allowed_labels is None or n.label in allowed_labels)
            ),
            key=lambda n: n.node_id,
        )[:limit_nodes]
        kept_ids = {n.node_id for n in kept_nodes}
        kept_edges = sorted(
            (
                e
                for e in self._edges.values()
                if e.source_id in kept_ids and e.target_id in kept_ids and e.weight >= min_weight
            ),
            key=lambda e: e.edge_id,
        )
        return kept_nodes, kept_edges

    def get_node_neighborhood(
        self,
        node_id: str,
    ) -> tuple[GraphNode | None, list[GraphNode], list[GraphEdge]]:
        center = self._nodes.get(node_id)
        if center is None:
            return None, [], []
        incident = sorted(
            (e for e in self._edges.values() if e.source_id == node_id or e.target_id == node_id),
            key=lambda e: e.edge_id,
        )
        neighbor_ids = {
            e.target_id if e.source_id == node_id else e.source_id for e in incident
        }
        neighbors = sorted(
            (self._nodes[nid] for nid in neighbor_ids if nid in self._nodes),
            key=lambda n: n.node_id,
        )
        return center, neighbors, incident

    def shortest_path(
        self,
        source_node_id: str,
        target_node_id: str,
        exclude_supernodes: bool = True,
    ) -> list[str]:
        if source_node_id not in self._nodes or target_node_id not in self._nodes:
            return []
        excluded = self._excluded_set() if exclude_supernodes else set()
        if source_node_id in excluded or target_node_id in excluded:
            return []
        simple = nx.Graph()
        for nid in self._nodes:
            if nid not in excluded:
                simple.add_node(nid)
        for edge in self._edges.values():
            if edge.source_id in excluded or edge.target_id in excluded:
                continue
            simple.add_edge(edge.source_id, edge.target_id)
        try:
            return [str(nid) for nid in nx.shortest_path(simple, source_node_id, target_node_id)]
        except nx.NetworkXNoPath:
            return []

    def upsert_cluster(self, cluster: SyndicateCluster) -> SyndicateCluster:
        with self._db.session() as conn:
            conn.execute(
                """
                INSERT INTO kg_clusters (
                    cluster_id, label, case_ids_json, case_count, cohesion_score,
                    shared_node_ids_json, shared_summary_json, weakest_opsec_node_id, created_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cluster_id) DO UPDATE SET
                    label = excluded.label,
                    case_ids_json = excluded.case_ids_json,
                    case_count = excluded.case_count,
                    cohesion_score = excluded.cohesion_score,
                    shared_node_ids_json = excluded.shared_node_ids_json,
                    shared_summary_json = excluded.shared_summary_json,
                    weakest_opsec_node_id = excluded.weakest_opsec_node_id,
                    created_at_utc = excluded.created_at_utc
                """,
                (
                    cluster.cluster_id,
                    cluster.label,
                    json.dumps(cluster.case_ids),
                    cluster.case_count,
                    cluster.cohesion_score,
                    json.dumps(cluster.shared_node_ids),
                    json.dumps(cluster.shared_infra_summary),
                    cluster.weakest_opsec_node_id,
                    cluster.created_at_utc.isoformat(),
                ),
            )
        return cluster

    def list_clusters(self) -> list[SyndicateCluster]:
        with self._db.session() as conn:
            rows = conn.execute("SELECT * FROM kg_clusters ORDER BY cluster_id ASC").fetchall()
        return [
            SyndicateCluster(
                cluster_id=str(r["cluster_id"]),
                label=str(r["label"]),
                case_ids=json.loads(str(r["case_ids_json"])),
                case_count=int(r["case_count"]),
                cohesion_score=float(r["cohesion_score"]),
                shared_node_ids=json.loads(str(r["shared_node_ids_json"])),
                shared_infra_summary=json.loads(str(r["shared_summary_json"])),
                weakest_opsec_node_id=r["weakest_opsec_node_id"],
                created_at_utc=datetime.fromisoformat(str(r["created_at_utc"])),
            )
            for r in rows
        ]

    def get_cluster(self, cluster_id: str) -> SyndicateCluster | None:
        for cluster in self.list_clusters():
            if cluster.cluster_id == cluster_id:
                return cluster
        return None

    def clear_clusters(self) -> None:
        with self._db.session() as conn:
            conn.execute("DELETE FROM kg_clusters")
            conn.execute("DELETE FROM kg_nodes WHERE label = ?", (NodeLabel.SYNDICATE_CLUSTER.value,))
            conn.execute("DELETE FROM kg_edges WHERE label = ?", (EdgeLabel.LINKED_TO_CASE.value,))
        for nid in [k for k, n in self._nodes.items() if n.label == NodeLabel.SYNDICATE_CLUSTER]:
            self._nodes.pop(nid, None)
            if self._graph.has_node(nid):
                self._graph.remove_node(nid)
        for eid in [k for k, e in self._edges.items() if e.label == EdgeLabel.LINKED_TO_CASE]:
            edge = self._edges.pop(eid)
            if self._graph.has_edge(edge.source_id, edge.target_id, key=eid):
                self._graph.remove_edge(edge.source_id, edge.target_id, key=eid)

    def export_all(self) -> tuple[list[GraphNode], list[GraphEdge]]:
        return (
            sorted(self._nodes.values(), key=lambda n: n.node_id),
            sorted(self._edges.values(), key=lambda e: e.edge_id),
        )

    def count(self) -> tuple[int, int]:
        return len(self._nodes), len(self._edges)

    def close(self) -> None:
        # Connections are opened/closed per operation on AppDatabase.
        return None
