"""Optional Neo4j 5.x Bolt knowledge graph backend matching the GraphStore contract."""

from __future__ import annotations

import importlib
import json
from collections.abc import Sequence
from datetime import datetime
from typing import Any

from adhiksha.graph.base import GraphStore, merge_edge_records, merge_node_records
from adhiksha.graph.clustering import is_supernode
from adhiksha.graph.entity_resolution import NEO4J_CONSTRAINTS, NEO4J_INDEXES
from adhiksha.schemas.enums import ConfidenceLevel, EdgeLabel, NodeLabel, ProviderMode
from adhiksha.schemas.graph import GraphEdge, GraphNode, SyndicateCluster


class Neo4jGraphStore(GraphStore):
    """Neo4j Bolt backend with all 15 uniqueness constraints and 4 secondary indexes."""

    backend_name = "neo4j"

    def __init__(
        self,
        uri: str,
        user: str,
        password: str,
        *,
        connect_timeout: float = 3.0,
        init_schema: bool = True,
    ) -> None:
        neo4j_mod = importlib.import_module("neo4j")
        self._driver: Any = neo4j_mod.GraphDatabase.driver(
            uri,
            auth=(user, password),
            connection_timeout=connect_timeout,
        )
        self._driver.verify_connectivity()
        if init_schema:
            self.ensure_schema()

    def ensure_schema(self) -> None:
        with self._driver.session() as session:
            for stmt in (*NEO4J_CONSTRAINTS, *NEO4J_INDEXES):
                session.run(stmt)

    @staticmethod
    def _record_to_node(props: dict[str, Any]) -> GraphNode:
        return GraphNode(
            node_id=str(props["node_id"]),
            label=NodeLabel(str(props["_label"])),
            display_label=str(props.get("display_label", props["node_id"])),
            properties=json.loads(str(props.get("properties_json", "{}"))),
            case_ids=list(props.get("case_ids", [])),
            provider_mode=ProviderMode(str(props.get("provider_mode", "live"))),
        )

    @staticmethod
    def _record_to_edge(props: dict[str, Any], rel_type: str, src_id: str, dst_id: str) -> GraphEdge:
        return GraphEdge(
            edge_id=str(props["edge_id"]),
            source_id=src_id,
            target_id=dst_id,
            label=EdgeLabel(rel_type),
            weight=float(props.get("weight", 0.0)),
            confidence=ConfidenceLevel(str(props.get("confidence", "medium"))),
            source_tool_call_id=str(props.get("source_tool_call_id", "")),
            provider_mode=ProviderMode(str(props.get("provider_mode", "live"))),
            properties=json.loads(str(props.get("properties_json", "{}"))),
        )

    def upsert_node(self, node: GraphNode) -> GraphNode:
        existing = self.get_node(node.node_id)
        merged = merge_node_records(existing, node) if existing else node
        # Label is strictly validated via NodeLabel StrEnum allowlist before formatting.
        label_cypher = NodeLabel(merged.label.value).value
        cypher = (
            f"MERGE (n:{label_cypher} {{node_id: $node_id}}) "
            "SET n._label = $label, n.display_label = $display_label, "
            "n.properties_json = $properties_json, n.case_ids = $case_ids, "
            "n.provider_mode = $provider_mode"
        )
        # Flatten indexed scalar fields for plan.md secondary indexes.
        index_set = []
        params: dict[str, Any] = {
            "node_id": merged.node_id,
            "label": merged.label.value,
            "display_label": merged.display_label,
            "properties_json": json.dumps(merged.properties, sort_keys=True, default=str),
            "case_ids": merged.case_ids,
            "provider_mode": merged.provider_mode.value,
        }
        for idx_key in ("case_id", "etld_plus_one", "asn", "favicon_mmh3"):
            if idx_key in merged.properties and merged.properties[idx_key] is not None:
                index_set.append(f"n.{idx_key} = ${idx_key}")
                params[idx_key] = str(merged.properties[idx_key])
        if index_set:
            cypher = f"{cypher}, {', '.join(index_set)}"

        with self._driver.session() as session:
            session.run(cypher, **params)
        return merged

    def upsert_edge(self, edge: GraphEdge) -> GraphEdge:
        existing = self.get_edge(edge.edge_id)
        merged = merge_edge_records(existing, edge) if existing else edge
        rel_cypher = EdgeLabel(merged.label.value).value
        cypher = (
            "MATCH (s {node_id: $src}), (t {node_id: $dst}) "
            f"MERGE (s)-[r:{rel_cypher} {{edge_id: $edge_id}}]->(t) "
            "SET r.weight = $weight, r.confidence = $confidence, "
            "r.source_tool_call_id = $source_tool_call_id, "
            "r.provider_mode = $provider_mode, r.properties_json = $properties_json"
        )
        with self._driver.session() as session:
            session.run(
                cypher,
                src=merged.source_id,
                dst=merged.target_id,
                edge_id=merged.edge_id,
                weight=merged.weight,
                confidence=merged.confidence.value,
                source_tool_call_id=merged.source_tool_call_id,
                provider_mode=merged.provider_mode.value,
                properties_json=json.dumps(merged.properties, sort_keys=True, default=str),
            )
        return merged

    def get_node(self, node_id: str) -> GraphNode | None:
        with self._driver.session() as session:
            rec = session.run(
                "MATCH (n {node_id: $node_id}) RETURN properties(n) AS p LIMIT 1",
                node_id=node_id,
            ).single()
            if rec is None or "_label" not in rec["p"]:
                return None
            return self._record_to_node(dict(rec["p"]))

    def get_edge(self, edge_id: str) -> GraphEdge | None:
        with self._driver.session() as session:
            rec = session.run(
                "MATCH (s)-[r {edge_id: $edge_id}]->(t) "
                "RETURN properties(r) AS p, type(r) AS t, s.node_id AS src, t.node_id AS dst LIMIT 1",
                edge_id=edge_id,
            ).single()
            if rec is None:
                return None
            return self._record_to_edge(dict(rec["p"]), str(rec["t"]), str(rec["src"]), str(rec["dst"]))

    def list_nodes(
        self,
        labels: Sequence[NodeLabel] | None = None,
        limit: int = 500,
    ) -> list[GraphNode]:
        label_vals = [lbl.value for lbl in labels] if labels else None
        with self._driver.session() as session:
            if label_vals:
                rows = session.run(
                    "MATCH (n) WHERE n._label IN $labels RETURN properties(n) AS p "
                    "ORDER BY n.node_id ASC LIMIT $limit",
                    labels=label_vals,
                    limit=limit,
                )
            else:
                rows = session.run(
                    "MATCH (n) WHERE n._label IS NOT NULL RETURN properties(n) AS p "
                    "ORDER BY n.node_id ASC LIMIT $limit",
                    limit=limit,
                )
            return [self._record_to_node(dict(r["p"])) for r in rows]

    def list_edges(
        self,
        labels: Sequence[EdgeLabel] | None = None,
        limit: int = 2000,
    ) -> list[GraphEdge]:
        rel_vals = [lbl.value for lbl in labels] if labels else None
        with self._driver.session() as session:
            if rel_vals:
                rows = session.run(
                    "MATCH (s)-[r]->(t) WHERE type(r) IN $rels "
                    "RETURN properties(r) AS p, type(r) AS t, s.node_id AS src, t.node_id AS dst "
                    "ORDER BY r.edge_id ASC LIMIT $limit",
                    rels=rel_vals,
                    limit=limit,
                )
            else:
                rows = session.run(
                    "MATCH (s)-[r]->(t) "
                    "RETURN properties(r) AS p, type(r) AS t, s.node_id AS src, t.node_id AS dst "
                    "ORDER BY r.edge_id ASC LIMIT $limit",
                    limit=limit,
                )
            return [
                self._record_to_edge(dict(r["p"]), str(r["t"]), str(r["src"]), str(r["dst"]))
                for r in rows
            ]

    def get_case_subgraph(
        self,
        case_id: str,
        hops: int = 2,
        exclude_supernodes: bool = True,
    ) -> tuple[list[GraphNode], list[GraphEdge]]:
        all_nodes, all_edges = self.export_all()
        node_map = {n.node_id: n for n in all_nodes}
        start = f"case:{case_id}"
        if start not in node_map:
            return [], []
        excluded = {n.node_id for n in all_nodes if is_supernode(n)[0]} if exclude_supernodes else set()
        adj: dict[str, set[str]] = {}
        for e in all_edges:
            adj.setdefault(e.source_id, set()).add(e.target_id)
            adj.setdefault(e.target_id, set()).add(e.source_id)
        visited = {start}
        frontier = {start}
        for _ in range(hops):
            nxt_frontier: set[str] = set()
            for cur in frontier:
                for nxt in adj.get(cur, set()):
                    if nxt not in visited and nxt not in excluded:
                        visited.add(nxt)
                        nxt_frontier.add(nxt)
            frontier = nxt_frontier
        nodes = sorted((node_map[nid] for nid in visited if nid in node_map), key=lambda n: n.node_id)
        edges = sorted(
            (e for e in all_edges if e.source_id in visited and e.target_id in visited),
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
        all_nodes, all_edges = self.export_all()
        excluded = {n.node_id for n in all_nodes if is_supernode(n)[0]} if exclude_supernodes else set()
        allowed = set(node_types) if node_types else None
        kept = sorted(
            (n for n in all_nodes if n.node_id not in excluded and (allowed is None or n.label in allowed)),
            key=lambda n: n.node_id,
        )[:limit_nodes]
        kept_ids = {n.node_id for n in kept}
        edges = sorted(
            (e for e in all_edges if e.source_id in kept_ids and e.target_id in kept_ids and e.weight >= min_weight),
            key=lambda e: e.edge_id,
        )
        return kept, edges

    def get_node_neighborhood(
        self,
        node_id: str,
    ) -> tuple[GraphNode | None, list[GraphNode], list[GraphEdge]]:
        center = self.get_node(node_id)
        if center is None:
            return None, [], []
        with self._driver.session() as session:
            rows = session.run(
                "MATCH (n {node_id: $node_id})-[r]-(m) "
                "RETURN properties(r) AS rp, type(r) AS rt, "
                "startNode(r).node_id AS src, endNode(r).node_id AS dst, properties(m) AS mp",
                node_id=node_id,
            )
            neighbors: dict[str, GraphNode] = {}
            edges: dict[str, GraphEdge] = {}
            for r in rows:
                edge = self._record_to_edge(dict(r["rp"]), str(r["rt"]), str(r["src"]), str(r["dst"]))
                edges[edge.edge_id] = edge
                if "_label" in r["mp"]:
                    nb = self._record_to_node(dict(r["mp"]))
                    neighbors[nb.node_id] = nb
        return (
            center,
            sorted(neighbors.values(), key=lambda n: n.node_id),
            sorted(edges.values(), key=lambda e: e.edge_id),
        )

    def shortest_path(
        self,
        source_node_id: str,
        target_node_id: str,
        exclude_supernodes: bool = True,
    ) -> list[str]:
        excluded_ids: list[str] = []
        if exclude_supernodes:
            excluded_ids = [n.node_id for n in self.list_nodes(limit=5000) if is_supernode(n)[0]]
        if source_node_id in excluded_ids or target_node_id in excluded_ids:
            return []
        with self._driver.session() as session:
            rec = session.run(
                "MATCH (s {node_id: $src}), (t {node_id: $dst}), "
                "p = shortestPath((s)-[*..10]-(t)) "
                "WHERE NONE(x IN nodes(p) WHERE x.node_id IN $excluded) "
                "RETURN [x IN nodes(p) | x.node_id] AS path LIMIT 1",
                src=source_node_id,
                dst=target_node_id,
                excluded=excluded_ids,
            ).single()
            return [str(x) for x in rec["path"]] if rec else []

    def upsert_cluster(self, cluster: SyndicateCluster) -> SyndicateCluster:
        with self._driver.session() as session:
            session.run(
                "MERGE (c:AdhikshaClusterMeta {cluster_id: $cluster_id}) "
                "SET c.payload_json = $payload_json",
                cluster_id=cluster.cluster_id,
                payload_json=cluster.model_dump_json(),
            )
        return cluster

    def list_clusters(self) -> list[SyndicateCluster]:
        with self._driver.session() as session:
            rows = session.run(
                "MATCH (c:AdhikshaClusterMeta) RETURN c.payload_json AS p ORDER BY c.cluster_id ASC"
            )
            out: list[SyndicateCluster] = []
            for r in rows:
                raw = json.loads(str(r["p"]))
                raw["created_at_utc"] = datetime.fromisoformat(str(raw["created_at_utc"]))
                out.append(SyndicateCluster.model_validate(raw))
            return out

    def get_cluster(self, cluster_id: str) -> SyndicateCluster | None:
        with self._driver.session() as session:
            rec = session.run(
                "MATCH (c:AdhikshaClusterMeta {cluster_id: $cluster_id}) RETURN c.payload_json AS p LIMIT 1",
                cluster_id=cluster_id,
            ).single()
            if rec is None:
                return None
            return SyndicateCluster.model_validate_json(str(rec["p"]))

    def clear_clusters(self) -> None:
        with self._driver.session() as session:
            session.run("MATCH (c:AdhikshaClusterMeta) DETACH DELETE c")
            session.run("MATCH (n:SyndicateCluster) DETACH DELETE n")
            session.run("MATCH ()-[r:LINKED_TO_CASE]->() DELETE r")

    def export_all(self) -> tuple[list[GraphNode], list[GraphEdge]]:
        return self.list_nodes(limit=10000), self.list_edges(limit=50000)

    def count(self) -> tuple[int, int]:
        with self._driver.session() as session:
            n = session.run("MATCH (n) WHERE n._label IS NOT NULL RETURN count(n) AS c").single()["c"]
            e = session.run("MATCH ()-[r]->() RETURN count(r) AS c").single()["c"]
        return int(n), int(e)

    def close(self) -> None:
        self._driver.close()
