"""Integration tests for GraphStore contract, persistence, factory fallback, and Neo4j schema DDL."""

from __future__ import annotations

from typing import Any

import pytest

from adhiksha.config import Settings
from adhiksha.db.database import AppDatabase
from adhiksha.graph.entity_resolution import (
    NEO4J_CONSTRAINTS,
    NEO4J_INDEXES,
    make_case_node,
    make_edge,
    make_ioc_node,
)
from adhiksha.graph.factory import build_graph_store
from adhiksha.graph.neo4j_store import Neo4jGraphStore
from adhiksha.graph.sqlite_networkx_store import SQLiteNetworkXGraphStore
from adhiksha.schemas.enums import (
    CrimeCategory,
    EdgeLabel,
    ExecutionMode,
    IOCType,
    NodeLabel,
)


def test_sqlite_networkx_persistence_subgraphs_and_shortest_path(temp_app_db: AppDatabase) -> None:
    store = SQLiteNetworkXGraphStore(temp_app_db)

    c1 = make_case_node(
        case_id="C-1",
        crime_category=CrimeCategory.PHISHING_PORTAL,
        status="completed",
        created_at_utc="2026-12-29T00:00:00Z",
        execution_mode=ExecutionMode.LIVE,
    )
    c2 = make_case_node(
        case_id="C-2",
        crime_category=CrimeCategory.PHISHING_PORTAL,
        status="completed",
        created_at_utc="2026-12-29T00:00:00Z",
        execution_mode=ExecutionMode.LIVE,
    )
    cdn = make_ioc_node(
        IOCType.IP,
        "104.21.1.1",
        case_id="C-1",
        metadata={"as_org": "Cloudflare, Inc.", "is_cloud_or_cdn": True},
    )
    origin = make_ioc_node(
        IOCType.IP,
        "203.0.113.99",
        case_id="C-1",
        metadata={"as_org": "Example VPS", "is_cloud_or_cdn": False},
    )
    assert cdn is not None and origin is not None
    store.upsert_many([c1, c2, cdn, origin], [])
    store.upsert_edge(make_edge(c1.node_id, NodeLabel.CASE, cdn.node_id, NodeLabel.IP, EdgeLabel.CONTAINS_IOC))
    store.upsert_edge(make_edge(c2.node_id, NodeLabel.CASE, cdn.node_id, NodeLabel.IP, EdgeLabel.CONTAINS_IOC))
    store.upsert_edge(make_edge(c1.node_id, NodeLabel.CASE, origin.node_id, NodeLabel.IP, EdgeLabel.CONTAINS_IOC))

    # Shortest path excludes CDN supernode by default.
    assert store.shortest_path(c1.node_id, c2.node_id, exclude_supernodes=True) == []
    assert store.shortest_path(c1.node_id, c2.node_id, exclude_supernodes=False) == [
        c1.node_id,
        cdn.node_id,
        c2.node_id,
    ]

    # Re-hydrate fresh store from SQLite WAL file and verify identical state.
    reopened = SQLiteNetworkXGraphStore(temp_app_db)
    assert reopened.count() == (4, 3)

    sub_nodes, sub_edges = reopened.get_case_subgraph("C-1", hops=1, exclude_supernodes=True)
    assert {n.node_id for n in sub_nodes} == {c1.node_id, origin.node_id}
    assert len(sub_edges) == 1

    center, neighbors, incident = reopened.get_node_neighborhood(cdn.node_id)
    assert center is not None and center.node_id == cdn.node_id
    assert {n.node_id for n in neighbors} == {c1.node_id, c2.node_id}
    assert len(incident) == 2

    glob_nodes, _ = reopened.get_global_subgraph(node_types=[NodeLabel.IP], exclude_supernodes=True)
    assert [n.node_id for n in glob_nodes] == [origin.node_id]


def test_factory_auto_fallback_and_missing_password_error(temp_app_db: AppDatabase) -> None:
    cfg_auto = Settings(_env_file=None, graph_backend="auto")  # type: ignore[call-arg]
    store = build_graph_store(cfg_auto, temp_app_db)
    assert isinstance(store, SQLiteNetworkXGraphStore)
    assert store.backend_name == "sqlite_networkx"

    # Unreachable Neo4j in auto mode falls back cleanly.
    cfg_unreachable = Settings(
        _env_file=None,  # type: ignore[call-arg]
        graph_backend="auto",
        neo4j_uri="bolt://127.0.0.1:19999",
        neo4j_password="dummy",
    )
    fallback_store = build_graph_store(cfg_unreachable, temp_app_db, connect_timeout=0.3)
    assert fallback_store.backend_name == "sqlite_networkx"

    # Explicit neo4j mode fails clearly if password absent (validated at Settings).
    with pytest.raises(ValueError, match="NEO4J_PASSWORD"):
        Settings(_env_file=None, graph_backend="neo4j")  # type: ignore[call-arg]


def test_neo4j_store_ensure_schema_emits_all_constraints_and_indexes() -> None:
    executed: list[str] = []

    class _FakeSession:
        def __enter__(self) -> _FakeSession:
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def run(self, query: str, **kwargs: Any) -> Any:
            executed.append(query)
            return None

    class _FakeDriver:
        def verify_connectivity(self) -> None:
            return None

        def session(self) -> _FakeSession:
            return _FakeSession()

        def close(self) -> None:
            return None

    # Construct without live socket by injecting fake driver directly.
    store = Neo4jGraphStore.__new__(Neo4jGraphStore)
    store._driver = _FakeDriver()
    store.ensure_schema()

    assert len(executed) == len(NEO4J_CONSTRAINTS) + len(NEO4J_INDEXES)
    assert all(stmt in executed for stmt in NEO4J_CONSTRAINTS)
    assert all(stmt in executed for stmt in NEO4J_INDEXES)
    store.close()
