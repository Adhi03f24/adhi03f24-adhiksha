"""Dual knowledge graph engine, entity resolution, syndicate clustering, and OPSEC scoring."""

from adhiksha.graph.base import GraphStore
from adhiksha.graph.clustering import is_supernode, run_syndicate_clustering
from adhiksha.graph.entity_resolution import (
    NEO4J_CONSTRAINTS,
    NEO4J_INDEXES,
    is_valid_edge_pair,
    make_case_node,
    make_edge,
    make_ioc_node,
    resolve_case_entities,
)
from adhiksha.graph.factory import build_graph_store
from adhiksha.graph.neo4j_store import Neo4jGraphStore
from adhiksha.graph.opsec_scorer import score_weakest_opsec_links
from adhiksha.graph.sqlite_networkx_store import SQLiteNetworkXGraphStore

__all__ = [
    "GraphStore",
    "NEO4J_CONSTRAINTS",
    "NEO4J_INDEXES",
    "Neo4jGraphStore",
    "SQLiteNetworkXGraphStore",
    "build_graph_store",
    "is_supernode",
    "is_valid_edge_pair",
    "make_case_node",
    "make_edge",
    "make_ioc_node",
    "resolve_case_entities",
    "run_syndicate_clustering",
    "score_weakest_opsec_links",
]
