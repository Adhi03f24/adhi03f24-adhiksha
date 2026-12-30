"""Factory selecting Neo4j when configured/reachable, else zero-config SQLite+NetworkX."""

from __future__ import annotations

import logging

from adhiksha.config import Settings
from adhiksha.db.database import AppDatabase
from adhiksha.graph.base import GraphStore
from adhiksha.graph.neo4j_store import Neo4jGraphStore
from adhiksha.graph.sqlite_networkx_store import SQLiteNetworkXGraphStore

logger = logging.getLogger(__name__)


def build_graph_store(
    settings: Settings,
    app_db: AppDatabase,
    *,
    connect_timeout: float = 1.5,
) -> GraphStore:
    """Instantiate the configured GraphStore backend with clean auto-fallback."""
    backend = settings.graph_backend
    if backend == "sqlite_networkx":
        return SQLiteNetworkXGraphStore(app_db)

    password = settings.neo4j_password.get_secret_value()
    if backend == "neo4j":
        if not password:
            raise ValueError("NEO4J_PASSWORD is required when GRAPH_BACKEND=neo4j")
        return Neo4jGraphStore(
            settings.neo4j_uri,
            settings.neo4j_user,
            password,
            connect_timeout=connect_timeout,
        )

    # GRAPH_BACKEND=auto: probe Neo4j only if credentials are supplied.
    if password:
        try:
            store = Neo4jGraphStore(
                settings.neo4j_uri,
                settings.neo4j_user,
                password,
                connect_timeout=connect_timeout,
            )
            logger.info("Connected to Neo4j graph backend at %s", settings.neo4j_uri)
            return store
        except Exception as exc:
            logger.warning(
                "Neo4j unreachable (%s); falling back to sqlite_networkx backend.",
                type(exc).__name__,
            )

    return SQLiteNetworkXGraphStore(app_db)
