"""Knowledge graph traversal and syndicate cluster endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query

from adhiksha.api.deps import APIError, AppContainer, get_container, require_api_key
from adhiksha.graph.clustering import is_supernode
from adhiksha.graph.opsec_scorer import score_weakest_opsec_links
from adhiksha.schemas.enums import NodeLabel

router = APIRouter(prefix="/api/v1", tags=["graph"], dependencies=[Depends(require_api_key)])


@router.get("/graph/cases/{case_id}")
def get_case_graph(
    case_id: str,
    hops: int = Query(default=2, ge=1, le=5),
    exclude_supernodes: bool = Query(default=True),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    with container.app_db.session() as conn:
        if conn.execute("SELECT 1 FROM cases WHERE case_id = ?", (case_id,)).fetchone() is None:
            raise APIError(status_code=404, error_code="CASE_NOT_FOUND", message=f"Case '{case_id}' not found.", case_id=case_id)

    nodes, edges = container.graph_store.get_case_subgraph(
        case_id, hops=hops, exclude_supernodes=exclude_supernodes
    )
    all_nodes, _ = container.graph_store.export_all()
    excluded = [n.node_id for n in all_nodes if is_supernode(n)[0]]
    clusters = [c for c in container.graph_store.list_clusters() if case_id in c.case_ids]
    opsec = score_weakest_opsec_links(nodes, edges, excluded_supernodes=excluded, limit=10)
    return {
        "nodes": [n.model_dump(mode="json") for n in nodes],
        "edges": [e.model_dump(mode="json") for e in edges],
        "clusters": [c.model_dump(mode="json") for c in clusters],
        "weakest_opsec_links": [o.model_dump(mode="json") for o in opsec],
        "excluded_supernodes": excluded,
        "backend_used": container.graph_store.backend_name,
    }


@router.get("/graph/global")
def get_global_graph(
    node_types: str | None = Query(default=None),
    min_weight: float = Query(default=0.0, ge=0.0),
    exclude_supernodes: bool = Query(default=True),
    limit_nodes: int = Query(default=300, ge=1, le=1000),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    labels: list[NodeLabel] | None = None
    if node_types:
        labels = [
            NodeLabel(tok.strip())
            for tok in node_types.split(",")
            if tok.strip() in NodeLabel._value2member_map_
        ]
    nodes, edges = container.graph_store.get_global_subgraph(
        node_types=labels,
        min_weight=min_weight,
        exclude_supernodes=exclude_supernodes,
        limit_nodes=limit_nodes,
    )
    all_nodes, _ = container.graph_store.export_all()
    excluded = [n.node_id for n in all_nodes if is_supernode(n)[0]]
    clusters = container.graph_store.list_clusters()
    opsec = score_weakest_opsec_links(nodes, edges, excluded_supernodes=excluded, limit=10)
    return {
        "nodes": [n.model_dump(mode="json") for n in nodes],
        "edges": [e.model_dump(mode="json") for e in edges],
        "clusters": [c.model_dump(mode="json") for c in clusters],
        "weakest_opsec_links": [o.model_dump(mode="json") for o in opsec],
        "excluded_supernodes": excluded,
        "backend_used": container.graph_store.backend_name,
    }


@router.get("/graph/nodes/{node_id:path}")
def get_node_detail(
    node_id: str,
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    center, neighbors, incident = container.graph_store.get_node_neighborhood(node_id)
    if center is None:
        raise APIError(status_code=404, error_code="NODE_NOT_FOUND", message=f"Node '{node_id}' not found.")
    return {
        "node": center.model_dump(mode="json"),
        "neighbors": [n.model_dump(mode="json") for n in neighbors],
        "edges": [e.model_dump(mode="json") for e in incident],
        "cited_tool_call_ids": sorted({e.source_tool_call_id for e in incident if e.source_tool_call_id}),
    }


@router.get("/syndicates")
def list_syndicates(container: AppContainer = Depends(get_container)) -> dict[str, Any]:
    clusters = container.graph_store.list_clusters()
    return {"items": [c.model_dump(mode="json") for c in clusters]}


@router.get("/syndicates/{cluster_id}")
def get_syndicate(cluster_id: str, container: AppContainer = Depends(get_container)) -> dict[str, Any]:
    cluster = container.graph_store.get_cluster(cluster_id)
    if cluster is None:
        raise APIError(status_code=404, error_code="CLUSTER_NOT_FOUND", message=f"Syndicate '{cluster_id}' not found.")
    return cluster.model_dump(mode="json")
