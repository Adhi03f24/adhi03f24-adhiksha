"""CDN-excluding syndicate clustering & deterministic community detection (plan.md Section 8.5)."""

from __future__ import annotations

from collections import deque
from collections.abc import Sequence
from datetime import UTC, datetime

import networkx as nx
from networkx.algorithms.community import greedy_modularity_communities

from adhiksha.graph.base import GraphStore
from adhiksha.graph.entity_resolution import (
    BASE_CLUSTER_WEIGHTS,
    EXCLUDED_FAVICON_MMH3,
    is_cdn_org,
    make_edge,
)
from adhiksha.graph.opsec_scorer import score_weakest_opsec_links
from adhiksha.schemas.enums import (
    ConfidenceLevel,
    EdgeLabel,
    NodeLabel,
    ProviderMode,
)
from adhiksha.schemas.graph import (
    GraphEdge,
    GraphNode,
    GraphResolutionSummary,
    SyndicateCluster,
)

DEFAULT_MAX_SHARED_DEGREE = 15
DEFAULT_MIN_CLUSTER_WEIGHT = 0.75
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def is_supernode(
    node: GraphNode,
    *,
    case_degree: int = 0,
    max_shared_degree: int = DEFAULT_MAX_SHARED_DEGREE,
) -> tuple[bool, str | None]:
    """Return (excluded, reason) if node is a CDN/debug/blank/sinkhole/high-degree supernode."""
    if node.label in {NodeLabel.CASE, NodeLabel.SYNDICATE_CLUSTER}:
        return False, None

    props = node.properties
    if node.label == NodeLabel.IP:
        if bool(props.get("is_cloud_or_cdn", False)) or is_cdn_org(str(props.get("as_org", ""))):
            return True, "cloud_or_cdn_ip"
        if bool(props.get("is_sinkhole", False)):
            return True, "known_sinkhole"
        if str(props.get("ip", "")) in _LOOPBACK_HOSTS:
            return True, "loopback_host"

    if node.label == NodeLabel.DOMAIN:
        fqdn = str(props.get("fqdn", "")).lower()
        etld = str(props.get("etld_plus_one", "")).lower()
        if fqdn in _LOOPBACK_HOSTS or etld in _LOOPBACK_HOSTS:
            return True, "loopback_domain"
        if bool(props.get("is_cloud_or_cdn", False)) or bool(props.get("is_sinkhole", False)):
            return True, "shared_cloud_or_sinkhole_domain"

    if node.label == NodeLabel.SIGNING_CERT and bool(props.get("is_debug_cert", False)):
        return True, "generic_debug_cert"

    if (
        node.label == NodeLabel.ALIAS
        and str(props.get("source_type", "")) == "favicon_mmh3"
        and str(props.get("handle", "")).strip() in EXCLUDED_FAVICON_MMH3
    ):
        return True, "blank_favicon_mmh3"

    if case_degree > max_shared_degree:
        return True, f"degree_gt_{max_shared_degree}"

    return False, None


def _compute_node_case_reachability(
    nodes: Sequence[GraphNode],
    edges: Sequence[GraphEdge],
    *,
    max_shared_degree: int,
    max_hops: int = 4,
) -> tuple[dict[str, set[str]], list[str]]:
    """Map each non-supernode entity ID to the set of Case IDs that reach it.

    Traverses non-supernode, non-Case, non-Syndicate edges up to max_hops so multi-hop
    money trails (e.g., Case1 -> UPI1 -> AggBank <- UPI3 <- Case3) resolve accurately.
    """
    node_map = {n.node_id: n for n in nodes}
    case_nodes = [n for n in nodes if n.label == NodeLabel.CASE]

    # First pass: static supernodes (CDN, debug cert, blank favicon, sinkhole, loopback).
    excluded: set[str] = set()
    for node in nodes:
        flag, _ = is_supernode(node, case_degree=0, max_shared_degree=max_shared_degree)
        if flag:
            excluded.add(node.node_id)

    adj: dict[str, list[str]] = {}
    for edge in edges:
        if edge.label == EdgeLabel.LINKED_TO_CASE:
            continue
        if edge.source_id in excluded or edge.target_id in excluded:
            continue
        src = node_map.get(edge.source_id)
        dst = node_map.get(edge.target_id)
        if src is None or dst is None:
            continue
        if src.label == NodeLabel.SYNDICATE_CLUSTER or dst.label == NodeLabel.SYNDICATE_CLUSTER:
            continue
        adj.setdefault(edge.source_id, []).append(edge.target_id)
        adj.setdefault(edge.target_id, []).append(edge.source_id)

    def bfs_all() -> dict[str, set[str]]:
        reach: dict[str, set[str]] = {}
        for cnode in sorted(case_nodes, key=lambda n: n.node_id):
            cid = str(cnode.properties.get("case_id", cnode.node_id.removeprefix("case:")))
            visited: set[str] = {cnode.node_id}
            queue: deque[tuple[str, int]] = deque([(cnode.node_id, 0)])
            while queue:
                cur_id, depth = queue.popleft()
                if depth >= max_hops:
                    continue
                for nxt_id in sorted(adj.get(cur_id, [])):
                    if nxt_id in visited or nxt_id in excluded:
                        continue
                    nxt = node_map.get(nxt_id)
                    if nxt is None or nxt.label == NodeLabel.CASE:
                        continue
                    visited.add(nxt_id)
                    reach.setdefault(nxt_id, set()).add(cid)
                    queue.append((nxt_id, depth + 1))
        return reach

    node_cases = bfs_all()
    # Second pass: exclude high-degree non-CDN supernodes spanning > max_shared_degree cases.
    newly_excluded = [
        nid
        for nid, cids in node_cases.items()
        if nid not in excluded and len(cids) > max_shared_degree
    ]
    if newly_excluded:
        excluded.update(newly_excluded)
        for nid in newly_excluded:
            adj.pop(nid, None)
        node_cases = bfs_all()

    return node_cases, sorted(excluded)


def _node_weight(node: GraphNode) -> float:
    if node.label == NodeLabel.SIGNING_CERT and bool(node.properties.get("is_debug_cert", False)):
        return 0.0
    if node.label == NodeLabel.IP and bool(node.properties.get("is_cloud_or_cdn", False)):
        return 0.0
    if node.label == NodeLabel.ALIAS:
        stype = str(node.properties.get("source_type", ""))
        if stype in {"favicon_mmh3", "yara_kit"}:
            return 0.80
        return 0.75
    return BASE_CLUSTER_WEIGHTS.get(node.label, 0.70)


def _format_cluster_id(index: int, case_ids: Sequence[str]) -> tuple[str, str]:
    all_demo = bool(case_ids) and all(cid.upper().startswith("DEMO-") for cid in case_ids)
    if all_demo:
        cid = f"SYNDICATE-DEMO-{index:02d}"
        label = f"Operation Demo Ring {index:02d}"
        return cid, label
    cid = f"SYNDICATE-{index:03d}"
    label = f"Syndicate Cluster {index:03d}"
    return cid, label


def run_syndicate_clustering(
    store: GraphStore,
    *,
    target_case_id: str | None = None,
    max_shared_degree: int = DEFAULT_MAX_SHARED_DEGREE,
    min_cluster_weight: float = DEFAULT_MIN_CLUSTER_WEIGHT,
    nodes_upserted: int = 0,
    edges_upserted: int = 0,
) -> GraphResolutionSummary:
    """Detect cross-case syndicates excluding CDN/supernodes, persist clusters, and score OPSEC."""
    all_nodes, all_edges = store.export_all()
    # Strip previous materialized SyndicateCluster nodes/edges before recomputing cleanly.
    base_nodes = [n for n in all_nodes if n.label != NodeLabel.SYNDICATE_CLUSTER]
    base_edges = [e for e in all_edges if e.label != EdgeLabel.LINKED_TO_CASE]
    node_map = {n.node_id: n for n in base_nodes}

    node_case_map, excluded_supernodes = _compute_node_case_reachability(
        base_nodes,
        base_edges,
        max_shared_degree=max_shared_degree,
    )

    # Build weighted undirected Case-Case projection graph.
    case_ids_sorted = sorted(
        str(n.properties.get("case_id", n.node_id.removeprefix("case:")))
        for n in base_nodes
        if n.label == NodeLabel.CASE
    )
    proj = nx.Graph()
    for cid in case_ids_sorted:
        proj.add_node(cid)

    pair_weights: dict[tuple[str, str], float] = {}
    pair_shared: dict[tuple[str, str], set[str]] = {}
    for nid, cids in sorted(node_case_map.items()):
        if len(cids) < 2:
            continue
        node = node_map[nid]
        w = _node_weight(node)
        if w <= 0.0:
            continue
        sorted_cids = sorted(cids)
        for i in range(len(sorted_cids)):
            for j in range(i + 1, len(sorted_cids)):
                pair = (sorted_cids[i], sorted_cids[j])
                pair_weights[pair] = round(pair_weights.get(pair, 0.0) + w, 4)
                pair_shared.setdefault(pair, set()).add(nid)

    for (ca, cb), weight in sorted(pair_weights.items()):
        if weight >= min_cluster_weight:
            proj.add_edge(ca, cb, weight=weight)

    # Deterministic community detection over projected Case-Case graph.
    raw_communities: list[list[str]] = []
    if proj.number_of_edges() > 0:
        active_nodes = [n for n, deg in proj.degree() if deg > 0]
        sub = proj.subgraph(active_nodes).copy()
        detected = greedy_modularity_communities(sub, weight="weight")
        for comm in detected:
            members = sorted(str(m) for m in comm)
            if len(members) >= 2:
                raw_communities.append(members)
        raw_communities.sort(key=lambda m: (m[0], len(m)))

    store.clear_clusters()
    now_utc = datetime.now(UTC)

    clusters: list[SyndicateCluster] = []
    demo_idx = 0
    live_idx = 0

    for members in raw_communities:
        member_set = set(members)
        all_demo = all(cid.upper().startswith("DEMO-") for cid in members)
        if all_demo:
            demo_idx += 1
            cluster_id, label = _format_cluster_id(demo_idx, members)
        else:
            live_idx += 1
            cluster_id, label = _format_cluster_id(live_idx, members)

        shared_nodes = sorted(
            nid
            for nid, cids in node_case_map.items()
            if len(cids & member_set) >= 2 and nid not in excluded_supernodes
        )
        shared_summary = [
            f"{node_map[nid].label.value}: {node_map[nid].display_label}"
            for nid in shared_nodes[:12]
        ]

        # Cohesion: average pairwise normalized shared-weight ratio (capped 0..100).
        possible_pairs = len(members) * (len(members) - 1) / 2
        present_weight = sum(
            pair_weights.get((members[i], members[j]), 0.0)
            for i in range(len(members))
            for j in range(i + 1, len(members))
        )
        cohesion = round(min(100.0, (present_weight / max(1.0, possible_pairs * 2.0)) * 100.0), 2)

        # Restrict OPSEC scoring to nodes reachable from this cluster's member cases.
        cluster_node_case_map = {
            nid: (cids & member_set) for nid, cids in node_case_map.items() if cids & member_set
        }
        cluster_nodes = [node_map[nid] for nid in cluster_node_case_map if nid in node_map]
        opsec_ranked = score_weakest_opsec_links(
            cluster_nodes,
            base_edges,
            excluded_supernodes=excluded_supernodes,
            node_case_map=cluster_node_case_map,
            limit=10,
        )
        weakest_id = opsec_ranked[0].node_id if opsec_ranked else None

        cluster = SyndicateCluster(
            cluster_id=cluster_id,
            label=label,
            case_ids=members,
            case_count=len(members),
            cohesion_score=cohesion,
            shared_node_ids=shared_nodes,
            shared_infra_summary=shared_summary,
            weakest_opsec_node_id=weakest_id,
            created_at_utc=now_utc,
        )
        store.upsert_cluster(cluster)
        clusters.append(cluster)

        pmode = ProviderMode.DEMO_FIXTURE if all_demo else ProviderMode.LIVE
        syn_node = GraphNode(
            node_id=f"syn:{cluster_id}",
            label=NodeLabel.SYNDICATE_CLUSTER,
            display_label=cluster_id,
            properties={
                "cluster_id": cluster_id,
                "label": label,
                "case_count": len(members),
                "cohesion_score": cohesion,
                "created_at_utc": now_utc.isoformat(),
                "weakest_opsec_node_id": weakest_id,
                "shared_infra_summary": shared_summary,
            },
            case_ids=members,
            provider_mode=pmode,
        )
        store.upsert_node(syn_node)

        for cid in members:
            store.upsert_edge(
                make_edge(
                    f"case:{cid}",
                    NodeLabel.CASE,
                    syn_node.node_id,
                    NodeLabel.SYNDICATE_CLUSTER,
                    EdgeLabel.LINKED_TO_CASE,
                    weight=round(cohesion / 100.0, 2),
                    confidence=ConfidenceLevel.HIGH,
                    source_tool_call_id="graph_clustering",
                    provider_mode=pmode,
                    discriminator=cluster_id,
                    properties={
                        "similarity_score": cohesion,
                        "shared_node_ids": shared_nodes,
                        "updated_at_utc": now_utc.isoformat(),
                    },
                )
            )
        # Materialize cross-case LINKED_TO_CASE shortcuts for direct queries.
        for i in range(len(members)):
            for j in range(i + 1, len(members)):
                pair = (members[i], members[j])
                w = pair_weights.get(pair, 0.0)
                if w >= min_cluster_weight:
                    store.upsert_edge(
                        make_edge(
                            f"case:{pair[0]}",
                            NodeLabel.CASE,
                            f"case:{pair[1]}",
                            NodeLabel.CASE,
                            EdgeLabel.LINKED_TO_CASE,
                            weight=min(10.0, w),
                            confidence=ConfidenceLevel.HIGH,
                            source_tool_call_id="graph_clustering",
                            provider_mode=pmode,
                            discriminator="case_pair",
                            properties={
                                "similarity_score": round(min(100.0, w * 50.0), 2),
                                "shared_node_ids": sorted(pair_shared.get(pair, set())),
                                "updated_at_utc": now_utc.isoformat(),
                            },
                        )
                    )

    # Determine target case summary & OPSEC list.
    primary_cluster: SyndicateCluster | None = None
    if target_case_id:
        for cl in clusters:
            if target_case_id in cl.case_ids:
                primary_cluster = cl
                break
    elif clusters:
        primary_cluster = max(clusters, key=lambda c: (c.case_count, c.cohesion_score))

    if primary_cluster is not None:
        scope_set = set(primary_cluster.case_ids)
        scoped_map = {nid: (cids & scope_set) for nid, cids in node_case_map.items() if cids & scope_set}
        scoped_nodes = [node_map[nid] for nid in scoped_map if nid in node_map]
    elif target_case_id:
        scoped_map = {
            nid: {target_case_id} for nid, cids in node_case_map.items() if target_case_id in cids
        }
        scoped_nodes = [node_map[nid] for nid in scoped_map if nid in node_map]
    else:
        scoped_map = node_case_map
        scoped_nodes = base_nodes

    weakest_links = score_weakest_opsec_links(
        scoped_nodes,
        base_edges,
        excluded_supernodes=excluded_supernodes,
        node_case_map=scoped_map,
        limit=10,
    )

    return GraphResolutionSummary(
        backend_used=store.backend_name,
        nodes_upserted=nodes_upserted,
        edges_upserted=edges_upserted,
        matched_cluster_ids=[c.cluster_id for c in clusters],
        primary_syndicate_id=primary_cluster.cluster_id if primary_cluster else None,
        syndicate_label=primary_cluster.label if primary_cluster else None,
        linked_case_ids=list(primary_cluster.case_ids) if primary_cluster else (
            [target_case_id] if target_case_id else []
        ),
        weakest_opsec_links=weakest_links,
        community_algorithm="greedy_modularity_weighted",
        excluded_supernodes=excluded_supernodes,
    )
