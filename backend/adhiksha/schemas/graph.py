"""Knowledge graph ontology, syndicate clustering, and OPSEC scoring schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from adhiksha.schemas.enums import ConfidenceLevel, EdgeLabel, NodeLabel, ProviderMode


class GraphNode(BaseModel):
    node_id: str
    label: NodeLabel
    display_label: str
    properties: dict[str, Any] = Field(default_factory=dict)
    case_ids: list[str] = Field(default_factory=list)
    provider_mode: ProviderMode = ProviderMode.LIVE


class GraphEdge(BaseModel):
    edge_id: str
    source_id: str
    target_id: str
    label: EdgeLabel
    weight: float = Field(default=0.0, ge=0.0, le=10.0)
    confidence: ConfidenceLevel = ConfidenceLevel.MEDIUM
    source_tool_call_id: str = ""
    provider_mode: ProviderMode = ProviderMode.LIVE
    properties: dict[str, Any] = Field(default_factory=dict)


class SyndicateCluster(BaseModel):
    cluster_id: str
    label: str
    case_ids: list[str] = Field(default_factory=list)
    case_count: int = Field(ge=0)
    cohesion_score: float = Field(ge=0.0, le=100.0)
    shared_node_ids: list[str] = Field(default_factory=list)
    shared_infra_summary: list[str] = Field(default_factory=list)
    weakest_opsec_node_id: str | None = None
    created_at_utc: datetime


class OpsecLink(BaseModel):
    node_id: str
    node_type: str
    display_label: str
    opsec_score: float = Field(ge=0.0, le=100.0)
    jurisdiction_tier: Literal[
        "indian_domestic",
        "friendly_treaty",
        "offshore_bulletproof",
        "decentralized",
    ]
    uniqueness_score: float = Field(ge=0.0, le=100.0)
    linked_case_count: int = Field(ge=0)
    rationale: str
    evidence_tool_call_ids: list[str] = Field(default_factory=list)


class GraphResolutionSummary(BaseModel):
    backend_used: Literal["neo4j", "sqlite_networkx"]
    nodes_upserted: int = Field(ge=0)
    edges_upserted: int = Field(ge=0)
    matched_cluster_ids: list[str] = Field(default_factory=list)
    primary_syndicate_id: str | None = None
    syndicate_label: str | None = None
    linked_case_ids: list[str] = Field(default_factory=list)
    weakest_opsec_links: list[OpsecLink] = Field(default_factory=list)
    community_algorithm: str = "greedy_modularity_weighted"
    excluded_supernodes: list[str] = Field(default_factory=list)


class GraphResponse(BaseModel):
    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)
    clusters: list[SyndicateCluster] = Field(default_factory=list)
    weakest_opsec_links: list[OpsecLink] = Field(default_factory=list)
    excluded_supernodes: list[str] = Field(default_factory=list)
    backend_used: Literal["neo4j", "sqlite_networkx"] = "sqlite_networkx"
