"""Server-side static SVG knowledge graph snapshot generator for PDF report embedding."""

from __future__ import annotations

import html
import math
from collections.abc import Sequence

from adhiksha.schemas.enums import NodeLabel
from adhiksha.schemas.graph import GraphEdge, GraphNode

_NODE_COLORS: dict[NodeLabel, str] = {
    NodeLabel.CASE: "#0284C7",
    NodeLabel.APK: "#E11D48",
    NodeLabel.SIGNING_CERT: "#7C3AED",
    NodeLabel.URL: "#D97706",
    NodeLabel.DOMAIN: "#0891B2",
    NodeLabel.IP: "#475569",
    NodeLabel.SSL_CERT: "#6366F1",
    NodeLabel.FIREBASE_DB: "#EA580C",
    NodeLabel.TELEGRAM_BOT: "#0EA5E9",
    NodeLabel.PHONE_NUMBER: "#059669",
    NodeLabel.UPI_ID: "#10B981",
    NodeLabel.BANK_ACCOUNT: "#DC2626",
    NodeLabel.CRYPTO_WALLET: "#B45309",
    NodeLabel.ALIAS: "#9333EA",
    NodeLabel.SYNDICATE_CLUSTER: "#6D28D9",
}


def render_graph_svg(
    nodes: Sequence[GraphNode],
    edges: Sequence[GraphEdge],
    *,
    weakest_opsec_node_id: str | None = None,
    width: int = 720,
    height: int = 360,
) -> str:
    """Render a clean deterministic XML-escaped SVG snapshot of the attribution graph."""
    subset_nodes = list(nodes)[:32]
    if not subset_nodes:
        return (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="120" '
            f'viewBox="0 0 {width} 120">'
            '<rect width="100%" height="100%" fill="#0F172A" rx="8"/>'
            '<text x="50%" y="55%" text-anchor="middle" fill="#94A3B8" font-family="sans-serif" '
            'font-size="13">No graph entities recorded for this case.</text></svg>'
        )

    cx, cy = width / 2, height / 2
    rx, ry = width * 0.38, height * 0.35
    positions: dict[str, tuple[float, float]] = {}

    for idx, node in enumerate(subset_nodes):
        if node.label == NodeLabel.SYNDICATE_CLUSTER:
            positions[node.node_id] = (cx, cy)
        else:
            angle = (2.0 * math.pi * idx) / max(1, len(subset_nodes))
            positions[node.node_id] = (cx + rx * math.cos(angle), cy + ry * math.sin(angle))

    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#0F172A" rx="8" stroke="#1E293B"/>',
    ]

    for edge in edges:
        if edge.source_id in positions and edge.target_id in positions:
            x1, y1 = positions[edge.source_id]
            x2, y2 = positions[edge.target_id]
            stroke_w = "2.2" if edge.weight >= 0.8 else "1.1"
            parts.append(
                f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" '
                f'stroke="#475569" stroke-width="{stroke_w}" opacity="0.75"/>'
            )

    for node in subset_nodes:
        x, y = positions[node.node_id]
        color = _NODE_COLORS.get(node.label, "#64748B")
        is_weakest = weakest_opsec_node_id == node.node_id
        stroke = "#FACC15" if is_weakest else "#E2E8F0"
        sw = "3" if is_weakest else "1.2"
        radius = 18 if node.label in {NodeLabel.CASE, NodeLabel.SYNDICATE_CLUSTER} else 12
        short = html.escape(node.display_label[:18])
        parts.append(
            f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{radius}" fill="{color}" '
            f'stroke="{stroke}" stroke-width="{sw}"/>'
        )
        parts.append(
            f'<text x="{x:.1f}" y="{y + radius + 12:.1f}" text-anchor="middle" '
            f'fill="#E2E8F0" font-family="monospace" font-size="9">{short}</text>'
        )

    parts.append("</svg>")
    return "".join(parts)
