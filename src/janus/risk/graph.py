"""Asset -> file -> crypto graph (networkx; ADR-0010). Nodes and edges are inserted sorted."""

from dataclasses import dataclass
from typing import Any

import networkx as nx


@dataclass(frozen=True, slots=True)
class Edge:
    asset: str
    path: str
    crypto: str
    finding_id: str
    priority: float | None  # None for context-only nodes (linked libraries)
    item: str | None  # plan item key


def build_graph(edges: list[Edge]) -> "nx.DiGraph[str]":
    g: nx.DiGraph[str] = nx.DiGraph()
    for e in sorted(edges, key=lambda x: (x.asset, x.path, x.crypto, x.finding_id)):
        a, f, c = f"asset:{e.asset}", f"file:{e.path}", f"crypto:{e.crypto}"
        g.add_node(a, kind="asset", name=e.asset)
        g.add_node(f, kind="file", path=e.path)
        g.add_node(c, kind="crypto", name=e.crypto)
        g.add_edge(a, f, relation="contains")
        data = g.get_edge_data(f, c) or {"relation": "uses", "findings": [], "items": []}
        data["findings"] = sorted({*data["findings"], e.finding_id})
        if e.item is not None:
            data["items"] = sorted({*data["items"], e.item})
        data["max_priority"] = max(
            [p for p in (data.get("max_priority"), e.priority) if p is not None], default=None
        )
        g.add_edge(f, c, **data)
    return g


@dataclass(frozen=True, slots=True)
class AssetRollup:
    asset: str
    files: int
    findings: int
    items: int
    max_priority: float | None


def rollup(g: "nx.DiGraph[str]") -> list[AssetRollup]:
    """Per-asset totals computed by walking the graph."""
    out: list[AssetRollup] = []
    for node in sorted(g.nodes):
        attrs = g.nodes[node]
        if attrs.get("kind") != "asset":
            continue
        files = sorted(g.successors(node))
        findings: set[str] = set()
        items: set[str] = set()
        prios: list[float] = []
        for f in files:
            for c in g.successors(f):
                data = g.edges[f, c]
                findings.update(data["findings"])
                items.update(data["items"])
                if data.get("max_priority") is not None:
                    prios.append(data["max_priority"])
        out.append(
            AssetRollup(
                attrs["name"], len(files), len(findings), len(items), max(prios, default=None)
            )
        )
    return out


def node_link(g: "nx.DiGraph[str]") -> dict[str, Any]:
    """Node-link JSON with sorted keys and lists (stable across runs)."""
    data: dict[str, Any] = nx.node_link_data(g, edges="links")
    data["nodes"] = sorted(data["nodes"], key=lambda n: n["id"])
    data["links"] = sorted(data["links"], key=lambda e: (e["source"], e["target"]))
    return data
