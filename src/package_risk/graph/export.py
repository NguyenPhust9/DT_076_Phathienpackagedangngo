"""Deterministic JSON export of the graph (whole graph or depth-limited neighbourhood)."""

from __future__ import annotations

import json
from collections import deque
from pathlib import Path

import networkx as nx

from package_risk.collection.manifest import write_bytes_atomic

LEGEND = {
    "node_types": {"project": "PyPI project (normalized name)", "release": "project version",
                   "cve": "CVE with VERIFIED mapping only"},
    "edge_types": {"HAS_RELEASE": "project -> release",
                   "DEPENDS_ON_REQUIREMENT": "release -> project; version range NOT resolved",
                   "AFFECTED_BY": "project -> CVE (verified mapping, affected range in attributes)"},
}


def _clean(v):
    if isinstance(v, (list, tuple)):
        return [_clean(x) for x in v]
    if isinstance(v, float) and v != v:  # NaN
        return None
    return v


def to_json_dict(g: nx.MultiDiGraph, meta: dict | None = None) -> dict:
    nodes = [{"id": n, **{k: _clean(v) for k, v in sorted(d.items())}} for n, d in sorted(g.nodes(data=True))]
    edges = []
    for u, v, k, d in g.edges(keys=True, data=True):
        edges.append({"source": u, "target": v, "key": k, **{a: _clean(b) for a, b in sorted(d.items())}})
    edges.sort(key=lambda e: (e["source"], e["target"], e["key"]))
    return {"meta": meta or {}, "legend": LEGEND, "nodes": nodes, "edges": edges}


def write_graph_json(g: nx.MultiDiGraph, path: Path, meta: dict | None = None) -> None:
    data = json.dumps(to_json_dict(g, meta), sort_keys=True, ensure_ascii=False, indent=1) + "\n"
    write_bytes_atomic(Path(path), data.encode("utf-8"))


def neighbourhood(g: nx.MultiDiGraph, center: str, depth: int = 2, max_nodes: int = 200) -> tuple[nx.MultiDiGraph, bool]:
    """Undirected BFS neighbourhood (both directions), capped; returns (subgraph, truncated)."""
    if center not in g:
        raise KeyError(center)
    seen = {center}
    q = deque([(center, 0)])
    truncated = False
    while q:
        n, d = q.popleft()
        if d >= depth:
            continue
        for m in sorted(set(g.successors(n)) | set(g.predecessors(n))):
            if m in seen:
                continue
            if len(seen) >= max_nodes:
                truncated = True
                break
            seen.add(m)
            q.append((m, d + 1))
    return g.subgraph(seen).copy(), truncated

