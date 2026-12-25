"""Graph features (computed WITHOUT labels; IMPLEMENTATION_PLAN §VII).

Per project in snapshot:
* ``n_graph_releases``           releases with collected dependency metadata
* ``dependents_in_snapshot``     distinct OTHER projects whose releases require it (snapshot-limited, D-010)
* ``direct_dependencies``        unique non-optional requirement targets of the latest graph release
* ``fan_out_all_releases``       unique requirement targets across all graph releases
* ``reachable_projects``         projects reachable from the latest release within ``max_depth`` (cycle-safe, capped)
* ``missing_metadata_reachable_fraction``  reachable projects not in snapshot or without dependency metadata
* ``required_references``        reference projects directly required by the latest release
* ``verified_vuln_reachable``    reachable projects with >=1 verified CVE mapping (range UNRESOLVED)
* ``latest_deps_metadata_status`` present | absent | None
"""

from __future__ import annotations

from collections import deque

import networkx as nx

from package_risk.graph.builder import pid


def latest_release(g: nx.MultiDiGraph, project_node: str) -> str | None:
    rels = [v for _, v, d in g.out_edges(project_node, data=True) if d["type"] == "HAS_RELEASE"]
    if not rels:
        return None
    return max(rels, key=lambda r: (g.nodes[r].get("released_at") or "", g.nodes[r].get("version") or ""))


def requirement_targets(g: nx.MultiDiGraph, release_node: str, include_optional: bool = False) -> set[str]:
    return {v for _, v, d in g.out_edges(release_node, data=True)
            if d["type"] == "DEPENDS_ON_REQUIREMENT" and (include_optional or not d.get("optional"))}


def reachable(g: nx.MultiDiGraph, project_node: str, max_depth: int = 3, max_nodes: int = 5000) -> tuple[set[str], bool]:
    """BFS over project -> latest release -> required projects. Returns (reachable set, truncated flag)."""
    seen: set[str] = {project_node}
    out: set[str] = set()
    q = deque([(project_node, 0)])
    truncated = False
    while q:
        node, depth = q.popleft()
        if depth >= max_depth:
            continue
        rel = latest_release(g, node)
        if rel is None:
            continue
        for t in sorted(requirement_targets(g, rel)):
            if t in seen:
                continue
            if len(seen) >= max_nodes:
                truncated = True
                break
            seen.add(t)
            out.add(t)
            q.append((t, depth + 1))
    return out, truncated


def project_features(g: nx.MultiDiGraph, name: str, max_depth: int = 3, max_nodes: int = 5000) -> dict:
    node = pid(name)
    if node not in g:
        return {"in_graph": False}
    graph_rels = [v for _, v, d in g.out_edges(node, data=True) if d["type"] == "HAS_RELEASE"]
    dependents = set()
    for u, _, d in g.in_edges(node, data=True):
        if d["type"] == "DEPENDS_ON_REQUIREMENT":
            src = g.nodes[u]["project"]
            if src != name:
                dependents.add(src)
    latest = latest_release(g, node)
    direct = requirement_targets(g, latest) - {node} if latest else set()
    fan_out = set()
    for r in graph_rels:
        fan_out |= requirement_targets(g, r, include_optional=True)
    fan_out.discard(node)
    reach, truncated = reachable(g, node, max_depth, max_nodes)
    reach.discard(node)
    missing = 0
    vuln = 0
    for t in reach:
        td = g.nodes[t]
        lr = latest_release(g, t)
        if not td.get("in_snapshot") or lr is None or g.nodes[lr].get("deps_metadata_status") != "present":
            missing += 1
        if any(d["type"] == "AFFECTED_BY" for _, _, d in g.out_edges(t, data=True)):
            vuln += 1
    return {
        "in_graph": True,
        "n_graph_releases": len(graph_rels),
        "dependents_in_snapshot": len(dependents),
        "direct_dependencies": len(direct),
        "fan_out_all_releases": len(fan_out),
        "reachable_projects": len(reach),
        "reachable_truncated": truncated,
        "missing_metadata_reachable_fraction": (missing / len(reach)) if reach else None,
        "required_references": sorted(g.nodes[t]["name"] for t in direct if g.nodes[t].get("is_reference")),
        "verified_vuln_reachable": vuln,
        "latest_release": g.nodes[latest]["version"] if latest else None,
        "latest_deps_metadata_status": g.nodes[latest]["deps_metadata_status"] if latest else None,
    }


def all_project_features(g: nx.MultiDiGraph, max_depth: int = 3, max_nodes: int = 5000) -> dict[str, dict]:
    return {d["name"]: project_features(g, d["name"], max_depth, max_nodes)
            for _, d in sorted(g.nodes(data=True)) if d["type"] == "project" and d.get("in_snapshot")}

