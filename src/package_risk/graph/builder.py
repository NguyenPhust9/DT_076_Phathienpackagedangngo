"""Build the version-aware package graph from SQLite (IMPLEMENTATION_PLAN §VII).

Nodes:  ``project:{name}``  ``release:{name}@{version}``  ``cve:{CVE-ID}`` (verified mappings only)
Edges:  HAS_RELEASE (project -> release)
        DEPENDS_ON_REQUIREMENT (release -> project) with specifier / marker / extras / optional.
            The target is a *project*, never a resolved release: ``resolution = "UNRESOLVED_RANGE"``.
        AFFECTED_BY (project -> cve) only for verified mappings, with the affected version range.
Releases whose dependency metadata was not collected are not added as nodes (counted in stats).
"""

from __future__ import annotations

import json
import sqlite3

import networkx as nx

RESOLUTION = "UNRESOLVED_RANGE"


def pid(name: str) -> str:
    return f"project:{name}"


def rid(name: str, version: str) -> str:
    return f"release:{name}@{version}"


def build_graph(conn: sqlite3.Connection, include_cves: bool = True) -> nx.MultiDiGraph:
    g = nx.MultiDiGraph()
    projects = conn.execute("SELECT id, normalized_name, is_reference, summary, author FROM projects "
                            "ORDER BY normalized_name").fetchall()
    names = {}
    for p in projects:
        names[p["id"]] = p["normalized_name"]
        g.add_node(pid(p["normalized_name"]), type="project", name=p["normalized_name"],
                   is_reference=bool(p["is_reference"]), in_snapshot=True, label=p["normalized_name"])
    rels = conn.execute("""SELECT r.*, p.normalized_name AS pname FROM releases r JOIN projects p ON p.id=r.project_id
                           WHERE r.deps_metadata_status != 'not_collected'
                           ORDER BY p.normalized_name, r.released_at, r.version_raw""").fetchall()
    for r in rels:
        node = rid(r["pname"], r["version_raw"])
        g.add_node(node, type="release", project=r["pname"], version=r["version_raw"],
                   version_normalized=r["version_normalized"], released_at=r["released_at"],
                   yanked=None if r["yanked"] is None else bool(r["yanked"]),
                   deps_metadata_status=r["deps_metadata_status"], unparsed_requirements=0,
                   label=f"{r['pname']}=={r['version_raw']}")
        g.add_edge(pid(r["pname"]), node, key="HAS_RELEASE", type="HAS_RELEASE")
        for d in conn.execute("SELECT * FROM dependency_requirements WHERE from_release_id=? "
                              "ORDER BY raw_requirement", (r["id"],)):
            if not d["parsed_ok"] or not d["target_name_normalized"]:
                g.nodes[node]["unparsed_requirements"] += 1
                continue
            target = pid(d["target_name_normalized"])
            if target not in g:
                g.add_node(target, type="project", name=d["target_name_normalized"], is_reference=False,
                           in_snapshot=False, label=d["target_name_normalized"])
            g.add_edge(node, target, key=f"DEPENDS_ON_REQUIREMENT:{d['raw_requirement']}",
                       type="DEPENDS_ON_REQUIREMENT", specifier=d["specifier"] or "", marker=d["marker"],
                       extras=json.loads(d["extras"] or "[]"), optional=bool(d["is_optional"]),
                       raw=d["raw_requirement"], resolution=RESOLUTION)
    if include_cves:
        for m in conn.execute("""SELECT m.*, c.cvss_score, c.cvss_version, c.status FROM cve_mappings m
                                 JOIN cves c ON c.cve_id=m.cve_id
                                 WHERE m.verified=1 AND m.project_id IS NOT NULL ORDER BY m.cve_id"""):
            cnode = f"cve:{m['cve_id']}"
            g.add_node(cnode, type="cve", cve_id=m["cve_id"], cvss_score=m["cvss_score"],
                       cvss_version=m["cvss_version"], status=m["status"], label=m["cve_id"])
            g.add_edge(pid(m["project_name"]), cnode, key="AFFECTED_BY", type="AFFECTED_BY",
                       affected_specifier=m["affected_specifier"], evidence_url=m["evidence_url"],
                       reviewer=m["reviewer"], confidence=m["confidence"])
    return g


def graph_stats(g: nx.MultiDiGraph, conn: sqlite3.Connection | None = None) -> dict:
    node_types: dict[str, int] = {}
    for _, d in g.nodes(data=True):
        node_types[d["type"]] = node_types.get(d["type"], 0) + 1
    edge_types: dict[str, int] = {}
    for _, _, d in g.edges(data=True):
        edge_types[d["type"]] = edge_types.get(d["type"], 0) + 1
    proj_graph = project_dependency_graph(g)
    cyclic = [sorted(c) for c in nx.strongly_connected_components(proj_graph) if len(c) > 1]
    stats = {
        "nodes": g.number_of_nodes(), "edges": g.number_of_edges(),
        "node_types": dict(sorted(node_types.items())), "edge_types": dict(sorted(edge_types.items())),
        "stub_projects_not_in_snapshot": sum(1 for _, d in g.nodes(data=True)
                                             if d["type"] == "project" and not d.get("in_snapshot")),
        "project_dependency_cycles": len(cyclic), "cycle_examples": cyclic[:5],
        "requirement_resolution": RESOLUTION,
    }
    if conn is not None:
        stats["releases_without_collected_deps"] = conn.execute(
            "SELECT COUNT(*) FROM releases WHERE deps_metadata_status='not_collected'").fetchone()[0]
    return stats


def project_dependency_graph(g: nx.MultiDiGraph) -> nx.DiGraph:
    """Collapse release->project requirement edges into project->project edges."""
    pg = nx.DiGraph()
    for n, d in g.nodes(data=True):
        if d["type"] == "project":
            pg.add_node(n)
    for u, v, d in g.edges(data=True):
        if d["type"] == "DEPENDS_ON_REQUIREMENT":
            src = pid(g.nodes[u]["project"])
            if src != v:
                pg.add_edge(src, v)
    return pg

