"""Helper utilities and Plotly visualization for Dependency & Vulnerability Graph.

Rules:
* Strict 5-color palette (Blue, Orange, Red, Yellow, Gray).
* Gray explicitly means NO_VERIFIED_MAPPING, not safe.
* Fixed seed for deterministic spring layout.
* Max 150 nodes capping with truncation warning.
* Transitive vulnerability risk border highlighting.
* Typosquatting candidate warning: 'Ứng viên cần xem xét', never 'độc hại' or 'giả mạo'.
* Only verified CVEs from SHA256-verified NVD data and mapped SQLite tables.
"""

from __future__ import annotations

import csv
import logging
import sqlite3
from pathlib import Path
from typing import Any

import networkx as nx
import plotly.graph_objects as go

from package_risk.graph.builder import pid, project_dependency_graph
from package_risk.settings import DatasetConfig

log = logging.getLogger(__name__)

# Palettes per specification
COLOR_CENTER = "#1f77b4"       # Xanh dương: package trung tâm đang chọn
COLOR_RELEASE = "#ff7f0e"      # Cam: phiên bản dependency (package==version)
COLOR_VERIFIED = "#d62728"     # Đỏ: nút có CVE đã ghép và xác minh (VERIFIED)
COLOR_UNCERTAIN = "#ffbb00"    # Vàng: nút có CVE ở trạng thái UNCERTAIN
COLOR_NO_MAPPING = "#7f7f7f"   # Xám: nút chưa ghép được CVE (NO_VERIFIED_MAPPING)
COLOR_REFERENCE = "#16a34a"    # Xanh lá: package tham chiếu có tên gần giống
COLOR_TRANSITIVE_BORDER = "#d62728"  # Viền đỏ rực cảnh báo rủi ro lan truyền

GRAY_DISCLAIMER = "Xám = chưa có dữ liệu, KHÔNG có nghĩa là an toàn."


def get_cvss_severity(score: float | None) -> str:
    if score is None:
        return "N/A"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def label_file(ds: DatasetConfig, filename: str) -> Path:
    """Audit/label CSVs live next to the dataset's ``labels.csv`` (see configs/default.yaml)."""
    return ds.labels.parent / filename


def load_cve_lookup(conn: sqlite3.Connection, uncertain_csv: Path | None = None) -> dict[str, dict[str, Any]]:
    """Load verified and uncertain CVEs for each project.

    Returns dict mapping canonical project name to:
    {
      'status': 'VERIFIED' | 'UNCERTAIN' | 'NO_VERIFIED_MAPPING',
      'cves': [{'cve_id': ..., 'score': ..., 'severity': ..., 'status': ...}],
      'max_cvss': float | None,
      'total_cves': int
    }
    """
    lookup: dict[str, dict[str, Any]] = {}

    # 1. Mappings from SQLite (verified first; unverified candidates count as UNCERTAIN)
    query = """
    SELECT m.project_name, m.cve_id, m.verified, m.confidence,
           c.cvss_score, c.cvss_version, c.description
    FROM cve_mappings m
    LEFT JOIN cves c ON c.cve_id = m.cve_id
    ORDER BY m.verified DESC, c.cvss_score DESC
    """
    for row in conn.execute(query).fetchall():
        p_name = row[0].lower().replace("_", "-")
        status = "VERIFIED" if row[2] else "UNCERTAIN"
        if p_name not in lookup:
            lookup[p_name] = {
                "status": status,
                "cves": [],
                "max_cvss": None,
                "total_cves": 0,
            }
        elif lookup[p_name]["status"] == "VERIFIED" and status != "VERIFIED":
            continue  # never mix candidates into a verified project's counts
        score = row[4]
        lookup[p_name]["cves"].append({
            "cve_id": row[1],
            "cvss_score": score,
            "severity": get_cvss_severity(score),
            "status": status,
        })
        if score is not None:
            cur_max = lookup[p_name]["max_cvss"]
            lookup[p_name]["max_cvss"] = score if cur_max is None else max(cur_max, score)
        lookup[p_name]["total_cves"] += 1

    # 2. Uncertain CVEs from audited CSV if available
    if uncertain_csv and Path(uncertain_csv).is_file():
        try:
            with open(uncertain_csv, encoding="utf-8") as f:
                reader = csv.DictReader(f)
                for r in reader:
                    words = r.get("matched_words", "").split(",")
                    for w in words:
                        p_norm = w.strip().lower().replace("_", "-")
                        if not p_norm:
                            continue
                        if p_norm not in lookup:
                            lookup[p_norm] = {
                                "status": "UNCERTAIN",
                                "cves": [],
                                "max_cvss": None,
                                "total_cves": 0,
                            }
                        if lookup[p_norm]["status"] != "VERIFIED":
                            lookup[p_norm]["status"] = "UNCERTAIN"
                            score_str = r.get("cvss_score")
                            score = float(score_str) if score_str and score_str != "None" else None
                            lookup[p_norm]["cves"].append({
                                "cve_id": r.get("cve_id", ""),
                                "cvss_score": score,
                                "severity": get_cvss_severity(score),
                                "status": "UNCERTAIN",
                            })
                            if score is not None:
                                cur_max = lookup[p_norm]["max_cvss"]
                                lookup[p_norm]["max_cvss"] = score if cur_max is None else max(cur_max, score)
                            lookup[p_norm]["total_cves"] += 1
        except (OSError, ValueError, csv.Error) as exc:
            log.warning("cannot read uncertain CVE file %s: %s", uncertain_csv, exc)

    return lookup


def load_typosquatting_candidates(csv_path: Path | None) -> dict[str, dict[str, Any]]:
    """Load candidate similarity data without making subjective malicious claims."""
    data: dict[str, dict[str, Any]] = {}
    if not csv_path or not Path(csv_path).is_file():
        return data

    with open(csv_path, encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for r in reader:
            cand = r.get("candidate", "").strip().lower().replace("_", "-")
            ref = r.get("reference", "").strip().lower().replace("_", "-")
            sim = float(r.get("similarity", 0.0))
            if cand:
                data[cand] = {
                    "reference": ref,
                    "similarity": sim,
                    "edit_types": r.get("edit_types", ""),
                }
    return data


def find_transitive_risk_nodes(subg: nx.MultiDiGraph, cve_lookup: dict[str, dict[str, Any]]) -> set[str]:
    """Nodes that depend directly or transitively on a component with a VERIFIED CVE.

    UNCERTAIN matches (mostly homonyms such as "requests") must not raise a propagation alert.
    """
    cve_affected_nodes: set[str] = set()

    for n, d in subg.nodes(data=True):
        ntype = d.get("type")
        if ntype == "cve":
            cve_affected_nodes.add(n)
        elif ntype == "project":
            pname = d.get("name", "").lower().replace("_", "-")
            info = cve_lookup.get(pname)
            if info and info.get("status") == "VERIFIED":
                cve_affected_nodes.add(n)
        elif ntype == "release":
            pname = d.get("project", "").lower().replace("_", "-")
            info = cve_lookup.get(pname)
            if info and info.get("status") == "VERIFIED":
                cve_affected_nodes.add(n)

    # In MultiDiGraph:
    # release -> project (DEPENDS_ON_REQUIREMENT)
    # project -> release (HAS_RELEASE)
    # project -> cve (AFFECTED_BY)
    # So if U depends on V, there is path from U to V.
    # Therefore, nodes exposed to transitive risk are ancestors (predecessors) of cve_affected_nodes.
    transitive_exposed: set[str] = set()
    for target in cve_affected_nodes:
        transitive_exposed.update(nx.ancestors(subg, target))

    # Exclude the infected nodes themselves so border highlights the dependents
    return transitive_exposed - cve_affected_nodes


def compute_neighbourhood_metrics(
    full_g: nx.MultiDiGraph,
    center_name: str,
    subg: nx.MultiDiGraph,
    cve_lookup: dict[str, dict[str, Any]],
) -> dict[str, int]:
    """Compute dependency counts and CVE impact numbers for the center node."""
    proj_g = project_dependency_graph(full_g)
    c_pid = pid(center_name)

    direct_deps = len(list(proj_g.successors(c_pid))) if c_pid in proj_g else 0
    all_reachable = len(nx.descendants(proj_g, c_pid)) if c_pid in proj_g else 0
    transitive_deps = max(0, all_reachable - direct_deps)
    dependents = len(list(proj_g.predecessors(c_pid))) if c_pid in proj_g else 0

    # Count nodes in neighbourhood that have CVEs
    cve_nodes_in_subg = 0
    for _, d in subg.nodes(data=True):
        ntype = d.get("type")
        if ntype == "cve":
            cve_nodes_in_subg += 1
        elif ntype == "project":
            pname = d.get("name", "").lower().replace("_", "-")
            if cve_lookup.get(pname, {}).get("status") in ("VERIFIED", "UNCERTAIN"):
                cve_nodes_in_subg += 1

    return {
        "direct_dependencies": direct_deps,
        "transitive_dependencies": transitive_deps,
        "dependents": dependents,
        "cve_nodes_in_neighbourhood": cve_nodes_in_subg,
    }


def compute_node_visuals(
    subg: nx.MultiDiGraph,
    center_node_id: str,
    cve_lookup: dict[str, dict[str, Any]],
    typo_lookup: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Assign deterministic colors, borders, sizes, and informative tooltips."""
    transitive_exposed = find_transitive_risk_nodes(subg, cve_lookup)

    node_colors: list[str] = []
    node_borders: list[str] = []
    node_border_widths: list[int] = []
    node_sizes: list[int] = []
    node_tooltips: list[str] = []
    node_labels: list[str] = []

    for node, data in subg.nodes(data=True):
        ntype = data.get("type", "unknown")
        label = data.get("label", node)
        node_labels.append(label)

        # 1. Base color classification
        if node == center_node_id:
            color = COLOR_CENTER
            size = 18
        elif ntype == "release":
            color = COLOR_RELEASE
            size = 13
        elif ntype == "cve":
            color = COLOR_VERIFIED
            size = 15
        elif ntype == "similarity_reference":
            color = COLOR_REFERENCE
            size = 19
        elif ntype == "project":
            pname = data.get("name", "").lower().replace("_", "-")
            cve_stat = cve_lookup.get(pname, {}).get("status", "NO_VERIFIED_MAPPING")
            if cve_stat == "VERIFIED":
                color = COLOR_VERIFIED
            elif cve_stat == "UNCERTAIN":
                color = COLOR_UNCERTAIN
            else:
                color = COLOR_NO_MAPPING
            size = 15
        else:
            color = COLOR_NO_MAPPING
            size = 12

        node_colors.append(color)
        node_sizes.append(size)

        # 2. Transitive risk border
        if node in transitive_exposed:
            node_borders.append(COLOR_TRANSITIVE_BORDER)
            node_border_widths.append(3)
        else:
            node_borders.append("#333333")
            node_border_widths.append(1)

        # 3. Informative Tooltip
        tooltip_lines = [f"<b>{label}</b> ({ntype})"]

        if ntype == "project":
            pname = data.get("name", "").lower().replace("_", "-")
            info = cve_lookup.get(pname)
            if info:
                tooltip_lines.append(f"Trạng thái CVE: <b>{info['status']}</b>")
                tooltip_lines.append(f"Số lượng CVE: <b>{info['total_cves']}</b>")
                if info["max_cvss"] is not None:
                    sev = get_cvss_severity(info["max_cvss"])
                    tooltip_lines.append(f"CVSS cao nhất: <b>{info['max_cvss']:.1f} ({sev})</b>")

                # List up to 5 CVEs
                cve_items = info.get("cves", [])[:5]
                for c in cve_items:
                    cid = c["cve_id"]
                    score_txt = f"{c['cvss_score']:.1f}" if c["cvss_score"] is not None else "N/A"
                    tooltip_lines.append(f"  • {cid} (CVSS: {score_txt} - {c['severity']})")
                if len(info.get("cves", [])) > 5:
                    tooltip_lines.append(f"  <i>...và {len(info['cves']) - 5} CVE khác</i>")
            else:
                tooltip_lines.append("Trạng thái CVE: <b>NO_VERIFIED_MAPPING</b>")
                tooltip_lines.append("<i>(Chưa ghép được CVE - không đồng nghĩa là an toàn)</i>")

            # Typosquatting candidate check
            if pname in typo_lookup:
                typo_info = typo_lookup[pname]
                tooltip_lines.append(
                    f"⚠️ <b>Ứng viên cần xem xét</b>: Tên gần giống '{typo_info['reference']}' (điểm: {typo_info['similarity']:.2f})"
                )

        elif ntype == "cve":
            score = data.get("cvss_score")
            score_txt = f"{score:.1f}" if score is not None else "N/A"
            tooltip_lines.append(f"Điểm CVSS: <b>{score_txt} ({get_cvss_severity(score)})</b>")
            tooltip_lines.append(f"Phiên bản CVSS: {data.get('cvss_version', 'N/A')}")
            tooltip_lines.append(f"Trạng thái NVD: {data.get('status', 'N/A')}")

        elif ntype == "similarity_reference":
            tooltip_lines.append("Package tham chiếu dùng để so sánh tên")
            tooltip_lines.append(f"Độ tương đồng: <b>{data.get('similarity', 0.0) * 100:.2f}%</b>")
            tooltip_lines.append(f"Dạng biến đổi: <b>{data.get('edit_types') or 'N/A'}</b>")
            tooltip_lines.append("<i>Đường nét đứt là quan hệ giống tên, không phải dependency.</i>")

        if node in transitive_exposed:
            tooltip_lines.append("<span style='color:red;'>⚠️ Chịu rủi ro lan truyền từ dependency chứa CVE</span>")

        node_tooltips.append("<br>".join(tooltip_lines))

    return {
        "colors": node_colors,
        "borders": node_borders,
        "border_widths": node_border_widths,
        "sizes": node_sizes,
        "tooltips": node_tooltips,
        "labels": node_labels,
    }


def create_network_plot(
    subg: nx.MultiDiGraph,
    center_node_id: str,
    cve_lookup: dict[str, dict[str, Any]],
    typo_lookup: dict[str, dict[str, Any]],
    seed: int = 42,
) -> go.Figure:
    """Build deterministic Plotly graph and show a candidate's similar reference package."""
    display_g = subg.copy()
    center_data = display_g.nodes.get(center_node_id, {})
    center_name = str(center_data.get("name", "")).lower().replace("_", "-")
    typo_info = typo_lookup.get(center_name)
    similarity_edge: tuple[str, str] | None = None
    if typo_info and typo_info.get("reference"):
        reference = str(typo_info["reference"])
        reference_id = f"similarity-ref::{reference}"
        display_g.add_node(
            reference_id,
            type="similarity_reference",
            name=reference,
            label=f"{reference}<br>(package tham chiếu)",
            similarity=float(typo_info.get("similarity", 0.0)),
            edit_types=typo_info.get("edit_types", ""),
        )
        display_g.add_edge(center_node_id, reference_id, relation="NAME_SIMILARITY")
        similarity_edge = (center_node_id, reference_id)

    # Fixed seed for consistent layout
    pos = nx.spring_layout(display_g, seed=seed, k=0.55)

    edge_x, edge_y = [], []
    for u, v, data in display_g.edges(data=True):
        if data.get("relation") == "NAME_SIMILARITY":
            continue
        if u in pos and v in pos:
            x0, y0 = pos[u]
            x1, y1 = pos[v]
            edge_x.extend([x0, x1, None])
            edge_y.extend([y0, y1, None])

    edge_trace = go.Scatter(
        x=edge_x,
        y=edge_y,
        line=dict(width=1.2, color="#a0a0a0"),
        hoverinfo="none",
        mode="lines",
    )

    traces: list[go.Scatter] = [edge_trace]
    if similarity_edge:
        u, v = similarity_edge
        x0, y0 = pos[u]
        x1, y1 = pos[v]
        similarity = float(typo_info.get("similarity", 0.0))
        traces.extend([
            go.Scatter(
                x=[x0, x1], y=[y0, y1], mode="lines", hoverinfo="none",
                line=dict(width=2.2, color=COLOR_REFERENCE, dash="dash"),
            ),
            go.Scatter(
                x=[(x0 + x1) / 2], y=[(y0 + y1) / 2], mode="text", hoverinfo="none",
                text=[f"Giống tên {similarity * 100:.2f}%"],
                textfont=dict(size=11, color=COLOR_REFERENCE),
            ),
        ])

    visuals = compute_node_visuals(display_g, center_node_id, cve_lookup, typo_lookup)

    node_x, node_y = [], []
    for node in display_g.nodes():
        x, y = pos.get(node, (0.0, 0.0))
        node_x.append(x)
        node_y.append(y)

    node_trace = go.Scatter(
        x=node_x,
        y=node_y,
        mode="markers+text",
        hoverinfo="text",
        hovertext=visuals["tooltips"],
        text=visuals["labels"],
        textposition="bottom center",
        textfont=dict(size=10),
        marker=dict(
            size=visuals["sizes"],
            color=visuals["colors"],
            line=dict(
                color=visuals["borders"],
                width=visuals["border_widths"],
            ),
        ),
    )

    traces.append(node_trace)
    fig = go.Figure(
        data=traces,
        layout=go.Layout(
            showlegend=False,
            hovermode="closest",
            margin=dict(b=20, l=10, r=10, t=20),
            xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
            yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
            height=580,
            plot_bgcolor="#fcfcfc",
        ),
    )
    return fig

