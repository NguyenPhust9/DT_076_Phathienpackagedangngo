"""Unit tests for Page 3 Dependency & Vulnerability Graph features.

Verifies:
1. Legend colors match exact specification.
2. Verified CVEs are colored RED, uncertain CVEs YELLOW, no-mapping GRAY, center BLUE, release ORANGE.
3. Node capping respects max_nodes = 150 and truncation flag.
4. Spring layout produces deterministic positions with fixed seed=42.
5. Transitive risk propagation highlights dependent nodes with red border.
"""

import networkx as nx
import pytest

from package_risk.graph.export import neighbourhood
from package_risk.settings import get_dataset
from package_risk.ui.graph_view import (
    COLOR_CENTER,
    COLOR_NO_MAPPING,
    COLOR_RELEASE,
    COLOR_TRANSITIVE_BORDER,
    COLOR_UNCERTAIN,
    COLOR_VERIFIED,
    GRAY_DISCLAIMER,
    compute_node_visuals,
    find_transitive_risk_nodes,
    get_cvss_severity,
    label_file,
    load_typosquatting_candidates,
)


def test_legend_colors_and_disclaimer():
    assert COLOR_CENTER == "#1f77b4"      # Xanh dương
    assert COLOR_RELEASE == "#ff7f0e"     # Cam
    assert COLOR_VERIFIED == "#d62728"    # Đỏ
    assert COLOR_UNCERTAIN == "#ffbb00"   # Vàng
    assert COLOR_NO_MAPPING == "#7f7f7f"  # Xám
    assert COLOR_TRANSITIVE_BORDER == "#d62728"

    assert "Xám = chưa có dữ liệu" in GRAY_DISCLAIMER
    assert "KHÔNG có nghĩa là an toàn" in GRAY_DISCLAIMER


def test_cvss_severity_scale():
    assert get_cvss_severity(None) == "N/A"
    assert get_cvss_severity(2.5) == "LOW"
    assert get_cvss_severity(5.5) == "MEDIUM"
    assert get_cvss_severity(7.5) == "HIGH"
    assert get_cvss_severity(9.8) == "CRITICAL"


def test_node_cve_coloring_and_tooltips():
    g = nx.MultiDiGraph()
    g.add_node("pkg:center", type="project", name="center", label="center")
    g.add_node("rel:center@1.0", type="release", project="center", version="1.0", label="center==1.0")
    g.add_node("pkg:dep-verified", type="project", name="dep-verified", label="dep-verified")
    g.add_node("pkg:dep-uncertain", type="project", name="dep-uncertain", label="dep-uncertain")
    g.add_node("pkg:dep-clean", type="project", name="dep-clean", label="dep-clean")

    cve_lookup = {
        "dep-verified": {
            "status": "VERIFIED",
            "total_cves": 2,
            "max_cvss": 8.5,
            "cves": [
                {"cve_id": "CVE-2026-1111", "cvss_score": 8.5, "severity": "HIGH", "status": "VERIFIED"},
                {"cve_id": "CVE-2026-2222", "cvss_score": 7.0, "severity": "HIGH", "status": "VERIFIED"},
            ],
        },
        "dep-uncertain": {
            "status": "UNCERTAIN",
            "total_cves": 1,
            "max_cvss": 5.0,
            "cves": [
                {"cve_id": "CVE-2026-3333", "cvss_score": 5.0, "severity": "MEDIUM", "status": "UNCERTAIN"},
            ],
        },
    }
    typo_lookup = {
        "center": {"reference": "popular-pkg", "similarity": 0.88, "edit_types": "insertion"}
    }

    visuals = compute_node_visuals(g, "pkg:center", cve_lookup, typo_lookup)

    node_list = list(g.nodes())
    idx_center = node_list.index("pkg:center")
    idx_rel = node_list.index("rel:center@1.0")
    idx_ver = node_list.index("pkg:dep-verified")
    idx_unc = node_list.index("pkg:dep-uncertain")
    idx_clean = node_list.index("pkg:dep-clean")

    assert visuals["colors"][idx_center] == COLOR_CENTER
    assert visuals["colors"][idx_rel] == COLOR_RELEASE
    assert visuals["colors"][idx_ver] == COLOR_VERIFIED
    assert visuals["colors"][idx_unc] == COLOR_UNCERTAIN
    assert visuals["colors"][idx_clean] == COLOR_NO_MAPPING

    # Tooltips check
    assert "CVE-2026-1111" in visuals["tooltips"][idx_ver]
    assert "CVSS: 8.5 - HIGH" in visuals["tooltips"][idx_ver]
    assert "UNCERTAIN" in visuals["tooltips"][idx_unc]
    assert "NO_VERIFIED_MAPPING" in visuals["tooltips"][idx_clean]
    assert "Ứng viên cần xem xét" in visuals["tooltips"][idx_center]
    assert "popular-pkg" in visuals["tooltips"][idx_center]


def test_neighbourhood_max_150_nodes():
    g = nx.MultiDiGraph()
    g.add_node("pkg:0", type="project", name="0", label="0")
    for i in range(1, 200):
        target = f"pkg:{i}"
        g.add_node(target, type="project", name=str(i), label=str(i))
        g.add_edge("pkg:0", target, key="DEPENDS", type="DEPENDS_ON_REQUIREMENT")

    subg, truncated = neighbourhood(g, "pkg:0", depth=2, max_nodes=150)
    assert truncated is True
    assert subg.number_of_nodes() <= 150
    assert "pkg:0" in subg


def test_spring_layout_fixed_seed_determinism():
    g = nx.MultiDiGraph()
    for i in range(25):
        g.add_node(f"node:{i}")
    for i in range(24):
        g.add_edge(f"node:{i}", f"node:{i+1}")

    pos1 = nx.spring_layout(g, seed=42)
    pos2 = nx.spring_layout(g, seed=42)

    for n in g.nodes():
        assert pos1[n][0] == pytest.approx(pos2[n][0], abs=1e-9)
        assert pos1[n][1] == pytest.approx(pos2[n][1], abs=1e-9)


def test_transitive_risk_propagation():
    g = nx.MultiDiGraph()
    # A depends on B via release
    g.add_node("pkg:A", type="project", name="a", label="a")
    g.add_node("rel:A@1.0", type="release", project="a", version="1.0", label="a==1.0")
    g.add_node("pkg:B", type="project", name="b", label="b")
    g.add_node("cve:CVE-2026-9999", type="cve", cve_id="CVE-2026-9999", cvss_score=9.0)

    g.add_edge("pkg:A", "rel:A@1.0", key="HAS_RELEASE", type="HAS_RELEASE")
    g.add_edge("rel:A@1.0", "pkg:B", key="DEP", type="DEPENDS_ON_REQUIREMENT")
    g.add_edge("pkg:B", "cve:CVE-2026-9999", key="AFF", type="AFFECTED_BY")

    cve_lookup = {
        "b": {"status": "VERIFIED", "total_cves": 1, "max_cvss": 9.0, "cves": []}
    }
    transitive = find_transitive_risk_nodes(g, cve_lookup)

    assert "pkg:A" in transitive
    assert "rel:A@1.0" in transitive
    assert "pkg:B" not in transitive  # B is directly infected

    visuals = compute_node_visuals(g, "pkg:A", cve_lookup, {})
    idx_a = list(g.nodes()).index("pkg:A")
    assert visuals["borders"][idx_a] == COLOR_TRANSITIVE_BORDER
    assert visuals["border_widths"][idx_a] == 3



def test_real_label_files_are_found(cfg):
    ds = get_dataset(cfg, "real")
    assert load_typosquatting_candidates(label_file(ds, "candidates.csv"))
    assert label_file(ds, "cve_mapping_uncertain.csv").is_file()


def test_uncertain_cve_does_not_propagate_risk():
    g = nx.MultiDiGraph()
    g.add_node("pkg:A", type="project", name="a")
    g.add_node("pkg:B", type="project", name="b")
    g.add_edge("pkg:A", "pkg:B", type="DEPENDS_ON_REQUIREMENT")
    assert find_transitive_risk_nodes(g, {"b": {"status": "UNCERTAIN"}}) == set()
    assert find_transitive_risk_nodes(g, {"b": {"status": "VERIFIED"}}) == {"pkg:A"}
