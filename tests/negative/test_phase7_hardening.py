"""Phase 7 Hardening & Negative Tests: security boundaries, malicious inputs, cycle resilience."""

from __future__ import annotations

import networkx as nx
import pytest

from package_risk.collection.nvd import NVDSchemaError, validate_nvd_page
from package_risk.graph.builder import pid, rid
from package_risk.graph.features import project_features, reachable
from package_risk.layout import safe_component
from package_risk.processing.dependencies import parse_requirement
from package_risk.processing.names import InvalidProjectName, canonical
from package_risk.settings import redact


# 1. SECURITY & INJECTION PREVENTIONS
@pytest.mark.parametrize("malicious_name", [
    "../../etc/passwd",
    "..\\windows\\system32",
    "; rm -rf /",
    "&& calc.exe",
    "`whoami`",
    "pkg\x00nullbyte",
    "   ",
    "",
    "a" * 250,
])
def test_malicious_project_names_strictly_rejected(malicious_name):
    # canonical must reject every invalid or malicious name
    with pytest.raises((InvalidProjectName, ValueError)):
        canonical(malicious_name)


def test_safe_component_path_traversal_prevention():
    # safe_component must raise ValueError on dangerous components or strip separators
    for dangerous in ["..", ".", ""]:
        with pytest.raises(ValueError):
            safe_component(dangerous)
    # separators must be neutralized
    sanitized = safe_component("../../etc/passwd")
    assert "/" not in sanitized and "\\" not in sanitized


def test_redact_secrets_in_logs_and_strings():
    import os
    os.environ["NVD_API_KEY"] = "SECRET_API_KEY_xyz987"
    raw = "Request failed to https://services.nvd.nist.gov?apiKey=SECRET_API_KEY_xyz987"
    safe = redact(raw)
    assert "SECRET_API_KEY_xyz987" not in safe
    assert "***REDACTED***" in safe


# 2. MALFORMED INPUTS & ROBUSTNESS
@pytest.mark.parametrize("bad_req", [
    "requests>>>1.0",
    "foo[bad extra bracket",
    ";;;",
    "pkg; python_version == '3.8' and",
    "pkg>=1.0<=",
])
def test_malformed_requirements_do_not_crash(bad_req):
    res = parse_requirement(bad_req)
    assert res.parsed_ok is False
    assert res.error is not None


@pytest.mark.parametrize("corrupt_nvd", [
    {"format": "NVD_CVE", "version": "2.0", "vulnerabilities": "not_a_list"},
    {"format": "INVALID", "version": "2.0", "vulnerabilities": []},
    {"format": "NVD_CVE", "version": "1.0", "vulnerabilities": []},
    {"format": "NVD_CVE", "version": "2.0", "vulnerabilities": [{"cve": {"id": "NOT-A-CVE"}}]},
])
def test_corrupt_nvd_payloads_safely_rejected(corrupt_nvd):
    with pytest.raises(NVDSchemaError):
        validate_nvd_page(corrupt_nvd)


# 3. GRAPH CYCLE & DEPTH RESILIENCE
def test_infinite_cycle_graph_bfs_bounded():
    """Ensure BFS traversal cannot enter an infinite loop in cyclic graphs."""
    g = nx.MultiDiGraph()
    # Create cyclic dependency: A -> B -> C -> A
    for name in ["pkg_a", "pkg_b", "pkg_c"]:
        g.add_node(pid(name), type="project", name=name, in_snapshot=True, label=name)
        g.add_node(rid(name, "1.0"), type="release", project=name, version="1.0", label=f"{name}==1.0",
                   released_at="2024-01-01T00:00:00Z", deps_metadata_status="present")
        g.add_edge(pid(name), rid(name, "1.0"), key="HAS_RELEASE", type="HAS_RELEASE")

    g.add_edge(rid("pkg_a", "1.0"), pid("pkg_b"), key="DEP:1", type="DEPENDS_ON_REQUIREMENT", optional=False)
    g.add_edge(rid("pkg_b", "1.0"), pid("pkg_c"), key="DEP:2", type="DEPENDS_ON_REQUIREMENT", optional=False)
    g.add_edge(rid("pkg_c", "1.0"), pid("pkg_a"), key="DEP:3", type="DEPENDS_ON_REQUIREMENT", optional=False)

    reach, truncated = reachable(g, pid("pkg_a"), max_depth=10, max_nodes=50)
    assert not truncated
    assert reach == {pid("pkg_b"), pid("pkg_c")}

    feats = project_features(g, "pkg_a", max_depth=5, max_nodes=10)
    assert feats["reachable_projects"] == 2


# 4. API ERROR STATUSES & VALIDATIONS
def test_api_404_on_nonexistent_package(api_client):
    resp = api_client.get("/packages/totally_nonexistent_package_xyz123")
    assert resp.status_code == 404
    assert "not found" in resp.json()["detail"].lower()


@pytest.mark.parametrize("label, reviewer", [("MALICIOUS_VERDICT", "analyst"), ("positive", "   ")])
def test_api_invalid_review_submission(api_client, label, reviewer):
    resp = api_client.post("/reviews", json={"candidate_id": "htpkit", "label": label, "reviewer": reviewer})
    assert resp.status_code == 400
