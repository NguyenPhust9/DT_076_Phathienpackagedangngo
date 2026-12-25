"""Phase 3 tests: SQLite storage schema, idempotent import, version-aware graph invariants."""

from __future__ import annotations

from package_risk import storage
from package_risk.graph.builder import build_graph, graph_stats, pid
from package_risk.graph.export import neighbourhood, to_json_dict
from package_risk.graph.features import all_project_features, project_features
from package_risk.processing.importer import import_dataset


def test_import_dataset_idempotent(fixture_ds):
    rep1 = import_dataset(fixture_ds)
    assert rep1.projects > 0 and rep1.releases > 0
    # Re-running import should yield exact same counts without duplicate primary keys
    rep2 = import_dataset(fixture_ds)
    assert rep2.projects == rep1.projects
    assert rep2.releases == rep1.releases
    assert rep2.requirements == rep1.requirements


def test_storage_counts_and_cutoff(fixture_ds):
    import_dataset(fixture_ds)
    conn = storage.connect(fixture_ds.db_path)
    try:
        counts = storage.counts(conn)
        assert counts["projects"] == 30  # jsonfast-ng excluded because release is after cutoff
        assert counts["reference_projects"] == 10
        assert counts["cves"] == 5  # CVE-2099-0006 excluded because after cutoff
        assert counts["cve_mappings_verified"] == 3
        assert counts["cve_mappings_unverified"] == 1

        # Check that post-cutoff release for httpkit (2.1.0) is excluded
        hk = storage.get_project(conn, "httpkit")
        assert hk is not None
        hk_rels = storage.releases_of(conn, hk["id"])
        versions = [r["version_raw"] for r in hk_rels]
        assert "2.1.0" not in versions
        assert "2.0.0" in versions
    finally:
        conn.close()


def test_graph_builder_and_invariants(fixture_ds):
    import_dataset(fixture_ds)
    conn = storage.connect(fixture_ds.db_path)
    try:
        g = build_graph(conn)
        stats = graph_stats(g, conn)
    finally:
        conn.close()

    assert g.number_of_nodes() > 0
    assert g.number_of_edges() > 0
    assert stats["project_dependency_cycles"] >= 1  # cliutils <-> yamlparse or numlib <-> testrunner

    # Invariant: HAS_RELEASE edges connect project -> release
    for u, v, d in g.edges(data=True):
        if d["type"] == "HAS_RELEASE":
            assert g.nodes[u]["type"] == "project"
            assert g.nodes[v]["type"] == "release"
        elif d["type"] == "DEPENDS_ON_REQUIREMENT":
            assert g.nodes[u]["type"] == "release"
            assert g.nodes[v]["type"] == "project"
            assert d.get("resolution") == "UNRESOLVED_RANGE"
        elif d["type"] == "AFFECTED_BY":
            assert g.nodes[u]["type"] == "project"
            assert g.nodes[v]["type"] == "cve"


def test_graph_features_computation(fixture_ds):
    import_dataset(fixture_ds)
    conn = storage.connect(fixture_ds.db_path)
    try:
        g = build_graph(conn)
    finally:
        conn.close()

    feats = project_features(g, "httpkit")
    assert feats["in_graph"] is True
    assert feats["n_graph_releases"] >= 1
    assert "dependents_in_snapshot" in feats

    all_feats = all_project_features(g)
    assert len(all_feats) == 30


def test_graph_export_json_and_neighbourhood(fixture_ds):
    import_dataset(fixture_ds)
    conn = storage.connect(fixture_ds.db_path)
    try:
        g = build_graph(conn)
    finally:
        conn.close()

    data = to_json_dict(g, meta={"test": True})
    assert "nodes" in data and "edges" in data and "legend" in data

    # Subgraph neighbourhood
    sub, truncated = neighbourhood(g, pid("httpkit"), depth=1)
    assert sub.number_of_nodes() > 1
    assert not truncated
