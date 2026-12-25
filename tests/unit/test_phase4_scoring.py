"""Phase 4 tests: scoring modules (Baseline A, Variant B metadata, Variant C graph, Combined D)."""

from __future__ import annotations

from package_risk import storage
from package_risk.graph.builder import build_graph
from package_risk.processing.importer import import_dataset, read_name_list
from package_risk.scoring import baseline, combined, metadata


def test_baseline_typo_score_exact_match():
    res = baseline.typo_score("httpkit", ["httpkit", "numlib"])
    assert res["is_reference"] is True
    assert res["typo_score"] == 0.0
    assert not res["is_candidate"]


def test_baseline_typo_score_candidate():
    res = baseline.typo_score("htpkit", ["httpkit", "numlib"], gate=0.7)
    assert res["is_reference"] is False
    assert res["typo_score"] > 0.8
    assert res["is_candidate"] is True
    assert res["reference"] == "httpkit"


def test_metadata_weighted_score_with_unknown():
    # When some indicators are unknown, they must be excluded from denominator and reported
    ind = {
        "recent_first_release": True,
        "single_release": False,
        "low_author_completeness": None,  # UNKNOWN
        "no_source_url": False,
    }
    weights = {
        "recent_first_release": 1.0,
        "single_release": 1.0,
        "low_author_completeness": 1.0,
        "no_source_url": 1.0,
    }
    res = metadata.weighted_score(ind, weights)
    # known are 3 items, sum weights = 3.0, sum(w * x) = 1.0 -> score = 1/3 = 0.333333
    assert abs(res["score"] - 1.0 / 3.0) < 1e-4
    assert res["indicators"]["low_author_completeness"] == "UNKNOWN"
    assert abs(res["unknown_weight_fraction"] - 0.25) < 1e-4


def test_combined_scoring_preserves_three_separate_outputs(fixture_ds, cfg):
    import_dataset(fixture_ds)
    conn = storage.connect(fixture_ds.db_path)
    try:
        g = build_graph(conn)
        refs = read_name_list(fixture_ds.references)
        scores = combined.score_dataset(conn, g, refs, cfg, fixture_ds.data_cutoff, persist=True)
    finally:
        conn.close()

    assert len(scores) == 30
    by_name = {s["project"]: s for s in scores}

    # Reference project: typo_score = 0, suspicion = 0, triage priority = f(cve)
    hk = by_name["httpkit"]
    # httpkit has verified CVE-2099-0001 (<2.0.0), but latest release 2.0.0 has patched it
    assert hk["known_vulnerability_status"] == "VERIFIED_NOT_AFFECTED_LATEST"
    assert hk["known_vulnerability_exposure"] is None
    assert len(hk["vulnerability"]["cves"]) == 1
    assert hk["vulnerability"]["cves"][0]["cve_id"] == "CVE-2099-0001"
    assert hk["vulnerability"]["cves"][0]["latest_affected"] == "NOT_AFFECTED_LATEST"

    # cryptobox has verified CVE-2099-0003 (<4.1.0), and latest release 4.1.0 is also patched
    cb = by_name["cryptobox"]
    assert cb["known_vulnerability_status"] == "VERIFIED_NOT_AFFECTED_LATEST"
    assert cb["known_vulnerability_exposure"] is None
    assert len(cb["vulnerability"]["cves"]) == 1
    assert cb["vulnerability"]["cves"][0]["cve_id"] == "CVE-2099-0003"

    # Candidate project: htpkit (copies reference repo & summary)
    cand = by_name["htpkit"]
    assert cand["is_reference"] is False
    assert cand["typo_score"] > 0.8
    assert cand["scores"]["A"] > 0.8
    assert cand["scores"]["C"] > 0.5  # suspicion variant C
    # htpkit has NO CVE -> exposure is None (not 0.0)
    assert cand["known_vulnerability_exposure"] is None
    assert cand["known_vulnerability_status"] == "NO_VERIFIED_MAPPING"

    # Explanations must be detailed
    assert "disclaimer" in cand["explanation"]
    assert "formulas" in cand["explanation"]
    assert "inputs" in cand["explanation"]


def test_score_persistence_in_db(fixture_ds, cfg):
    import_dataset(fixture_ds)
    conn = storage.connect(fixture_ds.db_path)
    try:
        g = build_graph(conn)
        refs = read_name_list(fixture_ds.references)
        combined.score_dataset(conn, g, refs, cfg, fixture_ds.data_cutoff, persist=True)

        rows = conn.execute("SELECT COUNT(*) FROM risk_scores").fetchone()[0]
        assert rows > 0
    finally:
        conn.close()
