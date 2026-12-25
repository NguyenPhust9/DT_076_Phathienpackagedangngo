"""Tests for the user-provided NVD feed loader and matching rules."""

import json
from pathlib import Path

import pytest

from package_risk import storage
from package_risk.collection.nvd_feed import (
    calculate_sha256,
    filter_python_cves,
    load_nvd_feed,
    store_candidate_mapping,
    verify_feed_file,
)
from package_risk.processing.importer import import_dataset


def test_calculate_sha256_synthetic(tmp_path: Path):
    test_file = tmp_path / "sample.txt"
    test_file.write_text("hello nvd feed", encoding="utf-8")
    h = calculate_sha256(test_file)
    assert len(h) == 64
    assert h.isupper()


def test_verify_feed_file_mismatch(tmp_path: Path):
    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="SHA256 mismatch"):
        verify_feed_file(bad_file, expected_sha256="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")


def test_load_nvd_feed_mock(tmp_path: Path):
    doc = {
        "format": "NVD_CVE",
        "version": "2.0",
        "timestamp": "2026-10-13T08:00:00.000",
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2026-9999",
                    "published": "2026-05-01T12:00:00.000",
                    "lastModified": "2026-06-01T12:00:00.000",
                    "vulnStatus": "Modified",
                    "descriptions": [{"lang": "en", "value": "A vulnerability in PyPI package demo-secure"}],
                    "metrics": {
                        "cvssMetricV31": [
                            {"type": "Primary", "cvssData": {"version": "3.1", "baseScore": 7.5}}
                        ]
                    },
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "cpeMatch": [
                                        {"criteria": "cpe:2.3:a:python:demo-secure:1.0:*:*:*:*:*:*:*"}
                                    ]
                                }
                            ]
                        }
                    ],
                    "references": [{"url": "https://pypi.org/project/demo-secure"}],
                }
            }
        ],
    }
    mock_file = tmp_path / "mock_nvd.json"
    mock_file.write_text(json.dumps(doc), encoding="utf-8")

    records, stats = load_nvd_feed(mock_file, expected_sha256=None)
    assert stats.total_cves == 1
    assert stats.count_with_cvss == 1
    assert stats.count_with_cpe == 1
    assert stats.count_python_cpe == 1
    assert records[0].cve_id == "CVE-2026-9999"
    assert records[0].cvss_score == 7.5


def test_filter_python_cves_rules(tmp_path: Path):
    doc = {
        "format": "NVD_CVE",
        "version": "2.0",
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2026-0001",
                    "descriptions": [{"lang": "en", "value": "Flaw in cpe match"}],
                    "configurations": [
                        {"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:a:python:urllib3:*:*:*:*:*:*:*:*"}]}]}
                    ],
                }
            },
            {
                "cve": {
                    "id": "CVE-2026-0002",
                    "descriptions": [{"lang": "en", "value": "Vulnerability in PyPI package requests allows bypass"}],
                    "references": [{"url": "https://pypi.org/project/requests"}],
                }
            },
            {
                "cve": {
                    "id": "CVE-2026-0003",
                    "descriptions": [{"lang": "en", "value": "Attacker sends multiple requests to Apache web server"}],
                    "references": [{"url": "https://httpd.apache.org"}],
                }
            },
        ],
    }
    mock_file = tmp_path / "mock.json"
    mock_file.write_text(json.dumps(doc), encoding="utf-8")

    records, _ = load_nvd_feed(mock_file, expected_sha256=None)
    results = filter_python_cves(records, known_packages={"urllib3", "requests"})

    assert results["confident_count"] == 2
    assert results["uncertain_count"] == 1
    uncertain_ids = [u["cve_id"] for u in results["uncertain"]]
    assert "CVE-2026-0003" in uncertain_ids



def test_feed_match_is_never_verified_and_keeps_human_review(fixture_ds):
    import_dataset(fixture_ds)
    conn = storage.connect(fixture_ds.db_path)
    try:
        pid = storage.get_project(conn, "webframe")["id"]
        human = conn.execute("SELECT * FROM cve_mappings WHERE verified=1").fetchone()
        new_cve = conn.execute("SELECT cve_id FROM cves WHERE cve_id NOT IN "
                               "(SELECT cve_id FROM cve_mappings WHERE project_name='webframe')").fetchone()[0]
        store_candidate_mapping(conn, new_cve, "webframe", pid)
        store_candidate_mapping(conn, human["cve_id"], human["project_name"], human["project_id"])
        row = conn.execute("SELECT * FROM cve_mappings WHERE cve_id=? AND project_name='webframe'",
                           (new_cve,)).fetchone()
        assert (row["verified"], row["reviewer"], row["affected_specifier"]) == (0, "", None)
        assert dict(conn.execute("SELECT * FROM cve_mappings WHERE id=?", (human["id"],)).fetchone()) == dict(human)
    finally:
        conn.close()
