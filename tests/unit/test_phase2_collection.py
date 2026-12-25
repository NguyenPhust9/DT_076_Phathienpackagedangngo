"""Phase 2 tests: HTTP politeness, PyPI collector, NVD parser/validator, references, provenance."""

from __future__ import annotations

import json

import httpx
import pytest

from package_risk.collection.http import PoliteClient
from package_risk.collection.manifest import read_manifest
from package_risk.collection.nvd import NVDSchemaError, dedupe, load_nvd_dir, parse_page, validate_nvd_page
from package_risk.collection.pypi import collect_projects, select_versions
from package_risk.collection.references import generate_candidates, parse_simple_index, parse_top_pypi
from package_risk.fixtures import NVD_PAGES, PROJECTS, build_project_json
from package_risk.layout import project_json_path, release_json_path
from package_risk.settings import parse_utc


def make_client(handler, **kw):
    sleeps = []
    c = PoliteClient("test-agent/1.0", transport=httpx.MockTransport(handler), sleep=sleeps.append,
                     min_interval_s=0, backoff_base_s=0.5, max_retries=kw.pop("max_retries", 3), **kw)
    return c, sleeps


# ---------------- HTTP client ----------------
def test_user_agent_sent_and_200():
    seen = {}

    def h(req):
        seen["ua"] = req.headers["user-agent"]
        return httpx.Response(200, json={"ok": True})

    c, _ = make_client(h)
    r = c.get("https://pypi.org/pypi/x/json")
    assert r.ok and seen["ua"] == "test-agent/1.0"


def test_404_not_retried():
    calls = []

    def h(req):
        calls.append(1)
        return httpx.Response(404)

    c, sleeps = make_client(h)
    r = c.get("https://pypi.org/pypi/gone/json")
    assert r.status == 404 and not r.ok and len(calls) == 1 and c.stats.not_found == 1 and sleeps == []


def test_429_retry_after_then_success():
    seq = [httpx.Response(429, headers={"Retry-After": "7"}), httpx.Response(200, json={})]
    c, sleeps = make_client(lambda req: seq.pop(0))
    r = c.get("https://x.test/a")
    assert r.ok and r.attempts == 2 and sleeps == [7.0] and c.stats.rate_limited == 1


def test_500_exponential_backoff_then_give_up():
    c, sleeps = make_client(lambda req: httpx.Response(500), max_retries=3)
    r = c.get("https://x.test/a")
    assert not r.ok and r.status == 500 and sleeps == [0.5, 1.0, 2.0] and c.stats.failures == 1


def test_timeout_retried_and_reported():
    def h(req):
        raise httpx.ReadTimeout("slow", request=req)

    c, sleeps = make_client(h, max_retries=2)
    r = c.get("https://x.test/a")
    assert r.status is None and "ReadTimeout" in r.error and len(sleeps) == 2


def test_secret_header_not_logged(caplog):
    c, _ = make_client(lambda req: httpx.Response(503), max_retries=0)
    c.get("https://x.test/a", headers={"apiKey": "TOPSECRET-123"})
    assert "TOPSECRET-123" not in caplog.text


def test_empty_user_agent_rejected():
    with pytest.raises(ValueError):
        PoliteClient("")


# ---------------- PyPI collector ----------------
def _pypi_handler(projects):
    by_name = {p["name"].lower().replace("_", "-"): p for p in projects}

    def h(req):
        parts = req.url.path.strip("/").split("/")  # pypi/<name>/json | pypi/<name>/<ver>/json
        proj = by_name.get(parts[1])
        if proj is None:
            return httpx.Response(404)
        if len(parts) == 3:
            return httpx.Response(200, json=build_project_json(proj))
        return httpx.Response(200, json={"info": {"version": parts[2]}, "urls": []})

    return h


def test_collect_projects_stores_raw_and_manifest(tmp_path):
    c, _ = make_client(_pypi_handler(PROJECTS))
    manifest = tmp_path / "manifest.jsonl"
    rep = collect_projects(["httpkit", "Data_Frames", "numlib-legacy", "bad name!"], tmp_path / "raw",
                           manifest, c, max_versions=2, cutoff=parse_utc("2026-01-01T00:00:00Z"))
    assert rep.fetched == 2 and rep.not_found == ["numlib-legacy"] and len(rep.errors) == 1
    assert project_json_path(tmp_path / "raw", "httpkit").is_file()
    # cutoff excludes httpkit 2.1.0 (2026-03-01); latest two before cutoff are 2.0.0 and 1.9.0
    assert release_json_path(tmp_path / "raw", "httpkit", "2.0.0").is_file()
    assert not release_json_path(tmp_path / "raw", "httpkit", "2.1.0").exists()
    entries = read_manifest(manifest)
    assert any(e["status"] == 404 and e["local_path"] is None for e in entries)
    assert all(e["sha256"] for e in entries if e["status"] == 200)
    # second run uses cache: no new project fetch
    rep2 = collect_projects(["httpkit"], tmp_path / "raw", manifest, c, max_versions=2,
                            cutoff=parse_utc("2026-01-01T00:00:00Z"))
    assert rep2.cached == 1 and rep2.fetched == 0


def test_select_versions_handles_invalid_and_cutoff():
    proj = next(p for p in PROJECTS if p["name"] == "cliutils")
    data = build_project_json(proj)
    assert select_versions(data, 10, parse_utc("2018-01-01T00:00:00Z")) == ["0.9.legacy"]
    assert select_versions(data, 2) == ["1.2.0", "1.1.0"]
    assert select_versions({"releases": {"1.0": []}}, 3) == []  # no files -> skipped


# ---------------- NVD ----------------
def test_nvd_parse_valid_and_null_cvss():
    recs = parse_page(NVD_PAGES["cves_page_0"], "p0")
    by = {r.cve_id: r for r in recs}
    assert by["CVE-2099-0001"].cvss_score == 7.5 and by["CVE-2099-0001"].cvss_version == "3.1"
    assert by["CVE-2099-0002"].cvss_score is None  # NULL, not 0
    assert by["CVE-2099-0002"].cvss_missing_reason


def test_nvd_dedupe_latest_last_modified(fixture_ds):
    recs, decisions, errors = load_nvd_dir(fixture_ds.raw_dir)
    by = {r.cve_id: r for r in recs}
    assert errors == [] and len(by) == len(recs)
    assert by["CVE-2099-0003"].cvss_score == 6.5  # updated record wins
    assert any(d["cve_id"] == "CVE-2099-0003" for d in decisions)


def test_dedupe_keeps_newer_even_if_seen_first():
    a = parse_page(NVD_PAGES["cves_update_1"], "new")
    b = parse_page(NVD_PAGES["cves_page_0"], "old")
    out, _ = dedupe(a + b)
    assert {r.cve_id: r for r in out}["CVE-2099-0003"].raw_ref.startswith("new")


@pytest.mark.parametrize("doc", [
    [], {"format": "OTHER", "version": "2.0", "vulnerabilities": []},
    {"format": "NVD_CVE", "version": "1.1", "vulnerabilities": []},
    {"format": "NVD_CVE", "version": "2.0", "vulnerabilities": {}},
    {"format": "NVD_CVE", "version": "2.0", "vulnerabilities": [{"cve": {"id": "BAD-1"}}]},
    {"format": "NVD_CVE", "version": "2.0", "vulnerabilities": [{"cve": {"id": "CVE-2020-1234"}}]},
    {"format": "NVD_CVE", "version": "2.0", "vulnerabilities": [{"nocve": 1}]},
])
def test_nvd_malformed_rejected(doc):
    with pytest.raises(NVDSchemaError):
        validate_nvd_page(doc)


def test_nvd_malformed_file_reported_not_crashing(fixture_ds):
    bad = fixture_ds.raw_dir / "nvd" / "zz_bad.json"
    bad.write_text(json.dumps({"format": "NVD_CVE", "version": "3.0", "vulnerabilities": []}))
    (fixture_ds.raw_dir / "nvd" / "zz_garbage.json").write_text("{not json")
    recs, _, errors = load_nvd_dir(fixture_ds.raw_dir)
    assert len(errors) == 2 and recs


# ---------------- references / candidates ----------------
def test_parse_top_pypi_orders_and_normalizes():
    doc = {"rows": [{"project": "B_Pkg", "download_count": 5}, {"project": "a.pkg", "download_count": 9},
                    {"project": "b-pkg", "download_count": 1}, {"project": "bad name", "download_count": 99}]}
    assert parse_top_pypi(doc, 5) == ["a-pkg", "b-pkg"]
    with pytest.raises(ValueError):
        parse_top_pypi({}, 5)


def test_simple_index_and_candidates():
    names = parse_simple_index({"projects": [{"name": n} for n in
                                             ["HttpKit", "htpkit", "httpklt", "geodata", "numlib", "nunlib", "ab"]]})
    cands, total = generate_candidates(names, ["httpkit", "numlib"], min_similarity=0.8, max_candidates=None)
    got = {c.name: c.reference for c in cands}
    assert got == {"htpkit": "httpkit", "httpklt": "httpkit", "nunlib": "numlib"} and total == 3
    sample, total2 = generate_candidates(names, ["httpkit", "numlib"], max_candidates=2, seed=42)
    sample_again, _ = generate_candidates(names, ["httpkit", "numlib"], max_candidates=2, seed=42)
    assert len(sample) == 2 and total2 == 3 and sample == sample_again

