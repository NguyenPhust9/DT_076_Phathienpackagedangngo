"""Phase 1 tests: configuration, fixture determinism and provenance hashes."""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

from package_risk.collection.manifest import read_manifest, sha256_bytes, verify_manifest
from package_risk.fixtures import PROJECTS, write_fixture
from package_risk.layout import project_json_path, release_json_path, safe_component
from package_risk.settings import get_dataset, parse_utc, redact


def test_config_has_both_datasets(cfg):
    assert {"fixture", "real"} <= set(cfg["datasets"])
    assert cfg["evaluation"]["seeds"] == [42, 123, 2026]


def test_dataset_paths_resolve_under_root(cfg, tmp_path):
    ds = get_dataset(cfg, "fixture", root=tmp_path)
    assert ds.raw_dir == (tmp_path / "data" / "fixtures").resolve()
    assert ds.is_demo
    assert ds.data_cutoff == datetime(2026, 1, 1, tzinfo=UTC)


@pytest.mark.parametrize("bad", ["../etc", "Fixture", "", "a/b", "x" * 40])
def test_invalid_dataset_names_rejected(cfg, bad):
    with pytest.raises(ValueError):
        get_dataset(cfg, bad)


def test_parse_utc_variants():
    assert parse_utc("2023-01-10T10:00:00.000") == datetime(2023, 1, 10, 10, tzinfo=UTC)
    assert parse_utc("2023-01-10T10:00:00Z") == datetime(2023, 1, 10, 10, tzinfo=UTC)
    assert parse_utc(None) is None and parse_utc("") is None


def test_fixture_is_deterministic(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    write_fixture(a / "data" / "fixtures", root=a)
    write_fixture(b / "data" / "fixtures", root=b)
    ha = {e["local_path"]: e["sha256"] for e in read_manifest(a / "data" / "fixtures" / "manifest.jsonl")}
    hb = {e["local_path"]: e["sha256"] for e in read_manifest(b / "data" / "fixtures" / "manifest.jsonl")}
    assert ha == hb and len(ha) > 50


def test_fixture_manifest_hashes_verify(fixture_ds):
    assert verify_manifest(fixture_ds.manifest, root=fixture_ds.raw_dir.parent.parent) == []
    entries = read_manifest(fixture_ds.manifest)
    assert all(e["usage_note"].startswith("DEMO DATA") for e in entries)
    assert any(e["status"] == 404 for e in entries)  # deleted/renamed package recorded


def test_fixture_files_follow_layout(fixture_ds):
    for proj in PROJECTS:
        p = project_json_path(fixture_ds.raw_dir, proj["name"])
        data = json.loads(p.read_text(encoding="utf-8"))
        assert data["info"]["name"] == proj["name"]
        for rel in proj["releases"]:
            assert release_json_path(fixture_ds.raw_dir, proj["name"], rel[0]).is_file()


def test_tampering_detected(fixture_ds):
    p = project_json_path(fixture_ds.raw_dir, "httpkit")
    p.write_bytes(p.read_bytes() + b" ")
    problems = verify_manifest(fixture_ds.manifest, root=fixture_ds.raw_dir.parent.parent)
    assert any("sha256 mismatch" in x for x in problems)


@pytest.mark.parametrize("bad", ["..", ".", ""])
def test_safe_component_rejects_traversal(bad):
    with pytest.raises(ValueError):
        safe_component(bad)


def test_safe_component_strips_separators():
    assert "/" not in safe_component("a/../b") and "\\" not in safe_component("a\\b")


def test_sha256_known_value():
    assert sha256_bytes(b"abc").startswith("ba7816bf")


def test_redact_hides_secret(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "supersecretvalue123")
    assert "supersecretvalue123" not in redact("key=supersecretvalue123")

