"""Unit tests: PEP 503 names, similarity/edit types, requirement parsing, CVE mapping rules."""

from __future__ import annotations

import pytest

from package_risk.processing.cve_mapping import (
    candidate_mappings,
    load_mappings,
    release_affected,
    repo_key,
    verified_mappings,
)
from package_risk.processing.dependencies import (
    RequirementParseError,
    parse_requirement,
    parse_requirement_strict,
)
from package_risk.processing.names import (
    InvalidProjectName,
    best_reference,
    canonical,
    classify_edit,
    similarity,
)
from package_risk.settings import parse_utc


@pytest.mark.parametrize("variant", ["Foo.Bar", "foo_bar", "FOO-BAR", "foo__bar", "Foo-_.Bar"])
def test_pep503_equivalence(variant):
    assert canonical(variant) == "foo-bar"


@pytest.mark.parametrize("bad", ["", " ", "-foo", "foo-", "foo bar", "../x", "a/b", None, "x" * 201])
def test_invalid_names_rejected(bad):
    with pytest.raises(InvalidProjectName):
        canonical(bad)


def test_exact_match_is_not_typo():
    m = best_reference("HttpKit", ["httpkit", "numlib"])
    assert m.is_reference and m.edit_types == ["exact"]
    assert classify_edit("Http_Kit", "http-kit") == ["exact"]


@pytest.mark.parametrize("cand,ref,expected", [
    ("jsonfsat", "jsonfast", "transposition"),
    ("testrunnner", "testrunner", "insertion"),
    ("htpkit", "httpkit", "deletion"),
    ("nunlib", "numlib", "substitution"),
    ("httpklt", "httpkit", "homoglyph"),
    ("webfrarne", "webframe", "homoglyph"),
    ("yaml-parse", "yamlparse", "separator_variation"),
    ("dataframes-plus", "dataframes", "affix_extension"),
    ("pyhttpkit", "httpkit", "affix_extension"),
    ("imageproc2", "imageproc", "affix_extension"),
])
def test_edit_classification(cand, ref, expected):
    assert expected in classify_edit(cand, ref)


def test_similarity_bounds():
    assert similarity("httpkit", "HTTPKIT") == 1.0
    assert 0.8 < similarity("htpkit", "httpkit") < 1.0
    assert similarity("abc", "xyz") == 0.0


def test_requirement_specifier_extras_marker():
    r = parse_requirement_strict('yamlparse[speedups,cli]>=2.0,<3; python_version >= "3.8"')
    assert r.name_normalized == "yamlparse" and r.extras == ["cli", "speedups"]
    assert r.specifier in (">=2.0,<3", "<3,>=2.0") and r.marker == 'python_version >= "3.8"'
    assert not r.is_optional
    opt = parse_requirement_strict("socksproxy>=1.0; extra == 'socks'")
    assert opt.is_optional and opt.name_normalized == "socksproxy"


@pytest.mark.parametrize("bad", ["bad requirement !!", "", "pkg>=", "pkg; python_version >>> '3'"])
def test_invalid_requirement_controlled(bad):
    with pytest.raises(RequirementParseError):
        parse_requirement_strict(bad)
    r = parse_requirement(bad)
    assert not r.parsed_ok and r.error


def test_repo_key_normalization():
    assert repo_key("https://GitHub.com/Psf/Requests.git/") == "github.com/psf/requests"
    assert repo_key("https://github.com/psf/requests/issues/1") == "github.com/psf/requests"
    assert repo_key("https://docs.python.org/3/library") is None
    assert repo_key("not a url") is None and repo_key(None) is None


def test_mapping_downgrade_and_cutoff(fixture_ds, tmp_path):
    maps, errors = load_mappings(fixture_ds.cve_mappings)
    by = {m.cve_id: m for m in maps}
    assert not by["CVE-2099-0004"].verified  # name mention only
    ver = verified_mappings(maps, fixture_ds.data_cutoff)
    assert {m.cve_id for m in ver} == {"CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"}  # 0006 after cutoff
    bad = tmp_path / "m.csv"
    bad.write_text("cve_id,project,affected_specifier,evidence_source,evidence_url,reviewer,verified,confidence,"
                   "recorded_at\nCVE-2020-0001,requests,>>1,exact_name_join,,, true,high,2024-01-01\n")
    maps2, errs2 = load_mappings(bad)
    assert not maps2[0].verified and maps2[0].affected_specifier is None and len(errs2) == 2


def test_missing_mapping_file_is_not_safe(tmp_path):
    maps, errors = load_mappings(tmp_path / "none.csv")
    assert maps == [] and errors  # reported, never interpreted as "safe"


def test_release_affected_unknown_states():
    assert release_affected("1.9.0", "<2.0.0") is True
    assert release_affected("2.0.0", "<2.0.0") is False
    assert release_affected("0.9.legacy", "<2.0.0") is None
    assert release_affected("1.0", None) is None


def test_candidate_mappings_never_verified():
    from package_risk.collection.nvd import parse_page
    from package_risk.fixtures import NVD_PAGES
    cves = parse_page(NVD_PAGES["cves_page_0"])
    rows = candidate_mappings(cves, {"httpkit": {"git.example.org/httpkit-team/httpkit"}})
    assert [r["cve_id"] for r in rows] == ["CVE-2099-0001"]
    assert all(r["verified"] == "false" and r["confidence"] == "candidate" for r in rows)
    assert parse_utc(rows[0]["recorded_at"] or None) is None

