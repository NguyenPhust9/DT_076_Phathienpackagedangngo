"""Loader and validator for user-provided NVD CVE JSON 2.0 data feeds.

Complies with research rules:
* Verifies SHA256 before loading.
* Preserves missing CVSS as NULL with cvss_missing_reason (never 0).
* Dissects configurations / CPE and descriptions.
* Categorizes Python/PyPI matches into Confident (CPE/explicit context) vs Uncertain (ambiguous bare words).
* Never invents labels or mappings.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from package_risk.collection.nvd import _pick_cvss
from package_risk.settings import parse_utc, utc_now_iso

log = logging.getLogger(__name__)

EXPECTED_FEED_SHA256 = "58D28CCEFC71DCF1D917828C9E4F53B4CDA149003901262FD42012D69639263E"

EXPLICIT_PY_RE = re.compile(
    r"\b(pypi|python package|pip package|python library|python module|pip install)\b",
    re.IGNORECASE,
)


@dataclass
class NvdFeedCve:
    cve_id: str
    published: datetime | None
    published_str: str | None
    modified: datetime | None
    modified_str: str | None
    vuln_status: str | None
    cvss_version: str | None
    cvss_score: float | None
    cvss_missing_reason: str | None
    description: str
    references: list[str] = field(default_factory=list)
    cpes: list[str] = field(default_factory=list)


@dataclass
class NvdFeedStats:
    total_cves: int
    published_min: str | None
    published_max: str | None
    modified_min: str | None
    modified_max: str | None
    count_with_cvss: int
    count_with_cpe: int
    count_python_cpe: int
    count_python_desc_explicit: int
    sha256: str
    file_size_bytes: int


def calculate_sha256(path: Path) -> str:
    """Calculate SHA256 hash in 64KB blocks."""
    hasher = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest().upper()


def verify_feed_file(path: Path, expected_sha256: str = EXPECTED_FEED_SHA256) -> str:
    """Verify that the NVD feed exists and matches expected SHA256. Raises ValueError if mismatch."""
    if not path.is_file():
        raise FileNotFoundError(f"NVD feed file not found at: {path}")
    actual_sha256 = calculate_sha256(path)
    if actual_sha256.upper() != expected_sha256.upper():
        raise ValueError(
            f"SHA256 mismatch for {path}!\n"
            f"Expected: {expected_sha256.upper()}\n"
            f"Actual:   {actual_sha256.upper()}"
        )
    return actual_sha256


def load_nvd_feed(
    path: Path,
    expected_sha256: str | None = EXPECTED_FEED_SHA256,
) -> tuple[list[NvdFeedCve], NvdFeedStats]:
    """Parse NVD JSON 2.0 feed and extract structured CVE records and statistics."""
    actual_hash = ""
    if expected_sha256:
        actual_hash = verify_feed_file(path, expected_sha256)
    else:
        actual_hash = calculate_sha256(path)

    file_size = path.stat().st_size

    with open(path, encoding="utf-8") as f:
        doc = json.load(f)

    if doc.get("format") != "NVD_CVE":
        raise ValueError(f"Unexpected NVD format: {doc.get('format')!r}")
    if not str(doc.get("version", "")).startswith("2."):
        raise ValueError(f"Unsupported NVD version: {doc.get('version')!r}")

    vulns = doc.get("vulnerabilities", [])
    records: list[NvdFeedCve] = []

    count_cvss = 0
    count_cpe = 0
    count_py_cpe = 0
    count_py_desc = 0
    pub_min, pub_max = None, None
    mod_min, mod_max = None, None

    for item in vulns:
        cve = item.get("cve", {})
        cid = cve.get("id", "")
        pub_str = cve.get("published")
        mod_str = cve.get("lastModified")

        if pub_str:
            pub_min = min(pub_min or pub_str, pub_str)
            pub_max = max(pub_max or pub_str, pub_str)
        if mod_str:
            mod_min = min(mod_min or mod_str, mod_str)
            mod_max = max(mod_max or mod_str, mod_str)

        # CVSS metrics
        metrics = cve.get("metrics", {})
        has_any_metric = any(
            metrics.get(k) for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")
        )
        if has_any_metric:
            count_cvss += 1
        cvss_ver, score, missing_reason = _pick_cvss(metrics)

        # Configurations / CPE
        cpe_list: list[str] = []
        for cfg in cve.get("configurations", []):
            for node in cfg.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    crit = match.get("criteria", "")
                    if crit:
                        cpe_list.append(crit)

        if cpe_list:
            count_cpe += 1
            if any("python" in c.lower() or "pypi" in c.lower() for c in cpe_list):
                count_py_cpe += 1

        # Description (English)
        desc = next((d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
        if EXPLICIT_PY_RE.search(desc):
            count_py_desc += 1

        refs = [r.get("url", "") for r in cve.get("references", []) if isinstance(r, dict) and r.get("url")]

        records.append(
            NvdFeedCve(
                cve_id=cid,
                published=parse_utc(pub_str),
                published_str=pub_str,
                modified=parse_utc(mod_str),
                modified_str=mod_str,
                vuln_status=cve.get("vulnStatus"),
                cvss_version=cvss_ver,
                cvss_score=score,
                cvss_missing_reason=missing_reason,
                description=desc,
                references=refs,
                cpes=cpe_list,
            )
        )

    stats = NvdFeedStats(
        total_cves=len(records),
        published_min=pub_min,
        published_max=pub_max,
        modified_min=mod_min,
        modified_max=mod_max,
        count_with_cvss=count_cvss,
        count_with_cpe=count_cpe,
        count_python_cpe=count_py_cpe,
        count_python_desc_explicit=count_py_desc,
        sha256=actual_hash,
        file_size_bytes=file_size,
    )

    return records, stats


def store_candidate_mapping(conn: sqlite3.Connection, cve_id: str, project: str, project_id: int) -> None:
    """Store an automatic feed match as an UNVERIFIED candidate (DECISIONS D-005).

    CPE / keyword matching cannot prove that a CVE concerns the PyPI project (e.g. the Ruby
    ``jmespath``), so reviewer and version range stay empty. Human-verified rows are never touched.
    """
    conn.execute(
        """INSERT INTO cve_mappings (cve_id, project_name, project_id, affected_specifier, evidence_source,
             evidence_url, reviewer, verified, confidence, recorded_at)
           VALUES (?, ?, ?, NULL, 'candidate_nvd_feed_match', ?, '', 0, 'candidate', ?)
           ON CONFLICT(cve_id, project_name) DO NOTHING""",
        (cve_id, project, project_id, f"https://nvd.nist.gov/vuln/detail/{cve_id}", utc_now_iso()),
    )


def filter_python_cves(
    records: list[NvdFeedCve],
    known_packages: set[str] | None = None,
) -> dict[str, Any]:
    """Filter CVEs relating to Python/PyPI packages with explicit rules.

    Categorization:
    * confident:
        - CPE specifies vendor 'python'/'pypi', or product 'python*'
        - OR CPE product matches known PyPI package from ecosystem
        - OR description explicitly specifies Python/PyPI context AND matches known package name
        - OR reference points to pypi.org
    * uncertain:
        - Bare word match in description for a known package name, but WITHOUT
          any Python ecosystem keyword in description or CPE.
          (e.g. 'requests' referring to HTTP requests, 'pillow' referring to furniture, etc.)
    """
    known_pkgs = {p.lower() for p in (known_packages or set())}
    # Package names 4+ characters for description matching to prevent noise
    regex_pkgs = {p for p in known_pkgs if len(p) >= 4}
    combined_re = None
    if regex_pkgs:
        sorted_pkgs = sorted(regex_pkgs, key=len, reverse=True)
        combined_re = re.compile(
            r"\b(" + "|".join(re.escape(p) for p in sorted_pkgs) + r")\b",
            re.IGNORECASE,
        )

    confident: list[dict[str, Any]] = []
    uncertain: list[dict[str, Any]] = []

    for rec in records:
        # 1. Check CPE
        cpe_matches = []
        for crit in rec.cpes:
            parts = crit.split(":")
            if len(parts) >= 5 and parts[2].lower() == "a":
                vendor = parts[3].lower()
                prod = parts[4].lower()
                if vendor in ("python", "pypi"):
                    cpe_matches.append({"rule": "cpe_vendor_python", "product": prod, "criteria": crit})
                elif prod == "python" or prod.startswith("python-") or prod.endswith("-python"):
                    cpe_matches.append({"rule": "cpe_product_python", "product": prod, "criteria": crit})
                elif prod in known_pkgs:
                    cpe_matches.append({"rule": "cpe_product_known_package", "product": prod, "criteria": crit})

        if cpe_matches:
            confident.append({
                "cve_id": rec.cve_id,
                "confidence": "high",
                "evidence_type": "cpe",
                "matches": cpe_matches,
                "cvss_score": rec.cvss_score,
                "published": rec.published_str,
                "description_preview": rec.description[:160],
            })
            continue

        # 2. Check Description & References
        if not combined_re:
            continue

        matched_words = set(m.group(0).lower() for m in combined_re.finditer(rec.description))
        if not matched_words:
            continue

        has_py_context = bool(EXPLICIT_PY_RE.search(rec.description))
        has_pypi_url = any("pypi.org" in u.lower() for u in rec.references)

        if has_py_context or has_pypi_url:
            confident.append({
                "cve_id": rec.cve_id,
                "confidence": "medium",
                "evidence_type": "description_explicit_python",
                "matches": [{"rule": "explicit_py_keyword", "packages": sorted(matched_words)}],
                "cvss_score": rec.cvss_score,
                "published": rec.published_str,
                "description_preview": rec.description[:160],
            })
        else:
            uncertain.append({
                "cve_id": rec.cve_id,
                "confidence": "uncertain",
                "evidence_type": "bare_word_ambiguous",
                "matches": [{"rule": "bare_word_no_context", "packages": sorted(matched_words)}],
                "cvss_score": rec.cvss_score,
                "published": rec.published_str,
                "description_preview": rec.description[:160],
                "caveat": "Mentions package name word without Python context. Likely non-Python or general English homonym.",
            })

    return {
        "confident_count": len(confident),
        "uncertain_count": len(uncertain),
        "confident": confident,
        "uncertain": uncertain,
    }

