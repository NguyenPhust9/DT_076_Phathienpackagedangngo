"""CVE -> PyPI project mapping with explicit verification (IMPLEMENTATION_PLAN §IV.B).

* Only mappings with ``verified=true`` AND reviewer AND evidence_url AND recorded_at are *verified*.
* Automatic matching never produces verified mappings: repository-URL matches between NVD references
  and PyPI ``project_urls`` are emitted as ``candidate`` rows for human review.
* No naive join by exact name. Missing mapping means UNKNOWN, never SAFE.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from package_risk.processing.names import InvalidProjectName, canonical
from package_risk.settings import parse_utc

CODE_HOSTS = {"github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "git.example.org"}
WEAK_EVIDENCE = {"", "name_mention_only", "exact_name_join", "candidate_repo_url_match",
                 "candidate_nvd_feed_match"}
MAPPING_FIELDS = ["cve_id", "project", "affected_specifier", "evidence_source", "evidence_url", "reviewer",
                  "verified", "confidence", "recorded_at"]


@dataclass
class CveMapping:
    cve_id: str
    project: str
    affected_specifier: str | None
    evidence_source: str
    evidence_url: str
    reviewer: str
    verified: bool
    confidence: str
    recorded_at: datetime | None
    note: str = ""


def _truthy(v: str) -> bool:
    return str(v).strip().lower() in {"true", "1", "yes", "y"}


def load_mappings(path: Path) -> tuple[list[CveMapping], list[str]]:
    """Load a mapping CSV. Rows claiming verified without sufficient evidence are DOWNGRADED."""
    out, errors = [], []
    if not Path(path).is_file():
        return out, [f"mapping file not found: {path}"]
    with open(path, encoding="utf-8", newline="") as fh:
        for i, row in enumerate(csv.DictReader(fh), start=2):
            try:
                project = canonical(row.get("project", ""))
            except InvalidProjectName as exc:
                errors.append(f"line {i}: {exc}")
                continue
            spec = (row.get("affected_specifier") or "").strip() or None
            note = ""
            if spec is not None:
                try:
                    SpecifierSet(spec)
                except InvalidSpecifier:
                    errors.append(f"line {i}: invalid specifier {spec!r} -> version range UNKNOWN")
                    note, spec = "invalid specifier; range UNKNOWN", None
            m = CveMapping(
                cve_id=(row.get("cve_id") or "").strip(),
                project=project,
                affected_specifier=spec,
                evidence_source=(row.get("evidence_source") or "").strip(),
                evidence_url=(row.get("evidence_url") or "").strip(),
                reviewer=(row.get("reviewer") or "").strip(),
                verified=_truthy(row.get("verified", "")),
                confidence=(row.get("confidence") or "unknown").strip(),
                recorded_at=parse_utc(row.get("recorded_at") or None),
                note=note,
            )
            if m.verified and (not m.reviewer or not m.evidence_url or m.recorded_at is None
                               or m.evidence_source in WEAK_EVIDENCE):
                errors.append(f"line {i}: {m.cve_id}->{project} marked verified without reviewer/evidence; "
                              "downgraded to unverified")
                m.verified = False
            out.append(m)
    return out, errors


def verified_mappings(mappings: list[CveMapping], cutoff: datetime | None) -> list[CveMapping]:
    return [m for m in mappings if m.verified and m.recorded_at is not None
            and (cutoff is None or m.recorded_at <= cutoff)]


def release_affected(version: str, specifier: str | None) -> bool | None:
    """True/False if decidable; None (UNKNOWN) if range or version cannot be evaluated."""
    if specifier is None:
        return None
    try:
        return Version(version) in SpecifierSet(specifier)
    except (InvalidVersion, InvalidSpecifier):
        return None


def repo_key(url: str | None) -> str | None:
    """Normalize a code-hosting URL to ``host/owner/repo`` (None for non code-host URLs)."""
    if not url or not isinstance(url, str):
        return None
    try:
        u = urlparse(url.strip())
    except ValueError:
        return None
    host = (u.hostname or "").lower().removeprefix("www.")
    if host not in CODE_HOSTS:
        return None
    parts = [p for p in u.path.split("/") if p]
    if len(parts) < 2:
        return None
    return f"{host}/{parts[0].lower()}/{parts[1].lower().removesuffix('.git')}"


def project_repo_keys(info: dict) -> set[str]:
    urls = list((info.get("project_urls") or {}).values()) + [info.get("home_page")]
    return {k for k in (repo_key(u) for u in urls) if k}


def candidate_mappings(cves, project_keys: dict[str, set[str]]) -> list[dict]:
    """Repository-URL matches -> UNVERIFIED candidate rows for analyst review."""
    rows = []
    for cve in cves:
        for ref in cve.references:
            k = repo_key(ref)
            if not k:
                continue
            for project, keys in sorted(project_keys.items()):
                if k in keys:
                    rows.append({
                        "cve_id": cve.cve_id, "project": project, "affected_specifier": "",
                        "evidence_source": "candidate_repo_url_match", "evidence_url": ref,
                        "reviewer": "", "verified": "false", "confidence": "candidate", "recorded_at": "",
                    })
    uniq = {(r["cve_id"], r["project"]): r for r in rows}
    return [uniq[k] for k in sorted(uniq)]

