"""Metadata indicators for Variant B (documented rationale; missing -> UNKNOWN, never malicious).

Each indicator is True / False / None (UNKNOWN). Score = sum(w_i * x_i) / sum(w_i) over KNOWN
indicators only; ``unknown_weight_fraction`` reports how much evidence was missing.

Rationale (defensive triage, not a verdict):
* recent_first_release     - a project that appeared very recently has no track record (age at cutoff).
* single_release           - one release only: little maintenance history.
* low_author_completeness  - < 50% of {author|maintainer, e-mail, license, summary} present (verifiability).
* no_source_url            - no code-hosting URL: provenance cannot be checked.
* copies_reference_summary - identical summary to the similar reference project (impersonation pattern).
* points_to_reference_repo - its source/home URL is the reference project's repository (impersonation).
* all_releases_yanked      - all releases withdrawn by the uploader.
"""

from __future__ import annotations

import json
import re
from datetime import datetime

from package_risk.processing.cve_mapping import project_repo_keys
from package_risk.settings import parse_utc

FORMULA = "metadata_score = sum(w_i * x_i) / sum(w_i) over indicators with known value (x_i in {0,1})"


def _norm_text(s: str | None) -> str | None:
    if not s or not s.strip():
        return None
    return re.sub(r"\s+", " ", s.strip().lower())


def _info_from_row(row) -> dict:
    return {"project_urls": json.loads(row["urls_json"] or "{}"), "home_page": row["home_page"]}


def metadata_indicators(project, releases: list[dict], reference_project, cutoff: datetime,
                        recent_days: int = 90) -> dict[str, bool | None]:
    times = [parse_utc(r["released_at"]) for r in releases if r.get("released_at")]
    first = min(times) if times else None
    ind: dict[str, bool | None] = {}
    ind["recent_first_release"] = None if first is None else (cutoff - first).days < recent_days
    ind["single_release"] = None if not releases else len(releases) == 1
    fields = [project["author"] or project["maintainer"], project["author_email"] or project["maintainer_email"],
              project["license"], project["summary"]]
    ind["low_author_completeness"] = sum(1 for f in fields if f and str(f).strip()) / len(fields) < 0.5
    cand_keys = project_repo_keys(_info_from_row(project))
    ind["no_source_url"] = not cand_keys
    if reference_project is None:
        ind["copies_reference_summary"] = None
        ind["points_to_reference_repo"] = None
    else:
        a, b = _norm_text(project["summary"]), _norm_text(reference_project["summary"])
        ind["copies_reference_summary"] = None if (a is None or b is None) else a == b
        ref_keys = project_repo_keys(_info_from_row(reference_project))
        ind["points_to_reference_repo"] = None if (not cand_keys or not ref_keys) else bool(cand_keys & ref_keys)
    yanks = [r.get("yanked") for r in releases]
    ind["all_releases_yanked"] = None if (not yanks or any(y is None for y in yanks)) else all(bool(y) for y in yanks)
    return ind


def weighted_score(indicators: dict[str, bool | None], weights: dict[str, float]) -> dict:
    known = {k: v for k, v in indicators.items() if v is not None and k in weights}
    total_w = sum(weights.get(k, 0) for k in indicators)
    known_w = sum(weights[k] for k in known)
    score = (sum(weights[k] * float(v) for k, v in known.items()) / known_w) if known_w > 0 else None
    return {
        "score": None if score is None else round(score, 6),
        "indicators": {k: ("UNKNOWN" if v is None else bool(v)) for k, v in sorted(indicators.items())},
        "weights": {k: weights.get(k, 0) for k in sorted(indicators)},
        "unknown_weight_fraction": round(1 - known_w / total_w, 6) if total_w else None,
    }

