"""Combined scoring: variants A, A+graph, B, C and D with explanations (IMPLEMENTATION_PLAN §VIII).

Three SEPARATE outputs (never conflated):
* ``typosquatting_suspicion`` (variant C by default) - candidate for analyst review, not a verdict.
* ``known_vulnerability_exposure`` - from VERIFIED CVE mappings only; no mapping -> UNKNOWN (not safe).
* ``triage_priority`` (variant D) = w_s * suspicion_C + w_v * vulnerability_component.
``typo_score`` (Baseline A) is always preserved independently.

Combination rule for B/C: if typo_score < gate -> 0 (not a name-similarity candidate); otherwise
suspicion = sum(w_c * s_c) / sum(w_c) over available components (UNKNOWN components are excluded and listed).
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime

import networkx as nx

from package_risk import storage
from package_risk.graph.features import project_features
from package_risk.processing.cve_mapping import release_affected
from package_risk.scoring import baseline, graph_score, metadata
from package_risk.settings import utc_now_iso

VARIANTS = {"A": ("typo",), "A+graph": ("typo", "graph"), "B": ("typo", "metadata"),
            "C": ("typo", "metadata", "graph")}
ALL_VARIANTS = [*VARIANTS, "D"]


def combine(components: dict[str, float | None], weights: dict[str, float], parts: tuple[str, ...],
            is_candidate: bool) -> tuple[float, list[str]]:
    if not is_candidate:
        return 0.0, []
    num = den = 0.0
    unknown = []
    for p in parts:
        v = components.get(p)
        if v is None:
            unknown.append(p)
            continue
        num += weights[p] * v
        den += weights[p]
    return (round(num / den, 6) if den else 0.0), unknown


def vulnerability_exposure(conn: sqlite3.Connection, project_id: int, latest_version: str | None) -> dict:
    rows = conn.execute("""SELECT m.cve_id, m.affected_specifier, m.evidence_url, m.reviewer, m.confidence,
                                  c.cvss_score, c.cvss_version, c.cvss_missing_reason
                           FROM cve_mappings m JOIN cves c ON c.cve_id=m.cve_id
                           WHERE m.project_id=? AND m.verified=1 ORDER BY m.cve_id""", (project_id,)).fetchall()
    if not rows:
        return {"status": "NO_VERIFIED_MAPPING", "score": None, "cves": [],
                "note": "No verified CVE mapping: exposure UNKNOWN (absence is NOT evidence of safety)."}
    cves, affected_scores, statuses = [], [], set()
    for r in rows:
        aff = release_affected(latest_version, r["affected_specifier"]) if latest_version else None
        st = {True: "AFFECTED", False: "NOT_AFFECTED_LATEST", None: "RANGE_UNKNOWN"}[aff]
        statuses.add(st)
        if aff:
            affected_scores.append(r["cvss_score"])
        cves.append({"cve_id": r["cve_id"], "affected_specifier": r["affected_specifier"],
                     "latest_release": latest_version, "latest_affected": st, "cvss_score": r["cvss_score"],
                     "cvss_version": r["cvss_version"], "cvss_missing_reason": r["cvss_missing_reason"],
                     "evidence_url": r["evidence_url"], "reviewer": r["reviewer"], "confidence": r["confidence"]})
    known = [s for s in affected_scores if s is not None]
    if affected_scores:
        status = "VERIFIED_AFFECTED" if known else "VERIFIED_AFFECTED_SEVERITY_UNKNOWN"
    elif "RANGE_UNKNOWN" in statuses:
        status = "VERIFIED_RANGE_UNKNOWN"
    else:
        status = "VERIFIED_NOT_AFFECTED_LATEST"
    return {"status": status, "score": round(max(known) / 10.0, 6) if known else None, "cves": cves,
            "formula": "exposure = max(CVSS base score of verified CVEs affecting the latest release) / 10"}


def score_project(conn, g: nx.MultiDiGraph, prow, refs: list[str], ref_rows: dict, cfg: dict,
                  cutoff: datetime) -> dict:
    sc = cfg["scoring"]
    name = prow["normalized_name"]
    typo = baseline.typo_score(name, refs, sc["typo"]["gate"], sc["typo"]["short_name_len"])
    releases = storage.releases_of(conn, prow["id"])
    ref_row = ref_rows.get(typo["reference"]) if not typo["is_reference"] else None
    m_ind = metadata.metadata_indicators(prow, releases, ref_row, cutoff, sc["metadata"]["recent_days"])
    meta = metadata.weighted_score(m_ind, sc["metadata"]["weights"])
    feats = project_features(g, name, sc["graph"]["max_depth"], sc["graph"]["max_nodes"])
    g_ind = graph_score.graph_indicators(feats, typo["reference"])
    gr = metadata.weighted_score(g_ind, sc["graph"]["weights"])
    comps = {"typo": typo["typo_score"], "metadata": meta["score"], "graph": gr["score"]}
    w = sc["combined"]["weights"]
    scores, unknown_parts = {}, {}
    for v, parts in VARIANTS.items():
        scores[v], unknown_parts[v] = combine(comps, w, parts, typo["is_candidate"])
    latest = releases[-1]["version_raw"] if releases else None
    vuln = vulnerability_exposure(conn, prow["id"], latest)
    tw = sc["triage"]["weights"]
    vuln_component = vuln["score"] if vuln["score"] is not None else 0.0
    scores["D"] = round((tw["suspicion"] * scores["C"] + tw["vulnerability"] * vuln_component)
                        / (tw["suspicion"] + tw["vulnerability"]), 6)
    reqs_to_ref = []
    if typo["reference"] and feats.get("in_graph"):
        for r in releases[-1:]:
            for d in storage.dependencies_of(conn, r["id"]):
                if d["target_name_normalized"] == typo["reference"]:
                    reqs_to_ref.append({"release": r["version_raw"], "requirement": d["raw_requirement"],
                                        "specifier": d["specifier"], "marker": d["marker"],
                                        "resolution": "UNRESOLVED_RANGE"})
    return {
        "project": name,
        "original_name": prow["original_name"],
        "is_reference": bool(prow["is_reference"]),
        "reference": typo["reference"],
        "typo": typo,
        "metadata": meta,
        "graph": gr,
        "graph_features": feats,
        "vulnerability": vuln,
        "scores": scores,
        "typo_score": typo["typo_score"],
        "typosquatting_suspicion": scores["C"],
        "known_vulnerability_exposure": vuln["score"],
        "known_vulnerability_status": vuln["status"],
        "triage_priority": scores["D"],
        "explanation": {
            "verdict": "CANDIDATE_FOR_REVIEW" if typo["is_candidate"] else "NOT_A_NAME_SIMILARITY_CANDIDATE",
            "disclaimer": "Scores prioritise analyst review; they are not malicious/safe verdicts.",
            "inputs": comps, "unknown_components": unknown_parts,
            "formulas": {"typo": baseline.FORMULA, "metadata": metadata.FORMULA, "graph": graph_score.FORMULA,
                         "combined": "if typo<gate: 0 else sum(w_c*s_c)/sum(w_c) over known components",
                         "triage": "D = (w_s*C + w_v*exposure_or_0)/(w_s+w_v); exposure UNKNOWN contributes 0 "
                                   "and is flagged"},
            "weights": {"combined": w, "triage": tw, "gate": sc["typo"]["gate"]},
            "requirements_to_reference": reqs_to_ref,
            "sources": {"pypi_project_url": f"https://pypi.org/project/{name}/",
                        "metadata_retrieved_at": prow["metadata_timestamp"]},
            "data_cutoff": cutoff.isoformat(),
            "model_version": sc["model_version"],
        },
    }


def score_dataset(conn: sqlite3.Connection, g: nx.MultiDiGraph, refs: list[str], cfg: dict, cutoff: datetime,
                  persist: bool = True, calculated_at: str | None = None) -> list[dict]:
    projects = conn.execute("SELECT * FROM projects ORDER BY normalized_name").fetchall()
    ref_rows = {p["normalized_name"]: p for p in projects if p["is_reference"]}
    results = [score_project(conn, g, p, refs, ref_rows, cfg, cutoff) for p in projects]
    if persist:
        persist_scores(conn, results, cfg["scoring"]["model_version"], cutoff, calculated_at or utc_now_iso())
    return results


def persist_scores(conn, results: list[dict], model_version: str, cutoff: datetime, calculated_at: str) -> None:
    cut = cutoff.isoformat()
    with conn:
        for r in results:
            pid_ = storage.get_project(conn, r["project"])["id"]
            rows = {"typo_score": r["typo_score"], "metadata_score": r["metadata"]["score"],
                    "graph_score": r["graph"]["score"], "known_vulnerability_exposure": r["known_vulnerability_exposure"],
                    "triage_priority": r["triage_priority"], "typosquatting_suspicion": r["typosquatting_suspicion"],
                    **{f"suspicion_{v}": s for v, s in r["scores"].items() if v != "D"}}
            for stype, val in rows.items():
                expl = r if stype in ("triage_priority", "typosquatting_suspicion") else {"value": val}
                conn.execute(
                    """INSERT INTO risk_scores (project_id, score_type, model_version, score, calculated_at,
                         explanation_json, data_cutoff) VALUES (?,?,?,?,?,?,?)
                       ON CONFLICT(project_id, score_type, model_version, data_cutoff) DO UPDATE SET
                         score=excluded.score, calculated_at=excluded.calculated_at,
                         explanation_json=excluded.explanation_json""",
                    (pid_, stype, model_version, val, calculated_at, json.dumps(expl, sort_keys=True, default=str),
                     cut))

