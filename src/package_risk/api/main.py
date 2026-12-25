"""FastAPI REST API for DT076 Package Dependency Risk Analyzer (IMPLEMENTATION_PLAN §X).

Endpoints:
- GET  /health
- GET  /packages (pagination, filter by query and is_reference)
- GET  /packages/{name}
- GET  /packages/{name}/graph (subgraph neighbourhood around project)
- GET  /packages/{name}/risk (detailed scores and explanation)
- GET  /experiments (list completed experiment runs)
- POST /reviews (submit analyst review)
"""

from __future__ import annotations

import json
import logging
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from package_risk import storage
from package_risk.analyst.reviews import list_reviews, submit_review
from package_risk.graph.builder import build_graph, pid
from package_risk.graph.export import neighbourhood, to_json_dict
from package_risk.processing.importer import read_name_list
from package_risk.processing.names import InvalidProjectName, canonical
from package_risk.scoring import combined
from package_risk.settings import active_dataset_name, get_dataset, load_config

log = logging.getLogger(__name__)

app = FastAPI(
    title="DT076 Package Risk Analyzer API",
    description="Metadata & Graph-based Package Dependency Risk Prototype (PyPI + NVD public data)",
    version="0.1.0",
)


@app.exception_handler(InvalidProjectName)
def invalid_project_name(_request: Request, exc: InvalidProjectName) -> JSONResponse:
    return JSONResponse(status_code=400, content={"detail": str(exc)})


class ReviewSubmission(BaseModel):
    candidate_id: str = Field(..., description="Normalized package name being reviewed")
    label: str = Field(..., description="'positive' | 'negative' | 'unknown'")
    reviewer: str = Field(..., description="Reviewer name / identifier")
    evidence_url: str = Field("", description="URL or reference citation supporting review")
    notes: str = Field("", description="Analyst triage comments")


def _get_active_dataset():
    cfg = load_config()
    return get_dataset(cfg, active_dataset_name()), cfg


@app.get("/health")
def get_health() -> dict[str, Any]:
    ds, _ = _get_active_dataset()
    db_exists = ds.db_path.is_file()
    graph_exists = ds.graph_path.is_file()
    return {
        "status": "healthy" if db_exists else "uninitialized",
        "dataset": ds.name,
        "evidence_level": ds.evidence_level,
        "database_ready": db_exists,
        "graph_ready": graph_exists,
        "data_cutoff": ds.data_cutoff.isoformat(),
    }


@app.get("/packages")
def list_packages(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    q: str | None = None,
    reference: bool | None = None,
) -> dict[str, Any]:
    ds, _ = _get_active_dataset()
    if not ds.db_path.is_file():
        raise HTTPException(status_code=503, detail="Database not initialized. Run scripts/prepare.py.")

    conn = storage.connect(ds.db_path)
    try:
        items, total = storage.list_projects(conn, limit=limit, offset=offset, q=q, reference=reference)
    finally:
        conn.close()

    return {"total": total, "limit": limit, "offset": offset, "items": items}


@app.get("/packages/{name}")
def get_package_detail(name: str) -> dict[str, Any]:
    ds, _ = _get_active_dataset()
    if not ds.db_path.is_file():
        raise HTTPException(status_code=503, detail="Database not initialized.")

    c_name = canonical(name)
    conn = storage.connect(ds.db_path)
    try:
        p = storage.get_project(conn, c_name)
        if not p:
            raise HTTPException(status_code=404, detail=f"Package '{name}' not found in snapshot.")
        releases = storage.releases_of(conn, p["id"])
        cves = conn.execute(
            """SELECT cve_id, affected_specifier, verified, confidence, evidence_url, reviewer
               FROM cve_mappings WHERE project_id = ?""",
            (p["id"],),
        ).fetchall()
        reviews = list_reviews(conn, candidate_id=c_name)
    finally:
        conn.close()

    return {
        "project": dict(p),
        "releases": releases,
        "cve_mappings": [dict(c) for c in cves],
        "analyst_reviews": reviews,
    }


@app.get("/packages/{name}/risk")
def get_package_risk(name: str) -> dict[str, Any]:
    ds, cfg = _get_active_dataset()
    if not ds.db_path.is_file():
        raise HTTPException(status_code=503, detail="Database not initialized.")

    c_name = canonical(name)
    conn = storage.connect(ds.db_path)
    try:
        p = storage.get_project(conn, c_name)
        if not p:
            raise HTTPException(status_code=404, detail=f"Package '{name}' not found.")
        g = build_graph(conn)
        refs = read_name_list(ds.references)
        ref_rows = {r["normalized_name"]: r for r in conn.execute("SELECT * FROM projects WHERE is_reference=1")}
        risk = combined.score_project(conn, g, p, refs, ref_rows, cfg, ds.data_cutoff)
    finally:
        conn.close()

    return risk


@app.get("/packages/{name}/graph")
def get_package_graph(name: str, depth: int = Query(2, ge=1, le=4), max_nodes: int = Query(100, ge=10, le=500)) -> dict[str, Any]:
    ds, _ = _get_active_dataset()
    if not ds.db_path.is_file():
        raise HTTPException(status_code=503, detail="Database not initialized.")

    c_name = canonical(name)
    conn = storage.connect(ds.db_path)
    try:
        g = build_graph(conn)
    finally:
        conn.close()

    p_node = pid(c_name)
    if p_node not in g:
        raise HTTPException(status_code=404, detail=f"Package node '{p_node}' not found in graph.")

    sub, truncated = neighbourhood(g, p_node, depth=depth, max_nodes=max_nodes)
    return to_json_dict(sub, meta={"center": p_node, "depth": depth, "truncated": truncated})


@app.get("/experiments")
def list_experiments() -> list[dict[str, Any]]:
    ds, _ = _get_active_dataset()
    exp_dir = ds.root / "experiments" / "results"
    if not exp_dir.is_dir():
        return []

    runs = []
    for rpath in sorted(exp_dir.glob("run_*"), reverse=True):
        mfile = rpath / "metrics.json"
        if mfile.is_file():
            try:
                data = json.loads(mfile.read_text(encoding="utf-8"))
                runs.append({
                    "run_id": rpath.name,
                    "dataset": data.get("dataset"),
                    "evidence_level": data.get("evidence_level"),
                    "timestamp_utc": data.get("timestamp_utc"),
                    "candidates": data.get("eligible_candidates"),
                    "wall_time_s": (data.get("benchmarks") or {}).get("wall_time_s"),
                })
            except (OSError, ValueError, AttributeError) as exc:
                log.warning("skipping unreadable experiment %s: %s", rpath.name, exc)
    return runs


@app.post("/reviews")
def post_review(rev: ReviewSubmission) -> dict[str, Any]:
    ds, _ = _get_active_dataset()
    if not ds.db_path.is_file():
        raise HTTPException(status_code=503, detail="Database not initialized.")

    conn = storage.connect(ds.db_path)
    try:
        rid = submit_review(
            conn=conn,
            candidate_id=rev.candidate_id,
            label=rev.label,
            reviewer=rev.reviewer,
            evidence_url=rev.evidence_url,
            notes=rev.notes,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=f"Package '{rev.candidate_id}' not found in snapshot.") from exc
    finally:
        conn.close()

    return {"status": "success", "review_id": rid, "candidate_id": canonical(rev.candidate_id)}
