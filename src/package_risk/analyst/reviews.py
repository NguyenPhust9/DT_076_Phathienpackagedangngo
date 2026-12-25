"""Analyst review persistence and retrieval (IMPLEMENTATION_PLAN §X).

Supports human-in-the-loop triage:
- Labels: positive, negative, unknown
- Reviewer identifier, timestamp UTC, notes and evidence URL
- Persisted to SQLite table `analyst_reviews`
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from typing import Any

from package_risk import storage
from package_risk.processing.names import canonical
from package_risk.settings import utc_now_iso


@dataclass
class AnalystReview:
    candidate_id: str
    label: str
    reviewer: str
    evidence_url: str = ""
    notes: str = ""
    reviewed_at: str | None = None
    id: int | None = None


def submit_review(
    conn: sqlite3.Connection,
    candidate_id: str,
    label: str,
    reviewer: str,
    evidence_url: str = "",
    notes: str = "",
) -> int:
    """Save an analyst review to SQLite.

    Raises ValueError for invalid input and LookupError if the package is not in the snapshot.
    """
    lbl = label.strip().lower()
    if lbl not in ("positive", "negative", "unknown"):
        raise ValueError(f"Invalid label: {label!r}. Allowed: positive, negative, unknown")
    if not reviewer.strip():
        raise ValueError("Reviewer identity is required.")

    cand = canonical(candidate_id)
    if storage.get_project(conn, cand) is None:
        raise LookupError(f"Package '{cand}' not found in snapshot.")

    ts = utc_now_iso()
    with conn:
        cur = conn.execute(
            """INSERT INTO analyst_reviews (candidate_id, label, evidence_url, reviewer, reviewed_at, notes)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (cand, lbl, evidence_url.strip(), reviewer.strip(), ts, notes.strip()),
        )
        return cur.lastrowid


def list_reviews(
    conn: sqlite3.Connection,
    candidate_id: str | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    """List recent analyst reviews."""
    if candidate_id:
        rows = conn.execute(
            """SELECT * FROM analyst_reviews WHERE candidate_id = ?
               ORDER BY id DESC LIMIT ?""",
            (canonical(candidate_id), limit),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM analyst_reviews ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]
