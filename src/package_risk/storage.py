"""SQLite storage: idempotent schema, foreign keys ON, deterministic upserts and read queries."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS data_sources (
    id INTEGER PRIMARY KEY,
    source_url TEXT NOT NULL,
    acquired_at TEXT,
    sha256 TEXT,
    schema TEXT,
    usage_note TEXT,
    artifact_path TEXT NOT NULL,
    status TEXT,
    UNIQUE (artifact_path)
);
CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY,
    normalized_name TEXT NOT NULL UNIQUE,
    original_name TEXT,
    summary TEXT,
    author TEXT,
    author_email TEXT,
    maintainer TEXT,
    maintainer_email TEXT,
    license TEXT,
    home_page TEXT,
    urls_json TEXT,
    description_len INTEGER,
    is_reference INTEGER NOT NULL DEFAULT 0,
    metadata_timestamp TEXT,
    source_id INTEGER REFERENCES data_sources(id)
);
CREATE TABLE IF NOT EXISTS releases (
    id INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    version_raw TEXT NOT NULL,
    version_normalized TEXT,
    released_at TEXT,
    yanked INTEGER,
    deps_metadata_status TEXT NOT NULL,   -- present | absent | not_collected
    requires_python TEXT,
    metadata_source_id INTEGER REFERENCES data_sources(id),
    UNIQUE (project_id, version_raw)
);
CREATE TABLE IF NOT EXISTS dependency_requirements (
    id INTEGER PRIMARY KEY,
    from_release_id INTEGER NOT NULL REFERENCES releases(id) ON DELETE CASCADE,
    target_project_id INTEGER REFERENCES projects(id),
    target_name_normalized TEXT,
    raw_requirement TEXT NOT NULL,
    specifier TEXT,
    marker TEXT,
    extras TEXT,
    is_optional INTEGER NOT NULL DEFAULT 0,
    parsed_ok INTEGER NOT NULL,
    parse_error TEXT,
    UNIQUE (from_release_id, raw_requirement)
);
CREATE TABLE IF NOT EXISTS cves (
    cve_id TEXT PRIMARY KEY,
    published TEXT,
    modified TEXT,
    status TEXT,
    cvss_version TEXT,
    cvss_score REAL,
    cvss_missing_reason TEXT,
    description TEXT,
    references_json TEXT,
    raw_ref TEXT
);
CREATE TABLE IF NOT EXISTS cve_mappings (
    id INTEGER PRIMARY KEY,
    cve_id TEXT NOT NULL REFERENCES cves(cve_id),
    project_name TEXT NOT NULL,
    project_id INTEGER REFERENCES projects(id),
    affected_specifier TEXT,
    evidence_source TEXT,
    evidence_url TEXT,
    reviewer TEXT,
    verified INTEGER NOT NULL,
    confidence TEXT,
    recorded_at TEXT,
    UNIQUE (cve_id, project_name)
);
CREATE TABLE IF NOT EXISTS risk_scores (
    id INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    release_id INTEGER REFERENCES releases(id),
    score_type TEXT NOT NULL,
    model_version TEXT NOT NULL,
    score REAL,
    calculated_at TEXT NOT NULL,
    explanation_json TEXT,
    data_cutoff TEXT NOT NULL,
    UNIQUE (project_id, score_type, model_version, data_cutoff)
);
CREATE TABLE IF NOT EXISTS analyst_reviews (
    id INTEGER PRIMARY KEY,
    candidate_id TEXT NOT NULL,
    label TEXT NOT NULL CHECK (label IN ('positive', 'negative', 'unknown')),
    evidence_url TEXT,
    reviewer TEXT NOT NULL,
    reviewed_at TEXT NOT NULL,
    notes TEXT
);
CREATE TABLE IF NOT EXISTS import_issues (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    item TEXT NOT NULL,
    message TEXT,
    UNIQUE (kind, item)
);
CREATE INDEX IF NOT EXISTS ix_releases_project ON releases(project_id);
CREATE INDEX IF NOT EXISTS ix_deps_target ON dependency_requirements(target_name_normalized);
CREATE INDEX IF NOT EXISTS ix_reviews_candidate ON analyst_reviews(candidate_id);
"""


def connect(db_path: Path) -> sqlite3.Connection:
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)
    return conn


def upsert_source(conn, e: dict) -> int:
    conn.execute(
        """INSERT INTO data_sources (source_url, acquired_at, sha256, schema, usage_note, artifact_path, status)
           VALUES (?,?,?,?,?,?,?)
           ON CONFLICT(artifact_path) DO UPDATE SET source_url=excluded.source_url,
             acquired_at=excluded.acquired_at, sha256=excluded.sha256, schema=excluded.schema,
             usage_note=excluded.usage_note, status=excluded.status""",
        (e.get("source_url"), e.get("collected_at"), e.get("sha256"), e.get("schema"), e.get("usage_note"),
         e["local_path"], str(e.get("status"))),
    )
    return conn.execute("SELECT id FROM data_sources WHERE artifact_path=?", (e["local_path"],)).fetchone()[0]


def upsert_project(conn, row: dict) -> int:
    cols = ["normalized_name", "original_name", "summary", "author", "author_email", "maintainer",
            "maintainer_email", "license", "home_page", "urls_json", "description_len", "is_reference",
            "metadata_timestamp", "source_id"]
    vals = [row.get(c) for c in cols]
    upd = ", ".join(f"{c}=excluded.{c}" for c in cols[1:])
    conn.execute(f"INSERT INTO projects ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))}) "  # noqa: S608
                 f"ON CONFLICT(normalized_name) DO UPDATE SET {upd}", vals)
    return conn.execute("SELECT id FROM projects WHERE normalized_name=?", (row["normalized_name"],)).fetchone()[0]


def upsert_release(conn, row: dict) -> int:
    cols = ["project_id", "version_raw", "version_normalized", "released_at", "yanked",
            "deps_metadata_status", "requires_python", "metadata_source_id"]
    upd = ", ".join(f"{c}=excluded.{c}" for c in cols[2:])
    conn.execute(f"INSERT INTO releases ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))}) "  # noqa: S608
                 f"ON CONFLICT(project_id, version_raw) DO UPDATE SET {upd}", [row.get(c) for c in cols])
    return conn.execute("SELECT id FROM releases WHERE project_id=? AND version_raw=?",
                        (row["project_id"], row["version_raw"])).fetchone()[0]


def replace_dependencies(conn, release_id: int, deps: Iterable[dict]) -> None:
    conn.execute("DELETE FROM dependency_requirements WHERE from_release_id=?", (release_id,))
    for d in deps:
        conn.execute(
            """INSERT OR IGNORE INTO dependency_requirements (from_release_id, target_name_normalized,
                 raw_requirement, specifier, marker, extras, is_optional, parsed_ok, parse_error)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (release_id, d["target_name_normalized"], d["raw_requirement"], d["specifier"], d["marker"],
             json.dumps(d["extras"]), int(d["is_optional"]), int(d["parsed_ok"]), d["parse_error"]),
        )


def resolve_dependency_targets(conn) -> None:
    """Link requirement targets to projects present in the snapshot (others stay NULL)."""
    conn.execute("""UPDATE dependency_requirements SET target_project_id =
                    (SELECT p.id FROM projects p WHERE p.normalized_name = target_name_normalized)""")


def upsert_cve(conn, r) -> None:
    conn.execute(
        """INSERT INTO cves (cve_id, published, modified, status, cvss_version, cvss_score, cvss_missing_reason,
             description, references_json, raw_ref) VALUES (?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(cve_id) DO UPDATE SET published=excluded.published, modified=excluded.modified,
             status=excluded.status, cvss_version=excluded.cvss_version, cvss_score=excluded.cvss_score,
             cvss_missing_reason=excluded.cvss_missing_reason, description=excluded.description,
             references_json=excluded.references_json, raw_ref=excluded.raw_ref
           WHERE excluded.modified >= cves.modified OR cves.modified IS NULL""",
        (r.cve_id, _iso(r.published), _iso(r.modified), r.status, r.cvss_version, r.cvss_score,
         r.cvss_missing_reason, r.description, json.dumps(r.references), r.raw_ref),
    )


def upsert_mapping(conn, m, project_id: int | None) -> None:
    conn.execute(
        """INSERT INTO cve_mappings (cve_id, project_name, project_id, affected_specifier, evidence_source,
             evidence_url, reviewer, verified, confidence, recorded_at) VALUES (?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(cve_id, project_name) DO UPDATE SET project_id=excluded.project_id,
             affected_specifier=excluded.affected_specifier, evidence_source=excluded.evidence_source,
             evidence_url=excluded.evidence_url, reviewer=excluded.reviewer, verified=excluded.verified,
             confidence=excluded.confidence, recorded_at=excluded.recorded_at""",
        (m.cve_id, m.project, project_id, m.affected_specifier, m.evidence_source, m.evidence_url, m.reviewer,
         int(m.verified), m.confidence, _iso(m.recorded_at)),
    )


def record_issue(conn, kind: str, item: str, message: str) -> None:
    conn.execute("INSERT INTO import_issues (kind, item, message) VALUES (?,?,?) "
                 "ON CONFLICT(kind, item) DO UPDATE SET message=excluded.message", (kind, item, message))


def _iso(dt) -> str | None:
    return dt.isoformat().replace("+00:00", "Z") if dt is not None else None


# ---------------- read helpers ----------------
def counts(conn) -> dict[str, int]:
    q = {
        "projects": "SELECT COUNT(*) FROM projects",
        "reference_projects": "SELECT COUNT(*) FROM projects WHERE is_reference=1",
        "releases": "SELECT COUNT(*) FROM releases",
        "releases_with_deps_metadata": "SELECT COUNT(*) FROM releases WHERE deps_metadata_status != 'not_collected'",
        "dependency_requirements": "SELECT COUNT(*) FROM dependency_requirements",
        "unparsed_requirements": "SELECT COUNT(*) FROM dependency_requirements WHERE parsed_ok=0",
        "cves": "SELECT COUNT(*) FROM cves",
        "cve_mappings_verified": "SELECT COUNT(*) FROM cve_mappings WHERE verified=1",
        "cve_mappings_unverified": "SELECT COUNT(*) FROM cve_mappings WHERE verified=0",
        "analyst_reviews": "SELECT COUNT(*) FROM analyst_reviews",
        "import_issues": "SELECT COUNT(*) FROM import_issues",
    }
    return {k: conn.execute(v).fetchone()[0] for k, v in q.items()}


def get_project(conn, name: str) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM projects WHERE normalized_name=?", (name,)).fetchone()


def list_projects(conn, limit: int = 50, offset: int = 0, q: str | None = None,
                  reference: bool | None = None) -> tuple[list[dict], int]:
    where, params = [], []
    if q:
        where.append("normalized_name LIKE ? ESCAPE '\\'")
        params.append("%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
    if reference is not None:
        where.append("is_reference=?")
        params.append(int(reference))
    w = (" WHERE " + " AND ".join(where)) if where else ""
    total = conn.execute(f"SELECT COUNT(*) FROM projects{w}", params).fetchone()[0]  # noqa: S608
    rows = conn.execute(
        f"""SELECT p.normalized_name, p.original_name, p.summary, p.is_reference,
                   (SELECT COUNT(*) FROM releases r WHERE r.project_id=p.id) AS release_count
            FROM projects p{w} ORDER BY p.normalized_name LIMIT ? OFFSET ?""",  # noqa: S608
        [*params, limit, offset]).fetchall()
    return [dict(r) for r in rows], total


def releases_of(conn, project_id: int) -> list[dict]:
    return [dict(r) for r in conn.execute(
        "SELECT * FROM releases WHERE project_id=? ORDER BY released_at, version_raw", (project_id,))]


def dependencies_of(conn, release_id: int) -> list[dict]:
    return [dict(r) for r in conn.execute(
        "SELECT * FROM dependency_requirements WHERE from_release_id=? ORDER BY raw_requirement", (release_id,))]

