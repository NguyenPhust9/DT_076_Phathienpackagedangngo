"""Import a raw snapshot (PyPI JSON + NVD JSON + mapping CSV) into SQLite.

Leakage / provenance rules:
* Releases uploaded after ``data_cutoff`` are excluded; projects with no release before the cutoff are skipped.
* Project metadata comes from the latest *pre-cutoff* release JSON when available (the project endpoint
  reflects the newest release, which may be after the cutoff - recorded as an import issue).
* CVEs published after the cutoff and mappings recorded after the cutoff are excluded.
* Idempotent: re-running on the same snapshot yields identical rows.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path

from packaging.version import InvalidVersion, Version

from package_risk import storage
from package_risk.collection.manifest import latest_by_path, read_manifest, rel_path
from package_risk.collection.nvd import load_nvd_dir
from package_risk.collection.pypi import release_upload_time
from package_risk.layout import project_json_path, release_json_path
from package_risk.processing.cve_mapping import load_mappings
from package_risk.processing.dependencies import parse_requirement
from package_risk.processing.names import InvalidProjectName, canonical
from package_risk.settings import DatasetConfig

log = logging.getLogger(__name__)


@dataclass
class ImportReport:
    projects: int = 0
    releases: int = 0
    requirements: int = 0
    cves: int = 0
    cves_after_cutoff: int = 0
    mappings: int = 0
    issues: list[tuple[str, str, str]] = field(default_factory=list)

    def as_dict(self) -> dict:
        d = self.__dict__.copy()
        d["issues"] = len(self.issues)
        return d


def read_name_list(path: Path) -> list[str]:
    if not Path(path).is_file():
        return []
    out = []
    for ln in Path(path).read_text(encoding="utf-8").splitlines():
        ln = ln.strip()
        if ln and not ln.startswith("#"):
            try:
                out.append(canonical(ln))
            except InvalidProjectName:
                log.warning("invalid name in %s: %r", path, ln)
    return out


def _root_of(ds: DatasetConfig) -> Path:
    return ds.root


def _source_id(conn, sources: dict, path: Path, root: Path) -> int | None:
    e = sources.get(rel_path(path, root))
    return storage.upsert_source(conn, e) if e else None


def _version_norm(v: str) -> str | None:
    try:
        return str(Version(v))
    except InvalidVersion:
        return None


def import_project(conn, ds: DatasetConfig, name: str, refs: set[str], sources: dict, root: Path,
                   rep: ImportReport) -> None:
    ppath = project_json_path(ds.raw_dir, name)
    try:
        pdata = json.loads(ppath.read_bytes())
        pinfo = pdata.get("info") or {}
    except (OSError, json.JSONDecodeError) as exc:
        rep.issues.append(("invalid_project_json", name, str(exc)))
        return
    cutoff = ds.data_cutoff
    rels = []
    for ver, files in sorted((pdata.get("releases") or {}).items()):
        t = release_upload_time(files)
        if t is None:
            rep.issues.append(("release_without_files", f"{name}@{ver}", "no upload time; skipped"))
            continue
        if t > cutoff:
            continue
        rels.append((t, ver, files))
    if not rels:
        rep.issues.append(("no_release_before_cutoff", name, f"no release uploaded <= {cutoff.isoformat()}"))
        conn.execute("DELETE FROM projects WHERE normalized_name=?", (name,))
        return
    rels.sort(key=lambda r: (r[0], r[1]))

    rel_json = {}
    for _t, ver, _f in rels:
        rp = release_json_path(ds.raw_dir, name, ver)
        if rp.is_file():
            try:
                rel_json[ver] = json.loads(rp.read_bytes())
            except json.JSONDecodeError as exc:
                rep.issues.append(("invalid_release_json", f"{name}@{ver}", str(exc)))
    latest_pre = next((v for _t, v, _f in reversed(rels) if v in rel_json), None)
    if latest_pre is not None:
        info = rel_json[latest_pre].get("info") or {}
    else:
        info = pinfo
        if pinfo.get("version") not in {v for _t, v, _f in rels}:
            rep.issues.append(("metadata_after_cutoff", name,
                               "only project-level metadata of a post-cutoff release available"))

    source_entry = sources.get(rel_path(ppath, root)) or {}
    pid = storage.upsert_project(conn, {
        "normalized_name": name,
        "original_name": info.get("name") or pinfo.get("name"),
        "summary": info.get("summary") or None,
        "author": info.get("author") or None,
        "author_email": info.get("author_email") or None,
        "maintainer": info.get("maintainer") or None,
        "maintainer_email": info.get("maintainer_email") or None,
        "license": info.get("license") or info.get("license_expression") or None,
        "home_page": info.get("home_page") or None,
        "urls_json": json.dumps(info.get("project_urls") or {}, sort_keys=True),
        "description_len": len(info.get("description") or ""),
        "is_reference": int(name in refs),
        "metadata_timestamp": source_entry.get("collected_at"),
        "source_id": _source_id(conn, sources, ppath, root),
    })
    rep.projects += 1
    keep_versions = set()
    for t, ver, files in rels:
        rj = rel_json.get(ver)
        if rj is not None:
            rinfo = rj.get("info") or {}
            requires = rinfo.get("requires_dist")
            status = "absent" if requires is None else "present"
            yanked = rinfo.get("yanked")
            yanked = bool(yanked) if yanked is not None else all(f.get("yanked") for f in files)
            src = _source_id(conn, sources, release_json_path(ds.raw_dir, name, ver), root)
            req_py = rinfo.get("requires_python")
        elif ver == pinfo.get("version"):
            requires = pinfo.get("requires_dist")
            status = "absent" if requires is None else "present"
            yanked = all(f.get("yanked") for f in files) if files else None
            src, req_py = _source_id(conn, sources, ppath, root), pinfo.get("requires_python")
        else:
            requires, status, src, req_py = None, "not_collected", None, None
            yanked = all(f.get("yanked") for f in files) if files else None
        rid = storage.upsert_release(conn, {
            "project_id": pid, "version_raw": ver, "version_normalized": _version_norm(ver),
            "released_at": t.isoformat().replace("+00:00", "Z"), "yanked": None if yanked is None else int(yanked),
            "deps_metadata_status": status, "requires_python": req_py, "metadata_source_id": src,
        })
        keep_versions.add(ver)
        rep.releases += 1
        deps = []
        for raw in requires or []:
            pr = parse_requirement(raw)
            if not pr.parsed_ok:
                rep.issues.append(("requirement_parse_error", f"{name}@{ver}: {raw}"[:300], pr.error or ""))
            deps.append({"target_name_normalized": pr.name_normalized, "raw_requirement": pr.raw,
                         "specifier": pr.specifier, "marker": pr.marker, "extras": pr.extras,
                         "is_optional": pr.is_optional, "parsed_ok": pr.parsed_ok, "parse_error": pr.error})
        storage.replace_dependencies(conn, rid, deps)
        rep.requirements += len(deps)
    # drop releases that are no longer in the (cutoff-filtered) snapshot
    for row in conn.execute("SELECT id, version_raw FROM releases WHERE project_id=?", (pid,)).fetchall():
        if row["version_raw"] not in keep_versions:
            conn.execute("DELETE FROM releases WHERE id=?", (row["id"],))


def import_dataset(ds: DatasetConfig, only_projects: set[str] | None = None) -> ImportReport:
    """Import ``ds`` into ``ds.db_path``; ``only_projects`` enables incremental refresh."""
    rep = ImportReport()
    root = _root_of(ds)
    refs = set(read_name_list(ds.references))
    if not refs:
        raise FileNotFoundError(f"Reference list missing or empty: {ds.references}")
    entries = read_manifest(ds.manifest)
    sources = latest_by_path(entries)
    conn = storage.connect(ds.db_path)
    try:
        with conn:
            files = sorted((ds.raw_dir / "pypi" / "project").glob("*.json"))
            names = [f.stem for f in files]
            if only_projects is not None:
                names = [n for n in names if n in only_projects]
            for name in names:
                import_project(conn, ds, name, refs, sources, root, rep)
            for e in entries:
                if e.get("status") == 404 and e.get("project"):
                    rep.issues.append(("fetch_404", e["project"], e.get("error") or "HTTP 404"))
            storage.resolve_dependency_targets(conn)

            records, decisions, errors = load_nvd_dir(ds.raw_dir)
            for err in errors:
                rep.issues.append(("nvd_schema_error", err["file"], err["error"]))
            for d in decisions:
                rep.issues.append(("nvd_dedupe", d["cve_id"] + " " + d["dropped"], d["policy"]))
            for r in records:
                if r.published is not None and r.published > ds.data_cutoff:
                    rep.cves_after_cutoff += 1
                    conn.execute("DELETE FROM cve_mappings WHERE cve_id=?", (r.cve_id,))
                    conn.execute("DELETE FROM cves WHERE cve_id=?", (r.cve_id,))
                    continue
                storage.upsert_cve(conn, r)
                rep.cves += 1

            mappings, merrors = load_mappings(ds.cve_mappings)
            for msg in merrors:
                rep.issues.append(("mapping_issue", msg[:200], msg))
            for m in mappings:
                in_db = conn.execute("SELECT 1 FROM cves WHERE cve_id=?", (m.cve_id,)).fetchone()
                if not in_db or (m.recorded_at is not None and m.recorded_at > ds.data_cutoff):
                    rep.issues.append(("mapping_skipped", f"{m.cve_id}->{m.project}",
                                       "CVE not in snapshot or mapping recorded after cutoff"))
                    conn.execute("DELETE FROM cve_mappings WHERE cve_id=? AND project_name=?",
                                 (m.cve_id, m.project))
                    continue
                prow = storage.get_project(conn, m.project)
                storage.upsert_mapping(conn, m, prow["id"] if prow else None)
                rep.mappings += 1
            for kind, item, msg in rep.issues:
                storage.record_issue(conn, kind, item, msg)
    finally:
        conn.close()
    return rep
