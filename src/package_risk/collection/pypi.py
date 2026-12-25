"""Read-only PyPI JSON API collector (metadata only - never downloads distribution files).

Endpoints: ``GET /pypi/<project>/json`` and ``GET /pypi/<project>/<version>/json``.
Raw responses are stored byte-for-byte; each gets a manifest entry with SHA-256.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from packaging.version import InvalidVersion, Version

from package_risk.collection.http import PoliteClient
from package_risk.collection.manifest import PYPI_USAGE_NOTE, append_manifest, make_entry, write_bytes_atomic
from package_risk.layout import project_json_path, release_json_path
from package_risk.processing.names import canonical
from package_risk.settings import parse_utc

log = logging.getLogger(__name__)


@dataclass
class CollectionReport:
    requested: int = 0
    fetched: int = 0
    cached: int = 0
    not_found: list[str] = field(default_factory=list)
    errors: list[dict] = field(default_factory=list)
    releases_fetched: int = 0

    def as_dict(self) -> dict:
        return self.__dict__.copy()


def release_upload_time(files: list[dict]) -> datetime | None:
    times = [parse_utc(f.get("upload_time_iso_8601") or f.get("upload_time")) for f in files or []]
    times = [t for t in times if t is not None]
    return min(times) if times else None


def select_versions(project_json: dict, max_versions: int, cutoff: datetime | None = None) -> list[str]:
    """Pick up to ``max_versions`` most recent releases (by upload time, then PEP 440 order).

    Releases without files/upload time or uploaded after ``cutoff`` are skipped.
    """
    rows = []
    for ver, files in (project_json.get("releases") or {}).items():
        t = release_upload_time(files)
        if t is None or (cutoff is not None and t > cutoff):
            continue
        try:
            key = Version(ver)
        except InvalidVersion:
            key = None
        rows.append((t, key is not None, key or Version("0"), ver))
    rows.sort(key=lambda r: (r[0], r[1], r[2], r[3]), reverse=True)
    return [r[3] for r in rows[:max_versions]]


def _store(result, path: Path, manifest: Path, dataset: str, schema: str, extra: dict) -> None:
    if result.ok:
        write_bytes_atomic(path, result.content)
    append_manifest(manifest, make_entry(
        dataset=dataset, source_url=result.url, local_path=path if result.ok else None,
        content=result.content if result.ok else None, schema=schema, usage_note=PYPI_USAGE_NOTE,
        status=result.status if result.status is not None else "ERROR", record_count=1 if result.ok else 0,
        extra={**extra, **({"error": result.error} if result.error else {})},
    ))


def collect_projects(
    names: list[str],
    raw_dir: Path,
    manifest: Path,
    client: PoliteClient,
    base_url: str = "https://pypi.org",
    dataset: str = "real",
    max_versions: int = 3,
    cutoff: datetime | None = None,
    refresh: bool = False,
) -> CollectionReport:
    """Fetch project + per-version JSON for each name (cached unless ``refresh``)."""
    rep = CollectionReport()
    for raw_name in names:
        rep.requested += 1
        try:
            name = canonical(raw_name)
        except ValueError as exc:
            rep.errors.append({"project": raw_name, "error": str(exc)})
            continue
        ppath = project_json_path(raw_dir, name)
        if ppath.is_file() and not refresh:
            rep.cached += 1
            data = json.loads(ppath.read_bytes())
        else:
            res = client.get(f"{base_url}/pypi/{name}/json")
            _store(res, ppath, manifest, dataset, "pypi-json-project", {"project": name})
            if res.status == 404:
                rep.not_found.append(name)
                continue
            if not res.ok:
                rep.errors.append({"project": name, "error": res.error, "status": res.status})
                continue
            rep.fetched += 1
            try:
                data = json.loads(res.content)
            except json.JSONDecodeError as exc:
                rep.errors.append({"project": name, "error": f"invalid JSON: {exc}"})
                continue
        for ver in select_versions(data, max_versions, cutoff):
            rpath = release_json_path(raw_dir, name, ver)
            if rpath.is_file() and not refresh:
                continue
            res = client.get(f"{base_url}/pypi/{name}/{ver}/json")
            _store(res, rpath, manifest, dataset, "pypi-json-release", {"project": name, "version": ver})
            if res.ok:
                rep.releases_fetched += 1
            else:
                rep.errors.append({"project": name, "version": ver, "error": res.error, "status": res.status})
    return rep

