"""Data provenance: raw snapshot writing, SHA-256 hashing and ``manifest.jsonl`` records.

Every raw artifact (PyPI JSON, NVD JSON, reference snapshots) gets one manifest line with
source URL, retrieval time (UTC), SHA-256, size, schema/version, usage note, HTTP status,
local path (relative to project root) and record count.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from package_risk.settings import PROJECT_ROOT, utc_now_iso

PYPI_USAGE_NOTE = (
    "PyPI JSON API public metadata (read-only). Subject to PyPI Terms of Use / Acceptable Use "
    "Policy; package files were NOT downloaded or executed. `downloads` field is deprecated and unused."
)
NVD_USAGE_NOTE = (
    "NIST NVD CVE API 2.0 public data. 'This product uses data from the NVD API but is not "
    "endorsed or certified by the NVD.' Mapping to PyPI requires separate verification."
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def rel_path(path: Path, root: Path | None = None) -> str:
    """Project-relative POSIX path (falls back to absolute if outside root)."""
    root = (root or PROJECT_ROOT).resolve()
    path = Path(path).resolve()
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def write_bytes_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(data)
    tmp.replace(path)


def canonical_json_bytes(obj: Any) -> bytes:
    """Deterministic JSON serialization (sorted keys, UTF-8, trailing newline)."""
    return (json.dumps(obj, sort_keys=True, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def make_entry(
    *,
    dataset: str,
    source_url: str,
    local_path: Path | None,
    content: bytes | None,
    schema: str,
    usage_note: str,
    status: int | str,
    record_count: int | None = None,
    collected_at: str | None = None,
    root: Path | None = None,
    extra: dict | None = None,
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "dataset": dataset,
        "source_url": source_url,
        "collected_at": collected_at or utc_now_iso(),
        "status": status,
        "sha256": sha256_bytes(content) if content is not None else None,
        "size_bytes": len(content) if content is not None else None,
        "schema": schema,
        "usage_note": usage_note,
        "local_path": rel_path(local_path, root) if local_path is not None else None,
        "record_count": record_count,
    }
    if extra:
        entry.update(extra)
    return entry


def append_manifest(manifest_path: Path, entry: dict[str, Any]) -> None:
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    with open(manifest_path, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")


def write_manifest(manifest_path: Path, entries: list[dict[str, Any]]) -> None:
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    with open(manifest_path, "w", encoding="utf-8", newline="\n") as fh:
        for e in entries:
            fh.write(json.dumps(e, sort_keys=True, ensure_ascii=False) + "\n")


def read_manifest(manifest_path: Path) -> list[dict[str, Any]]:
    if not Path(manifest_path).is_file():
        return []
    out = []
    with open(manifest_path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def latest_by_path(entries: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Map local_path -> most recent manifest entry (dedupe policy: last write wins)."""
    out: dict[str, dict[str, Any]] = {}
    for e in entries:
        if e.get("local_path"):
            prev = out.get(e["local_path"])
            if prev is None or str(e.get("collected_at")) >= str(prev.get("collected_at")):
                out[e["local_path"]] = e
    return out


def verify_manifest(manifest_path: Path, root: Path | None = None) -> list[str]:
    """Return a list of problems (missing files / hash mismatches) for the latest entries."""
    root = root or PROJECT_ROOT
    problems = []
    for lp, e in sorted(latest_by_path(read_manifest(manifest_path)).items()):
        if e.get("sha256") is None:
            continue
        p = Path(lp) if Path(lp).is_absolute() else root / lp
        if not p.is_file():
            problems.append(f"missing file: {lp}")
        elif sha256_file(p) != e["sha256"]:
            problems.append(f"sha256 mismatch: {lp}")
    return problems

