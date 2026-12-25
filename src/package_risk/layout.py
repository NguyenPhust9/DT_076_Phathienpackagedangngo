"""Raw snapshot directory layout shared by collectors, the fixture generator and the importer.

<raw_dir>/pypi/project/<canonical>.json            -> GET /pypi/<project>/json
<raw_dir>/pypi/release/<canonical>/<version>.json  -> GET /pypi/<project>/<version>/json
<raw_dir>/nvd/<name>.json                          -> NVD CVE API 2.0 response pages
"""

from __future__ import annotations

import re
from pathlib import Path

from packaging.utils import canonicalize_name

_SAFE = re.compile(r"[^A-Za-z0-9._+!-]")


def safe_component(text: str) -> str:
    """Make a string safe as a single path component (no separators, no traversal)."""
    cleaned = _SAFE.sub("_", text)
    if cleaned in ("", ".", ".."):
        raise ValueError(f"Unsafe path component: {text!r}")
    return cleaned


def project_json_path(raw_dir: Path, name: str) -> Path:
    return Path(raw_dir) / "pypi" / "project" / f"{safe_component(canonicalize_name(name))}.json"


def release_json_path(raw_dir: Path, name: str, version: str) -> Path:
    return (
        Path(raw_dir) / "pypi" / "release" / safe_component(canonicalize_name(name))
        / f"{safe_component(version)}.json"
    )


def nvd_dir(raw_dir: Path) -> Path:
    return Path(raw_dir) / "nvd"

