"""Configuration loading for the DT076 package-risk prototype.

Configuration lives in ``configs/default.yaml`` (+ ``configs/experiment.yaml``).
Secrets (``NVD_API_KEY``) are read from the environment or a local ``.env`` file and are
never logged or written to artifacts.
"""

from __future__ import annotations

import copy
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[2]
CONFIG_DIR = PROJECT_ROOT / "configs"
DATASET_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
SECRET_KEYS = ("NVD_API_KEY",)
DEFAULT_DATASET = "real"


def _deep_merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out


def load_dotenv(path: Path | None = None) -> None:
    """Minimal .env loader (does not override variables already set, never prints values)."""
    path = path or PROJECT_ROOT / ".env"
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip().strip('"').strip("'")
        if key and key not in os.environ and value:
            os.environ[key] = value


def load_config(
    path: Path | None = None,
    experiment_path: Path | None = None,
    overrides: dict | None = None,
) -> dict[str, Any]:
    """Load default + experiment YAML and optional overrides into one dict."""
    path = path or CONFIG_DIR / "default.yaml"
    experiment_path = experiment_path or CONFIG_DIR / "experiment.yaml"
    with open(path, encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh) or {}
    if experiment_path and Path(experiment_path).is_file():
        with open(experiment_path, encoding="utf-8") as fh:
            cfg = _deep_merge(cfg, yaml.safe_load(fh) or {})
    if overrides:
        cfg = _deep_merge(cfg, overrides)
    load_dotenv()
    return cfg


def parse_utc(value: str | datetime | None) -> datetime | None:
    """Parse an ISO-8601 timestamp into an aware UTC datetime (None stays None)."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        text = str(value).strip().replace("Z", "+00:00")
        dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def utc_now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class DatasetConfig:
    """Resolved absolute paths and metadata of one dataset."""

    name: str
    description: str
    evidence_level: str
    raw_dir: Path
    processed_dir: Path
    manifest: Path
    references: Path
    sample_list: Path
    labels: Path
    cve_mappings: Path
    data_cutoff: datetime
    root: Path = PROJECT_ROOT

    @property
    def db_path(self) -> Path:
        return self.processed_dir / "package_risk.db"

    @property
    def graph_path(self) -> Path:
        return self.processed_dir / "graph.json"

    @property
    def graph_stats_path(self) -> Path:
        return self.processed_dir / "graph_stats.json"

    @property
    def is_demo(self) -> bool:
        return self.evidence_level == "DEMO_ONLY"


def active_dataset_name() -> str:
    """Dataset served by the API and the dashboard (env ``PACKAGE_RISK_DATASET``)."""
    return os.environ.get("PACKAGE_RISK_DATASET") or DEFAULT_DATASET


def get_dataset(cfg: dict, name: str, root: Path | None = None) -> DatasetConfig:
    """Return the resolved dataset config; ``root`` allows tests to relocate all paths."""
    if not DATASET_NAME_RE.match(name or ""):
        raise ValueError(f"Invalid dataset name: {name!r}")
    datasets = cfg.get("datasets", {})
    if name not in datasets:
        raise KeyError(f"Unknown dataset {name!r}; known: {sorted(datasets)}")
    d = datasets[name]
    base = Path(root) if root else PROJECT_ROOT

    def p(key: str) -> Path:
        return (base / d[key]).resolve()

    return DatasetConfig(
        name=name,
        description=d.get("description", ""),
        evidence_level=d.get("evidence_level", "UNKNOWN"),
        raw_dir=p("raw_dir"),
        processed_dir=p("processed_dir"),
        manifest=p("manifest"),
        references=p("references"),
        sample_list=p("sample_list"),
        labels=p("labels"),
        cve_mappings=p("cve_mappings"),
        data_cutoff=parse_utc(d["data_cutoff"]),
        root=base.resolve(),
    )


def nvd_api_key() -> str | None:
    """Return the optional NVD API key from the environment (never log the value)."""
    key = os.environ.get("NVD_API_KEY", "").strip()
    return key or None


def redact(text: str) -> str:
    """Remove known secret values from a string before logging."""
    for name in SECRET_KEYS:
        val = os.environ.get(name)
        if val:
            text = text.replace(val, "***REDACTED***")
    return text

