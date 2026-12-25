"""NIST NVD CVE API 2.0 collector, schema validator, parser and dedupe.

Rules (IMPLEMENTATION_PLAN §IV.B):
* Missing CVSS is stored as NULL with a ``cvss_missing_reason`` - never 0.
* Duplicate ``cve.id`` records are resolved by most recent ``lastModified`` (ties: later file wins);
  every dedupe decision is logged.
* NVD provides no "malicious typosquatting" label and no authoritative PyPI mapping.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from package_risk.collection.http import PoliteClient
from package_risk.collection.manifest import NVD_USAGE_NOTE, append_manifest, make_entry, write_bytes_atomic
from package_risk.layout import nvd_dir, safe_component
from package_risk.settings import parse_utc

log = logging.getLogger(__name__)
CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
CVSS_KEYS = (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"),
             ("cvssMetricV2", "2.0"))


class NVDSchemaError(ValueError):
    """Raised when an NVD document does not have the expected CVE API 2.0 shape."""


@dataclass
class CveRecord:
    cve_id: str
    published: datetime | None
    modified: datetime | None
    status: str | None
    cvss_version: str | None
    cvss_score: float | None
    cvss_missing_reason: str | None
    description: str
    references: list[str] = field(default_factory=list)
    raw_ref: str = ""


def validate_nvd_page(doc: object) -> None:
    """Validate the top-level shape of an NVD CVE API 2.0 response page."""
    if not isinstance(doc, dict):
        raise NVDSchemaError("document is not a JSON object")
    if doc.get("format") != "NVD_CVE":
        raise NVDSchemaError(f"unexpected format: {doc.get('format')!r}")
    if not str(doc.get("version", "")).startswith("2."):
        raise NVDSchemaError(f"unsupported version: {doc.get('version')!r}")
    vulns = doc.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise NVDSchemaError("'vulnerabilities' must be a list")
    for i, item in enumerate(vulns):
        cve = item.get("cve") if isinstance(item, dict) else None
        if not isinstance(cve, dict):
            raise NVDSchemaError(f"vulnerabilities[{i}].cve missing")
        if not isinstance(cve.get("id"), str) or not CVE_ID_RE.match(cve["id"]):
            raise NVDSchemaError(f"vulnerabilities[{i}].cve.id invalid: {cve.get('id')!r}")
        for key in ("published", "lastModified"):
            if not isinstance(cve.get(key), str):
                raise NVDSchemaError(f"{cve['id']}: '{key}' missing")


def _pick_cvss(metrics: dict) -> tuple[str | None, float | None, str | None]:
    if not isinstance(metrics, dict) or not metrics:
        return None, None, "no metrics in NVD record"
    for key, version in CVSS_KEYS:
        entries = metrics.get(key) or []
        if not entries:
            continue
        entries = sorted(entries, key=lambda e: 0 if e.get("type") == "Primary" else 1)
        data = entries[0].get("cvssData") or {}
        score = data.get("baseScore")
        if isinstance(score, (int, float)):
            return data.get("version", version), float(score), None
        return version, None, f"{key} present but baseScore missing"
    return None, None, "no supported CVSS metric"


def parse_cve(item: dict, raw_ref: str = "") -> CveRecord:
    cve = item["cve"]
    desc = next((d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    ver, score, reason = _pick_cvss(cve.get("metrics"))
    return CveRecord(
        cve_id=cve["id"],
        published=parse_utc(cve.get("published")),
        modified=parse_utc(cve.get("lastModified")),
        status=cve.get("vulnStatus"),
        cvss_version=ver,
        cvss_score=score,
        cvss_missing_reason=reason,
        description=desc,
        references=[r["url"] for r in cve.get("references", []) if isinstance(r, dict) and r.get("url")],
        raw_ref=raw_ref,
    )


def parse_page(doc: dict, raw_ref: str = "") -> list[CveRecord]:
    validate_nvd_page(doc)
    return [parse_cve(item, f"{raw_ref}#{i}") for i, item in enumerate(doc["vulnerabilities"])]


def dedupe(records: list[CveRecord]) -> tuple[list[CveRecord], list[dict]]:
    """Keep one record per CVE id: latest ``lastModified`` wins; ties keep the later record."""
    best: dict[str, CveRecord] = {}
    decisions: list[dict] = []
    for rec in records:
        prev = best.get(rec.cve_id)
        if prev is None:
            best[rec.cve_id] = rec
            continue
        if rec.modified and prev.modified:
            keep_new = rec.modified >= prev.modified
        else:
            keep_new = rec.modified is not None or prev.modified is None
        decisions.append({
            "cve_id": rec.cve_id, "kept": rec.raw_ref if keep_new else prev.raw_ref,
            "dropped": prev.raw_ref if keep_new else rec.raw_ref,
            "policy": "latest lastModified wins; tie -> later record",
        })
        if keep_new:
            best[rec.cve_id] = rec
    for d in decisions:
        log.info("NVD dedupe %s kept=%s dropped=%s", d["cve_id"], d["kept"], d["dropped"])
    return [best[k] for k in sorted(best)], decisions


def load_nvd_dir(raw_dir: Path) -> tuple[list[CveRecord], list[dict], list[dict]]:
    """Parse every NVD page in ``<raw_dir>/nvd``. Returns (records, dedupe_log, errors)."""
    records, errors = [], []
    for path in sorted(nvd_dir(raw_dir).glob("*.json")):
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
            records.extend(parse_page(doc, raw_ref=f"nvd/{path.name}"))
        except (json.JSONDecodeError, NVDSchemaError, KeyError, TypeError) as exc:
            errors.append({"file": path.name, "error": f"{type(exc).__name__}: {exc}"})
            log.error("NVD file %s rejected: %s", path.name, exc)
    deduped, decisions = dedupe(records)
    return deduped, decisions, errors


def collect_keyword(
    keyword: str,
    raw_dir: Path,
    manifest: Path,
    client: PoliteClient,
    base_url: str,
    api_key: str | None = None,
    results_per_page: int = 200,
    max_pages: int = 2,
    dataset: str = "real",
) -> dict:
    """Fetch CVEs whose description matches ``keyword`` (paginated; read-only)."""
    headers = {"apiKey": api_key} if api_key else None
    start, pages, total = 0, 0, None
    out = {"keyword": keyword, "pages": 0, "records": 0, "total_results": None, "errors": []}
    while pages < max_pages and (total is None or start < total):
        params = {"keywordSearch": keyword, "resultsPerPage": results_per_page, "startIndex": start}
        res = client.get(base_url, params=params, headers=headers)
        path = nvd_dir(raw_dir) / f"kw_{safe_component(keyword)}_{start}.json"
        count = None
        if res.ok:
            try:
                doc = json.loads(res.content)
                validate_nvd_page(doc)
                count = len(doc["vulnerabilities"])
                total = int(doc.get("totalResults", count))
            except (json.JSONDecodeError, NVDSchemaError) as exc:
                out["errors"].append(f"schema: {exc}")
                res.content = None
        if res.content is not None and res.ok:
            write_bytes_atomic(path, res.content)
        append_manifest(manifest, make_entry(
            dataset=dataset, source_url=res.url.split("?")[0] + f"?keywordSearch={keyword}&startIndex={start}",
            local_path=path if (res.ok and res.content is not None) else None,
            content=res.content if res.ok else None, schema="NVD_CVE 2.0", usage_note=NVD_USAGE_NOTE,
            status=res.status if res.status is not None else "ERROR", record_count=count,
            extra={"keyword": keyword, "total_results": total,
                   "nvd_timestamp": res.headers.get("date") if res.headers else None,
                   **({"error": res.error} if res.error else {})},
        ))
        if not res.ok or count is None:
            out["errors"].append(res.error or "invalid page")
            break
        out["records"] += count
        pages += 1
        start += results_per_page
    out["pages"], out["total_results"] = pages, total
    return out
