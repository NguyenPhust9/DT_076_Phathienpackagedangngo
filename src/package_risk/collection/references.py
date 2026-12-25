"""Reference list snapshot and candidate-pool generation (DECISIONS D-003, D-004).

* Reference list: top-N projects from a public, hashed snapshot (default: hugovk top-pypi-packages),
  fixed BEFORE evaluation. Alternative: manual list file.
* Candidate pool: project names from the PyPI Simple API (PEP 691 JSON) whose canonical name has
  normalized Levenshtein similarity >= ``min_similarity`` to some reference (excluding exact matches).
  A seeded random sample of at most ``max_candidates`` is drawn so the pool is not biased toward the
  most similar names. Candidate generation is NOT a suspicion verdict.
"""

from __future__ import annotations

import json
import random
from dataclasses import dataclass
from pathlib import Path

from rapidfuzz import process
from rapidfuzz.distance import Levenshtein

from package_risk.collection.http import PoliteClient
from package_risk.collection.manifest import append_manifest, make_entry, write_bytes_atomic
from package_risk.processing.names import canonical, classify_edit, is_valid_project_name

SIMPLE_ACCEPT = "application/vnd.pypi.simple.v1+json"


@dataclass(frozen=True)
class Candidate:
    name: str
    reference: str
    similarity: float
    edit_types: tuple[str, ...]


def parse_top_pypi(doc: dict, top_n: int) -> list[str]:
    rows = doc.get("rows")
    if not isinstance(rows, list) or not rows:
        raise ValueError("top-pypi snapshot has no 'rows'")
    rows = sorted(rows, key=lambda r: (-int(r.get("download_count", 0)), str(r.get("project"))))
    out: list[str] = []
    for r in rows:
        name = str(r.get("project", ""))
        if is_valid_project_name(name):
            c = canonical(name)
            if c not in out:
                out.append(c)
        if len(out) >= top_n:
            break
    return out


def parse_simple_index(doc: dict) -> list[str]:
    projects = doc.get("projects")
    if not isinstance(projects, list):
        raise ValueError("Simple API JSON has no 'projects' list")
    names = {canonical(p["name"]) for p in projects
             if isinstance(p, dict) and is_valid_project_name(str(p.get("name", "")))}
    return sorted(names)


def generate_candidates(
    all_names: list[str],
    references: list[str],
    min_similarity: float = 0.8,
    min_len: int = 4,
    max_candidates: int | None = 300,
    seed: int = 42,
) -> tuple[list[Candidate], int]:
    """Return (sampled candidates, total pool size). Each candidate is assigned its best reference."""
    refs = sorted({canonical(r) for r in references})
    ref_set = set(refs)
    pool: dict[str, Candidate] = {}
    names = [n for n in all_names if n not in ref_set and len(n) >= min_len]
    for ref in refs:
        if len(ref) < min_len:
            continue
        for name, score, _ in process.extract(
            ref, names, scorer=Levenshtein.normalized_similarity, score_cutoff=min_similarity, limit=None
        ):
            prev = pool.get(name)
            if prev is None or score > prev.similarity or (score == prev.similarity and ref < prev.reference):
                pool[name] = Candidate(name, ref, float(score), tuple(classify_edit(name, ref)))
    ordered = [pool[k] for k in sorted(pool)]
    total = len(ordered)
    if max_candidates is not None and total > max_candidates:
        rng = random.Random(seed)
        ordered = sorted(rng.sample(ordered, max_candidates), key=lambda c: c.name)
    return ordered, total


def fetch_snapshot(
    client: PoliteClient, url: str, dest: Path, manifest: Path, schema: str, usage_note: str,
    dataset: str = "real", headers: dict | None = None,
) -> dict:
    res = client.get(url, headers=headers)
    if res.ok:
        write_bytes_atomic(dest, res.content)
    doc = json.loads(res.content) if res.ok else None
    count = None
    if isinstance(doc, dict):
        count = len(doc.get("rows") or doc.get("projects") or [])
    append_manifest(manifest, make_entry(
        dataset=dataset, source_url=url, local_path=dest if res.ok else None,
        content=res.content if res.ok else None, schema=schema, usage_note=usage_note,
        status=res.status if res.status is not None else "ERROR", record_count=count,
        extra={"error": res.error} if res.error else None,
    ))
    if not res.ok:
        raise RuntimeError(f"Failed to fetch {url}: {res.error}")
    return doc

