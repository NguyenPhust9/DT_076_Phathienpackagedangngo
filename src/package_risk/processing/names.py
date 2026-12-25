"""Name normalization (PEP 503) and name-similarity utilities.

``similarity`` is the normalized Levenshtein similarity of PEP 503-canonical names:
1 - lev(a, b) / max(len(a), len(b)). Exact canonical matches are *not* suspicious.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from packaging.utils import canonicalize_name
from rapidfuzz.distance import OSA, Levenshtein

_VALID_NAME = re.compile(r"^([A-Z0-9]|[A-Z0-9][A-Z0-9._-]*[A-Z0-9])$", re.IGNORECASE)
_HOMOGLYPH_MULTI = (("rn", "m"), ("vv", "w"), ("cl", "d"))
_HOMOGLYPH_SINGLE = str.maketrans({"0": "o", "1": "l", "i": "l", "|": "l", "5": "s"})


class InvalidProjectName(ValueError):
    """Raised for strings that are not valid Python project names (PEP 508)."""


def is_valid_project_name(name: str) -> bool:
    return bool(name) and len(name) <= 200 and bool(_VALID_NAME.match(name))


def canonical(name: str) -> str:
    """PEP 503 normalization; raises InvalidProjectName for invalid input."""
    if not isinstance(name, str) or not is_valid_project_name(name.strip()):
        raise InvalidProjectName(f"Invalid project name: {name!r}")
    return canonicalize_name(name.strip())


def similarity(a: str, b: str) -> float:
    return float(Levenshtein.normalized_similarity(canonical(a), canonical(b)))


def _homoglyph_fold(s: str) -> str:
    for src, dst in _HOMOGLYPH_MULTI:
        s = s.replace(src, dst)
    return s.translate(_HOMOGLYPH_SINGLE)


def classify_edit(candidate: str, reference: str) -> list[str]:
    """Describe how ``candidate`` differs from ``reference`` (explanation only, not a verdict)."""
    c, r = canonical(candidate), canonical(reference)
    if c == r:
        return ["exact"]
    types: list[str] = []
    if c.replace("-", "") == r.replace("-", ""):
        types.append("separator_variation")
    if _homoglyph_fold(c) == _homoglyph_fold(r):
        types.append("homoglyph")
    tokens = c.split("-")
    if (
        r in tokens
        or c.startswith(r + "-") or c.endswith("-" + r)
        or (c.startswith(("py", "python")) and c.removeprefix("python").removeprefix("py").strip("-") == r)
        or (c.startswith(r) and c[len(r):].isdigit())
    ):
        types.append("affix_extension")
    lev = Levenshtein.distance(r, c)
    if OSA.distance(r, c) == 1 and lev == 2:
        types.append("transposition")
    elif lev == 1 and "separator_variation" not in types:
        op = Levenshtein.editops(r, c)[0].tag
        types.append({"insert": "insertion", "delete": "deletion", "replace": "substitution"}[op])
    elif lev >= 2 and not types:
        types.append("multi_edit")
    return types


@dataclass
class ReferenceMatch:
    candidate: str
    reference: str | None
    similarity: float
    edit_types: list[str] = field(default_factory=list)
    is_reference: bool = False


def best_reference(candidate: str, references: list[str]) -> ReferenceMatch:
    """Most similar reference (deterministic tie-break by name). Exact matches -> is_reference."""
    c = canonical(candidate)
    refs = sorted({canonical(r) for r in references})
    if c in refs:
        return ReferenceMatch(c, c, 1.0, ["exact"], is_reference=True)
    best_ref, best_sim = None, -1.0
    for r in refs:
        s = float(Levenshtein.normalized_similarity(c, r))
        if s > best_sim:
            best_ref, best_sim = r, s
    if best_ref is None:
        return ReferenceMatch(c, None, 0.0, [])
    return ReferenceMatch(c, best_ref, best_sim, classify_edit(c, best_ref))

