"""Baseline A: normalized Levenshtein similarity to a fixed, predeclared reference list.

typo_score = max_r (1 - lev(c, r) / max(|c|, |r|)) over PEP 503-canonical names, r != c.
* Exact canonical match with a reference -> score 0, ``is_reference`` (not suspicious).
* ``is_candidate`` = typo_score >= gate (a candidate for REVIEW, never a verdict).
"""

from __future__ import annotations

from package_risk.processing.names import best_reference

FORMULA = "typo_score = max_r [1 - Levenshtein(c, r) / max(len(c), len(r))], PEP 503 names, r != c"


def typo_score(name: str, references: list[str], gate: float = 0.7, short_name_len: int = 4) -> dict:
    m = best_reference(name, references)
    if m.is_reference:
        return {"typo_score": 0.0, "reference": m.reference, "similarity": 1.0, "edit_types": ["exact"],
                "is_reference": True, "is_candidate": False, "short_name": len(m.candidate) <= short_name_len,
                "reason": "exact normalized reference name: not a typosquatting candidate", "formula": FORMULA}
    return {
        "typo_score": round(m.similarity, 6),
        "reference": m.reference,
        "similarity": round(m.similarity, 6),
        "edit_types": m.edit_types,
        "is_reference": False,
        "is_candidate": m.similarity >= gate,
        "short_name": len(m.candidate) <= short_name_len,
        "reason": (f"similar to reference '{m.reference}' ({', '.join(m.edit_types)})"
                   if m.similarity >= gate else f"below gate {gate}"),
        "formula": FORMULA,
    }

