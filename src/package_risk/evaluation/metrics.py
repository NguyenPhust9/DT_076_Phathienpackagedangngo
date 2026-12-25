"""Evaluation metrics: Precision@K, Coverage, Update time, Bootstrap CIs, Ablation.

Formula implementations (docs/research_protocol.md):
- Precision@K = (# true positive in top-K labeled candidates) / min(K, # labeled candidates evaluated)
  Candidates with label "unknown" or unlabeled are excluded from the denominator.
- Coverage:
  * name_coverage = # scored / # eligible candidates
  * metadata_coverage = # candidates where metadata_unknown_weight_fraction == 0 / # eligible
  * graph_coverage = # candidates where graph_indicators has no UNKNOWN / # eligible
  * cve_evidence_coverage = # candidates with verified CVE mapping / # eligible
- Bootstrap 95% CI (1000 resamples grouped by family).
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass


@dataclass
class PrecisionAtKResult:
    k: int
    precision: float | None
    k_effective: int
    positives_found: int
    support_labeled: int
    note: str = ""


def precision_at_k(
    ranked_candidates: list[str],
    labels_map: dict[str, str],
    k: int = 5,
) -> PrecisionAtKResult:
    """Compute Precision@K over evaluated candidates having ground-truth label in {positive, negative}."""
    # Filter only candidates that have known binary labels
    labeled_top: list[str] = []
    for c in ranked_candidates:
        lab = labels_map.get(c)
        if lab in ("positive", "negative"):
            labeled_top.append(c)
        if len(labeled_top) >= k:
            break

    k_eff = len(labeled_top)
    if k_eff == 0:
        return PrecisionAtKResult(
            k=k,
            precision=None,
            k_effective=0,
            positives_found=0,
            support_labeled=0,
            note="No labeled candidates in top-K",
        )

    positives = sum(1 for c in labeled_top if labels_map.get(c) == "positive")
    prec = positives / float(k_eff)
    note = f"K_effective={k_eff} (target K={k})" if k_eff < k else "Full K"

    return PrecisionAtKResult(
        k=k,
        precision=round(prec, 4),
        k_effective=k_eff,
        positives_found=positives,
        support_labeled=k_eff,
        note=note,
    )


def compute_coverage(
    all_eligible: list[str],
    scores: list[dict],
) -> dict[str, float]:
    """Compute coverage dimensions for eligible candidates (non-reference)."""
    n_eligible = len(all_eligible)
    if n_eligible == 0:
        return {
            "name_coverage": 0.0,
            "metadata_coverage": 0.0,
            "graph_coverage": 0.0,
            "cve_evidence_coverage": 0.0,
        }

    by_name = {s["project"]: s for s in scores}
    n_scored = sum(1 for p in all_eligible if p in by_name and by_name[p].get("typo_score") is not None)
    n_meta_full = sum(
        1 for p in all_eligible if p in by_name and (by_name[p].get("metadata") or {}).get("unknown_weight_fraction") == 0.0
    )
    n_graph_full = sum(
        1 for p in all_eligible if p in by_name and (by_name[p].get("graph") or {}).get("unknown_weight_fraction") == 0.0
    )
    n_cve = sum(
        1 for p in all_eligible if p in by_name and (by_name[p].get("vulnerability") or {}).get("status") != "NO_VERIFIED_MAPPING"
    )

    return {
        "name_coverage": round(n_scored / n_eligible, 4),
        "metadata_coverage": round(n_meta_full / n_eligible, 4),
        "graph_coverage": round(n_graph_full / n_eligible, 4),
        "cve_evidence_coverage": round(n_cve / n_eligible, 4),
    }


def bootstrap_ci_grouped(
    candidates_ranked: list[str],
    labels_map: dict[str, str],
    families_map: dict[str, str],
    k: int = 10,
    n_iterations: int = 1000,
    ci_level: float = 0.95,
    seed: int = 42,
) -> tuple[float | None, float | None, str]:
    """Percentile bootstrap CI for Precision@K, resampling whole reference families.

    ``candidates_ranked`` must be in rank order (best first). Every resample is put back into that
    order before Precision@K is computed; otherwise "top-K" would depend on the random family order.
    """
    estimates, note = _bootstrap_estimates(
        [candidates_ranked], labels_map, families_map, k, n_iterations, seed)
    if not estimates:
        return None, None, note
    low, high = _percentile_interval([e[0] for e in estimates], ci_level)
    return low, high, f"{int(ci_level*100)}% bootstrap CI ({n_iterations} samples)"


def paired_bootstrap_diff(
    ranked_variant: list[str],
    ranked_baseline: list[str],
    labels_map: dict[str, str],
    families_map: dict[str, str],
    k: int = 10,
    n_iterations: int = 1000,
    ci_level: float = 0.95,
    seed: int = 42,
) -> tuple[float | None, float | None]:
    """CI of P@K(variant) - P@K(baseline) on the SAME resampled families."""
    estimates, _ = _bootstrap_estimates(
        [ranked_variant, ranked_baseline], labels_map, families_map, k, n_iterations, seed)
    if not estimates:
        return None, None
    return _percentile_interval([v - b for v, b in estimates], ci_level)


def _percentile_interval(values: list[float], ci_level: float) -> tuple[float, float]:
    ordered = sorted(values)
    alpha = (1.0 - ci_level) / 2.0
    low_idx = int(math.floor(alpha * len(ordered)))
    high_idx = min(int(math.ceil((1.0 - alpha) * len(ordered))) - 1, len(ordered) - 1)
    return round(ordered[low_idx], 4), round(ordered[high_idx], 4)


def _bootstrap_estimates(
    rankings: list[list[str]],
    labels_map: dict[str, str],
    families_map: dict[str, str],
    k: int,
    n_iterations: int,
    seed: int,
) -> tuple[list[tuple[float, ...]], str]:
    """One tuple of P@K values (one per ranking) for each family resample."""
    # Group candidates by family
    fam_to_cands: dict[str, list[str]] = {}
    for c in rankings[0]:
        fam = families_map.get(c, c)
        fam_to_cands.setdefault(fam, []).append(c)

    unique_fams = sorted(fam_to_cands.keys())
    if len(unique_fams) < 5:
        return [], "Too few families for reliable bootstrap (<5)"

    rng = random.Random(seed)
    positions = [{c: i for i, c in enumerate(r)} for r in rankings]
    estimates: list[tuple[float, ...]] = []

    for _ in range(n_iterations):
        sample_fams = [rng.choice(unique_fams) for _ in range(len(unique_fams))]
        sample_cands: list[str] = []
        for fam in sample_fams:
            sample_cands.extend(fam_to_cands[fam])

        values = [precision_at_k(sorted(sample_cands, key=pos.__getitem__), labels_map, k).precision
                  for pos in positions]
        if all(v is not None for v in values):
            estimates.append(tuple(values))

    if not estimates:
        return [], "Insufficient labeled samples across iterations"
    return estimates, ""
