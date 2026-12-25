"""Dataset splitting and leakage prevention (IMPLEMENTATION_PLAN §IX).

Rules:
* Grouped by "family": each candidate is assigned to the reference project family it resembles most.
  No family may appear in both train and test.
* Fix seeds: [42, 123, 2026] for 3 independent evaluations of the grouped splits.
* Leakage audit checks:
  1. Family overlap between train and test is strictly 0.
  2. Pairwise Levenshtein similarity >= 0.95 across train and test partitions produces a warning.
  3. No feature reads labels.
  4. All features strictly respect the dataset snapshot cutoff.
"""

from __future__ import annotations

import logging
import random
from dataclasses import dataclass

from package_risk.processing.names import similarity

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class SplitFold:
    seed: int
    fold_idx: int
    train_projects: tuple[str, ...]
    test_projects: tuple[str, ...]
    train_families: tuple[str, ...]
    test_families: tuple[str, ...]


def assign_families(projects: list[dict], references: list[str]) -> dict[str, str]:
    """Map each project name to its reference family. Reference projects belong to their own family."""
    ref_set = set(references)
    families = {}
    for p in projects:
        name = p["project"]
        if name in ref_set:
            families[name] = name
        else:
            ref = p.get("reference") or (p.get("typo") or {}).get("reference")
            families[name] = ref if ref else name
    return families


def grouped_kfold_splits(
    projects: list[dict],
    references: list[str],
    n_folds: int = 3,
    seeds: list[int] | None = None,
) -> list[SplitFold]:
    """Generate deterministic grouped folds across multiple seeds."""
    seeds = seeds or [42, 123, 2026]
    families_map = assign_families(projects, references)

    # Group projects by family
    family_to_projs: dict[str, list[str]] = {}
    for p in sorted(projects, key=lambda x: x["project"]):
        name = p["project"]
        fam = families_map[name]
        family_to_projs.setdefault(fam, []).append(name)

    unique_families = sorted(family_to_projs.keys())
    splits: list[SplitFold] = []

    for seed in seeds:
        rng = random.Random(seed)
        shuffled_fams = list(unique_families)
        rng.shuffle(shuffled_fams)

        # Distribute families evenly across folds
        folds_fams: list[list[str]] = [[] for _ in range(n_folds)]
        for i, fam in enumerate(shuffled_fams):
            folds_fams[i % n_folds].append(fam)

        for fold_idx in range(n_folds):
            test_fams = sorted(folds_fams[fold_idx])
            train_fams = sorted([f for i, f_list in enumerate(folds_fams) if i != fold_idx for f in f_list])

            test_p = sorted([p for fam in test_fams for p in family_to_projs[fam]])
            train_p = sorted([p for fam in train_fams for p in family_to_projs[fam]])

            splits.append(
                SplitFold(
                    seed=seed,
                    fold_idx=fold_idx,
                    train_projects=tuple(train_p),
                    test_projects=tuple(test_p),
                    train_families=tuple(train_fams),
                    test_families=tuple(test_fams),
                )
            )

    return splits


def audit_leakage(
    train_projects: list[str],
    test_projects: list[str],
    families_map: dict[str, str],
    similarity_warning_thresh: float = 0.95,
) -> list[str]:
    """Return list of leakage warnings/errors between train and test partitions."""
    issues = []
    train_set = set(train_projects)
    test_set = set(test_projects)

    # 1. Exact overlap check
    overlap = train_set & test_set
    if overlap:
        issues.append(f"CRITICAL: Exact project overlap between train and test: {sorted(overlap)}")

    # 2. Family overlap check
    train_fams = {families_map.get(p, p) for p in train_set}
    test_fams = {families_map.get(p, p) for p in test_set}
    fam_overlap = train_fams & test_fams
    if fam_overlap:
        issues.append(f"CRITICAL: Family overlap between train and test: {sorted(fam_overlap)}")

    # 3. High similarity cross-check
    for tp in sorted(test_set):
        for trp in sorted(train_set):
            sim = similarity(tp, trp)
            if sim >= similarity_warning_thresh and tp != trp:
                issues.append(
                    f"WARNING: High name similarity ({sim:.3f}) between test '{tp}' and train '{trp}'"
                )

    return issues
