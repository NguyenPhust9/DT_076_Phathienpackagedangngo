"""Phase 5 tests: bootstrap intervals, grouped splits and label eligibility."""

from __future__ import annotations

from package_risk.evaluation.metrics import bootstrap_ci_grouped, paired_bootstrap_diff
from package_risk.evaluation.runner import evaluation_labels
from package_risk.evaluation.split import grouped_kfold_splits

# 10 families, each with one positive (p*) and one negative (n*)
POS = [f"p{i}" for i in range(10)]
NEG = [f"n{i}" for i in range(10)]
LABELS = {**dict.fromkeys(POS, "positive"), **dict.fromkeys(NEG, "negative")}
FAMILIES = {name: name[1:] for name in LABELS}


def test_bootstrap_respects_ranking():
    # A perfect ranking has P@5 = 1 in every family resample; a reversed one has 0.
    assert bootstrap_ci_grouped(POS + NEG, LABELS, FAMILIES, k=5)[:2] == (1.0, 1.0)
    assert bootstrap_ci_grouped(NEG + POS, LABELS, FAMILIES, k=5)[:2] == (0.0, 0.0)


def test_paired_difference():
    assert paired_bootstrap_diff(POS + NEG, NEG + POS, LABELS, FAMILIES, k=5) == (1.0, 1.0)
    assert paired_bootstrap_diff(POS + NEG, POS + NEG, LABELS, FAMILIES, k=5) == (0.0, 0.0)


def test_bootstrap_needs_five_families():
    assert bootstrap_ci_grouped(["p1", "n1"], LABELS, FAMILIES, k=5)[:2] == (None, None)


def test_split_families_are_disjoint_and_complete():
    projects = [{"project": n, "reference": f} for n, f in FAMILIES.items()]
    for fold in grouped_kfold_splits(projects, []):
        assert not set(fold.train_families) & set(fold.test_families)
        assert set(fold.train_families) | set(fold.test_families) == set(FAMILIES.values())


def test_only_confirmed_binary_labels_are_evaluated():
    rows = {"a": ("positive", "confirmed"), "b": ("positive", "uncertain"), "c": ("unknown", "confirmed")}
    gt = {k: {"label": lab, "status": st} for k, (lab, st) in rows.items()}
    assert evaluation_labels(gt) == {"a": "positive"}
