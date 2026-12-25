"""Experiment execution runner (IMPLEMENTATION_PLAN §IX).

Orchestrates:
- 3 seeds [42, 123, 2026] x 3 grouped folds
- Variants: Baseline A, Variant A+graph, Variant B, Variant C, Variant D
- Precision@K, Coverage, Update time benchmarks
- Memory & wall-clock instrumentation
- Strict leakage audit and provenance logging
"""

from __future__ import annotations

import csv
import json
import logging
import platform
import sys
import time
import tracemalloc
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psutil

from package_risk import storage
from package_risk.evaluation.metrics import (
    bootstrap_ci_grouped,
    compute_coverage,
    paired_bootstrap_diff,
    precision_at_k,
)
from package_risk.evaluation.split import assign_families, audit_leakage, grouped_kfold_splits
from package_risk.graph.builder import build_graph
from package_risk.processing.importer import read_name_list
from package_risk.scoring import combined
from package_risk.settings import DatasetConfig, utc_now_iso

log = logging.getLogger(__name__)


def load_ground_truth(labels_csv: Path) -> dict[str, dict[str, str]]:
    """Return map candidate -> row dict {label, status, reviewer, evidence_url}."""
    if not Path(labels_csv).is_file():
        return {}
    out = {}
    with open(labels_csv, encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            cand = r.get("candidate", "").strip().lower()
            if cand:
                out[cand] = {
                    "label": r.get("label", "unknown").strip().lower(),
                    "status": r.get("status", "uncertain").strip().lower(),
                    "reviewer": r.get("reviewer", "").strip(),
                    "evidence_url": r.get("evidence_url", "").strip(),
                }
    return out


def evaluation_labels(ground_truth: dict[str, dict[str, str]]) -> dict[str, str]:
    """Labels usable for metrics: confirmed positive/negative only (DECISIONS D-011)."""
    return {name: row["label"] for name, row in ground_truth.items()
            if row["status"] == "confirmed" and row["label"] in ("positive", "negative")}


def get_system_info() -> dict[str, Any]:
    return {
        "platform": platform.platform(),
        "processor": platform.processor(),
        "python_version": sys.version,
        "cpu_count_logical": psutil.cpu_count(logical=True),
        "cpu_count_physical": psutil.cpu_count(logical=False),
        "total_memory_mb": round(psutil.virtual_memory().total / (1024 * 1024), 2),
    }


def run_experiment(
    ds: DatasetConfig,
    cfg: dict,
    run_id: str | None = None,
    allow_unlabeled: bool = False,
    output_dir: Path | None = None,
) -> Path:
    """Execute evaluation and output artifacts into experiments/results/<run_id>/."""
    run_id = run_id or f"run_{datetime.now(UTC).strftime('%Y%m%d_%H%M%S')}"
    base_out = (output_dir or ds.root / "experiments" / "results") / run_id
    base_out.mkdir(parents=True, exist_ok=True)

    t0_wall = time.perf_counter()
    tracemalloc.start()
    proc = psutil.Process()
    rss_start = proc.memory_info().rss

    # Connect to SQLite and build graph
    conn = storage.connect(ds.db_path)
    try:
        g = build_graph(conn)
        refs = read_name_list(ds.references)
        scores = combined.score_dataset(conn, g, refs, cfg, ds.data_cutoff, persist=True)
    finally:
        conn.close()

    eval_cfg = cfg.get("evaluation", {})
    seeds = eval_cfg.get("seeds", [42, 123, 2026])
    n_folds = eval_cfg.get("n_folds", 3)
    k_vals = eval_cfg.get("k_values", [5, 10, 20])
    variants = eval_cfg.get("variants", ["A", "A+graph", "B", "C", "D"])

    ground_truth = load_ground_truth(ds.labels)
    labels_map = evaluation_labels(ground_truth)

    has_labels = bool(labels_map)
    if not has_labels and not allow_unlabeled:
        raise ValueError(
            f"No confirmed ground-truth labels found in {ds.labels}. "
            "To run ranking and coverage without ground-truth labels, pass --allow-unlabeled."
        )

    # Determine eligible candidates (non-reference projects)
    candidates_all = [p for p in scores if not p["is_reference"]]
    all_eligible_names = [p["project"] for p in candidates_all]
    families_map = assign_families(scores, refs)

    splits = grouped_kfold_splits(candidates_all, refs, n_folds=n_folds, seeds=seeds)

    # Run fold evaluations
    fold_results = []
    leakage_warnings = []
    timings = []

    for split in splits:
        t_fold = time.perf_counter()
        leak_issues = audit_leakage(
            list(split.train_projects),
            list(split.test_projects),
            families_map,
            similarity_warning_thresh=eval_cfg.get("leakage_similarity_warning", 0.95),
        )
        if leak_issues:
            leakage_warnings.extend(
                [f"[Seed {split.seed} Fold {split.fold_idx}] {iss}" for iss in leak_issues]
            )

        test_set = set(split.test_projects)
        test_scores = [p for p in candidates_all if p["project"] in test_set]

        # Evaluate each variant
        for var in variants:
            # Sort test candidates by score for this variant descending
            def sort_key(item: dict, var: str = var) -> tuple[float, float, str]:
                s = item["scores"].get(var, 0.0)
                # Tie-break by typo_score, then name
                return (s, item["typo_score"], item["project"])

            ranked = sorted(test_scores, key=sort_key, reverse=True)
            ranked_names = [p["project"] for p in ranked]

            var_metrics: dict[str, Any] = {
                "seed": split.seed,
                "fold": split.fold_idx,
                "variant": var,
                "test_count": len(ranked_names),
            }

            if has_labels:
                for k in k_vals:
                    res_k = precision_at_k(ranked_names, labels_map, k=k)
                    var_metrics[f"P@{k}"] = res_k.precision
                    var_metrics[f"P@{k}_eff"] = res_k.k_effective
                    var_metrics[f"P@{k}_pos"] = res_k.positives_found
            else:
                for k in k_vals:
                    var_metrics[f"P@{k}"] = "NO_GROUND_TRUTH"

            fold_results.append(var_metrics)

        timings.append({
            "seed": split.seed,
            "fold": split.fold_idx,
            "duration_s": round(time.perf_counter() - t_fold, 4),
        })

    # Coverage metrics
    cov = compute_coverage(all_eligible_names, scores)

    # Global Precision@K and Bootstrap CI per variant
    overall_variant_metrics = {}
    baseline_ranked = [x["project"] for x in sorted(
        candidates_all, key=lambda x: (x["scores"].get("A", 0.0), x["typo_score"]), reverse=True)]
    for var in variants:
        ranked_all = sorted(
            candidates_all,
            key=lambda x: (x["scores"].get(var, 0.0), x["typo_score"]),
            reverse=True,
        )
        ranked_all_names = [x["project"] for x in ranked_all]

        v_summary: dict[str, Any] = {}
        if has_labels:
            for k in k_vals:
                pk = precision_at_k(ranked_all_names, labels_map, k=k)
                low_ci, high_ci, ci_note = bootstrap_ci_grouped(
                    ranked_all_names,
                    labels_map,
                    families_map,
                    k=k,
                    n_iterations=eval_cfg.get("bootstrap_iterations", 1000),
                    ci_level=eval_cfg.get("bootstrap_ci", 0.95),
                )
                v_summary[f"P@{k}"] = pk.precision
                v_summary[f"P@{k}_ci_95"] = [low_ci, high_ci] if low_ci is not None else None
                v_summary[f"P@{k}_ci_note"] = ci_note
                if var != "A":
                    d_low, d_high = paired_bootstrap_diff(
                        ranked_all_names,
                        baseline_ranked,
                        labels_map,
                        families_map,
                        k=k,
                        n_iterations=eval_cfg.get("bootstrap_iterations", 1000),
                        ci_level=eval_cfg.get("bootstrap_ci", 0.95),
                    )
                    v_summary[f"P@{k}_diff_vs_A_ci_95"] = [d_low, d_high] if d_low is not None else None
        else:
            for k in k_vals:
                v_summary[f"P@{k}"] = "NO_GROUND_TRUTH"

        overall_variant_metrics[var] = v_summary

    # Update time measurement: simulate 1 incremental refresh vs full
    t_inc_start = time.perf_counter()
    from package_risk.processing.importer import import_dataset
    # Incremental refresh of 1 changed project
    if all_eligible_names:
        import_dataset(ds, only_projects={all_eligible_names[0]})
    update_time_incremental_s = round(time.perf_counter() - t_inc_start, 4)

    # Profile memory & time
    peak_mem_mb = round(tracemalloc.get_traced_memory()[1] / (1024 * 1024), 2)
    tracemalloc.stop()
    rss_end = proc.memory_info().rss
    rss_peak_mb = round((rss_end - rss_start) / (1024 * 1024), 2)
    total_wall_s = round(time.perf_counter() - t0_wall, 3)

    # Prepare summary output files
    metrics_doc = {
        "dataset": ds.name,
        "evidence_level": ds.evidence_level,
        "run_id": run_id,
        "timestamp_utc": utc_now_iso(),
        "total_projects": len(scores),
        "reference_projects": len(refs),
        "eligible_candidates": len(candidates_all),
        "labeled_ground_truth_count": len(labels_map),
        "labels_excluded_unknown_or_uncertain": len(ground_truth) - len(labels_map),
        "coverage": cov,
        "update_time_incremental_s": update_time_incremental_s,
        "overall_by_variant": overall_variant_metrics,
        "leakage_warnings_count": len(leakage_warnings),
        "benchmarks": {
            "wall_time_s": total_wall_s,
            "tracemalloc_peak_mb": peak_mem_mb,
            "rss_delta_mb": rss_peak_mb,
        },
        "system_info": get_system_info(),
    }

    # 1. metrics.json
    (base_out / "metrics.json").write_text(json.dumps(metrics_doc, indent=2), encoding="utf-8")

    # 2. config.json
    (base_out / "config.json").write_text(
        json.dumps({"dataset": ds.name, "evaluation": eval_cfg, "scoring": cfg["scoring"]}, indent=2),
        encoding="utf-8",
    )

    # 3. system_info.json
    (base_out / "system_info.json").write_text(
        json.dumps(get_system_info(), indent=2), encoding="utf-8"
    )

    # 4. results.csv
    if fold_results:
        with open(base_out / "results.csv", "w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(fold_results[0].keys()))
            writer.writeheader()
            writer.writerows(fold_results)

    # 5. timings.csv
    with open(base_out / "timings.csv", "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=["seed", "fold", "duration_s"])
        writer.writeheader()
        writer.writerows(timings)

    # 6. errors.csv (leakage & schema warnings)
    with open(base_out / "errors.csv", "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["issue_type", "message"])
        for w in leakage_warnings:
            writer.writerow(["leakage_warning", w])

    # 7. ranked_candidates.csv
    ranked_final = sorted(
        candidates_all,
        key=lambda x: (x["scores"].get("C", 0.0), x["scores"].get("D", 0.0)),
        reverse=True,
    )
    with open(base_out / "ranked_candidates.csv", "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow([
            "rank", "project", "reference", "typo_score", "score_A", "score_B", "score_C",
            "score_D_triage", "ground_truth_label", "ground_truth_status",
        ])
        for rank, p in enumerate(ranked_final, start=1):
            name = p["project"]
            gt = ground_truth.get(name, {})
            writer.writerow([
                rank,
                name,
                p["reference"],
                p["typo_score"],
                p["scores"].get("A"),
                p["scores"].get("B"),
                p["scores"].get("C"),
                p["scores"].get("D"),
                gt.get("label", "unlabeled"),
                gt.get("status", "none"),
            ])

    # 8. run.log
    (base_out / "run.log").write_text(
        f"DT076 Experiment Run {run_id}\n"
        f"Dataset: {ds.name} ({ds.evidence_level})\n"
        f"Completed: {utc_now_iso()}\n"
        f"Total Wall Time: {total_wall_s}s\n"
        f"Peak Trace Memory: {peak_mem_mb} MB\n"
        f"Leakage Warnings: {len(leakage_warnings)}\n",
        encoding="utf-8",
    )

    return base_out
