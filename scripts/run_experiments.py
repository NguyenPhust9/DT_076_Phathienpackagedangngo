"""CLI script to run DT076 experiments across 3 seeds x 3 folds with ablation and leakage checks.

Usage:
    python scripts/run_experiments.py --dataset fixture
    python scripts/run_experiments.py --dataset real --allow-unlabeled
"""

from __future__ import annotations

import argparse
import json
import sys

from package_risk.evaluation.runner import run_experiment
from package_risk.settings import get_dataset, load_config


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dataset", default="fixture", choices=["fixture", "real"])
    ap.add_argument("--run-id", default=None, help="Custom run identifier")
    ap.add_argument(
        "--allow-unlabeled",
        action="store_true",
        help="Allow running without ground-truth labels (outputs ranking and coverage; flags NO_GROUND_TRUTH)",
    )
    args = ap.parse_args(argv)

    cfg = load_config()
    ds = get_dataset(cfg, args.dataset)

    if ds.is_demo:
        print("=" * 70)
        print("ATTENTION: Running on DEMO DATA (fictional fixture).")
        print("Output artifacts are flagged DEMO_ONLY and are NOT research findings.")
        print("=" * 70)

    try:
        out_dir = run_experiment(
            ds=ds,
            cfg=cfg,
            run_id=args.run_id,
            allow_unlabeled=args.allow_unlabeled,
        )
    except ValueError as exc:
        print(f"EXPERIMENT BLOCKED: {exc}", file=sys.stderr)
        return 1

    metrics_file = out_dir / "metrics.json"
    if metrics_file.is_file():
        metrics = json.loads(metrics_file.read_text(encoding="utf-8"))
        print("\n=== EXPERIMENT SUMMARY ===")
        print(f"Run directory: {out_dir}")
        print(f"Dataset: {metrics['dataset']} ({metrics['evidence_level']})")
        print(f"Candidates evaluated: {metrics['eligible_candidates']}")
        print(f"Coverage: {metrics['coverage']}")
        print(f"Incremental update time: {metrics['update_time_incremental_s']}s")
        print(f"Wall time: {metrics['benchmarks']['wall_time_s']}s")
        print(f"Peak memory: {metrics['benchmarks']['tracemalloc_peak_mb']} MB")
        print("Overall Precision@K by variant:")
        for var, v_metrics in metrics["overall_by_variant"].items():
            print(f"  Variant {var}: {v_metrics}")

    return 0


if __name__ == "__main__":
    sys.exit(main())

