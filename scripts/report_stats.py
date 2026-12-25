"""In số liệu bổ sung dùng trong báo cáo Word (chỉ đọc; không ghi DB hay kết quả).

Usage:
    python scripts/report_stats.py <run_id fixture> <run_id real>
"""

from __future__ import annotations

import csv
import json
import sqlite3
import statistics as st
import sys
from collections import Counter

from package_risk.settings import PROJECT_ROOT, get_dataset, load_config

RESULTS = PROJECT_ROOT / "experiments" / "results"


def read_csv(run_id: str, name: str) -> list[dict]:
    with open(RESULTS / run_id / name, encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def fold_summary(run_id: str) -> dict:
    """Trung bình P@5 theo fold của từng seed, rồi trung bình và độ lệch chuẩn qua các seed."""
    groups: dict[tuple[str, str], list[float]] = {}
    for r in read_csv(run_id, "results.csv"):
        groups.setdefault((r["variant"], r["seed"]), []).append(float(r["P@5"]))
    out: dict[str, dict] = {}
    for (variant, seed), vals in groups.items():
        out.setdefault(variant, {})[seed] = round(st.mean(vals), 4)
    for variant, seeds in out.items():
        vals = list(seeds.values())
        out[variant] = {**seeds, "mean": round(st.mean(vals), 4), "sd": round(st.stdev(vals), 4)}
    return out


def ranking_shift(run_id: str) -> dict:
    rows = read_csv(run_id, "ranked_candidates.csv")
    orders = {}
    for col in ("score_A", "score_B", "score_C", "score_D_triage"):
        orders[col] = [r["project"] for r in sorted(
            rows, key=lambda r: (float(r[col]), float(r["typo_score"])), reverse=True)]
    base = orders["score_A"]
    return {
        "candidates": len(rows),
        "distinct_values": {c: len({r[c] for r in rows}) for c in orders},
        "median": {c: round(st.median(float(r[c]) for r in rows), 4) for c in orders},
        "max": {c: max(float(r[c]) for r in rows) for c in orders},
        "overlap_with_A": {f"top{k}": {c: len(set(base[:k]) & set(o[:k])) for c, o in orders.items()}
                           for k in (10, 20, 50)},
    }


def indicator_counts() -> dict:
    ds = get_dataset(load_config(), "real")
    conn = sqlite3.connect(f"file:{ds.db_path.as_posix()}?mode=ro", uri=True)
    counts: dict[str, Counter] = {}
    try:
        for (raw,) in conn.execute("""SELECT explanation_json FROM risk_scores s JOIN projects p ON p.id=s.project_id
                                      WHERE score_type='triage_priority' AND is_reference=0"""):
            doc = json.loads(raw)
            for group in ("metadata", "graph"):
                for name, value in doc[group]["indicators"].items():
                    counts.setdefault(f"{group}.{name}", Counter())[str(value)] += 1
    finally:
        conn.close()
    return {k: dict(v) for k, v in counts.items()}


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    print(json.dumps({"fixture_folds": fold_summary(sys.argv[1]), "real_ranking": ranking_shift(sys.argv[2]),
                      "real_indicators": indicator_counts()}, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
