"""Build the version-aware dependency graph from SQLite and export JSON + stats.

Usage:
    python scripts/build_graph.py --offline [--dataset fixture|real]
"""

from __future__ import annotations

import argparse
import json
import sys
import time

from package_risk import storage
from package_risk.collection.manifest import write_bytes_atomic
from package_risk.graph.builder import build_graph, graph_stats
from package_risk.graph.export import write_graph_json
from package_risk.settings import get_dataset, load_config, utc_now_iso


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dataset", default="fixture")
    ap.add_argument("--offline", action="store_true", help="(always offline)")
    args = ap.parse_args(argv)
    ds = get_dataset(load_config(), args.dataset)
    if not ds.db_path.is_file():
        print(f"Database not found: {ds.db_path}. Run scripts/prepare.py first.")
        return 1
    t0 = time.perf_counter()
    conn = storage.connect(ds.db_path)
    try:
        g = build_graph(conn)
        stats = graph_stats(g, conn)
    finally:
        conn.close()
    meta = {"dataset": ds.name, "evidence_level": ds.evidence_level, "data_cutoff": ds.data_cutoff.isoformat(),
            "demo": ds.is_demo}
    write_graph_json(g, ds.graph_path, meta)
    stats.update(meta)
    stats["build_time_s"] = round(time.perf_counter() - t0, 3)
    stats["generated_at"] = utc_now_iso()
    write_bytes_atomic(ds.graph_stats_path, (json.dumps(stats, indent=2, sort_keys=True) + "\n").encode())
    if ds.is_demo:
        print("*** DEMO DATA (fictional fixture) - not research evidence ***")
    print(json.dumps(stats, indent=2, sort_keys=True))
    print(f"graph -> {ds.graph_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

