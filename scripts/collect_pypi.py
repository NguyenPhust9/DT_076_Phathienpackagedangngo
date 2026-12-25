"""Collect REAL PyPI metadata (read-only JSON API; never downloads or installs packages).

Steps:
  1. Reference list: top-N from the public top-pypi-packages snapshot (DECISIONS D-003), hashed in manifest.
  2. Candidate pool: PyPI Simple API project names similar to a reference (D-004), seeded sample.
  3. Project + per-version JSON for references and candidates.

Usage:
    python scripts/collect_pypi.py --dataset real [--top-n 100] [--max-candidates 300] [--max-versions 3]
    python scripts/collect_pypi.py --dataset real --names requests numpy   # only fetch given names
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
import sys
import time

from package_risk.collection.http import client_from_config
from package_risk.collection.manifest import PYPI_USAGE_NOTE, sha256_file
from package_risk.collection.pypi import collect_projects
from package_risk.collection.references import (
    SIMPLE_ACCEPT,
    fetch_snapshot,
    generate_candidates,
    parse_simple_index,
    parse_top_pypi,
)
from package_risk.settings import get_dataset, load_config, utc_now_iso

TOP_NOTE = ("top-pypi-packages public snapshot (hugovk, MIT/CC0 per repository); used only to fix a "
            "predeclared reference list; download counts are not used as features.")


def _read_list(path) -> list[str]:
    return [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.startswith("#")]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", default="real")
    ap.add_argument("--top-n", type=int)
    ap.add_argument("--max-candidates", type=int)
    ap.add_argument("--max-versions", type=int)
    ap.add_argument("--names", nargs="*", help="fetch only these project names")
    ap.add_argument("--refresh", action="store_true", help="re-fetch even if cached")
    ap.add_argument("--rebuild-lists", action="store_true", help="re-create reference/sample lists")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    cfg = load_config()
    ds = get_dataset(cfg, args.dataset)
    if ds.is_demo:
        print("Refusing to collect network data into the DEMO fixture dataset.")
        return 2
    col, net = cfg["collection"], cfg["network"]
    top_n = args.top_n or col["reference_top_n"]
    max_c = args.max_candidates if args.max_candidates is not None else col["max_candidates"]
    max_v = args.max_versions or col["max_versions_per_project"]
    t0 = time.perf_counter()
    report = {"started_at": utc_now_iso(), "dataset": ds.name}

    with client_from_config(cfg) as client:
        if args.names:
            names = args.names
        else:
            if args.rebuild_lists or not ds.references.is_file() or not ds.sample_list.is_file():
                top_path = ds.raw_dir / "references" / "top-pypi-packages.min.json"
                top = fetch_snapshot(client, net["top_pypi_url"], top_path, ds.manifest,
                                     "top-pypi-packages JSON", TOP_NOTE)
                refs = parse_top_pypi(top, top_n)
                ds.references.parent.mkdir(parents=True, exist_ok=True)
                ds.references.write_text(
                    f"# Reference list: top {top_n} of {net['top_pypi_url']}\n"
                    f"# snapshot last_update={top.get('last_update')} sha256={sha256_file(top_path)}\n"
                    f"# collected_at={utc_now_iso()} (fixed before evaluation; DECISIONS D-003)\n"
                    + "\n".join(refs) + "\n", encoding="utf-8")

                simple_path = ds.raw_dir / "references" / "pypi-simple-index.json"
                long_client = client_from_config(cfg)
                long_client._client.timeout = 180  # large single document
                with long_client:
                    simple = fetch_snapshot(long_client, f"{net['pypi_base_url']}/simple/", simple_path,
                                            ds.manifest, "PEP 691 Simple API JSON", PYPI_USAGE_NOTE,
                                            headers={"Accept": SIMPLE_ACCEPT})
                all_names = parse_simple_index(simple)
                cands, pool = generate_candidates(all_names, refs, col["candidate_min_similarity"],
                                                  col["candidate_min_len"], max_c, col["candidate_seed"])
                with open(ds.sample_list.parent / "candidates.csv", "w", encoding="utf-8", newline="") as fh:
                    w = csv.writer(fh, lineterminator="\n")
                    w.writerow(["candidate", "reference", "similarity", "edit_types"])
                    for c in cands:
                        w.writerow([c.name, c.reference, f"{c.similarity:.4f}", "|".join(c.edit_types)])
                ds.sample_list.write_text(
                    f"# Sample list = {len(refs)} references + {len(cands)} candidates sampled (seed "
                    f"{col['candidate_seed']}) from a pool of {pool} Simple-API names with similarity >= "
                    f"{col['candidate_min_similarity']} (index size {len(all_names)}).\n"
                    + "\n".join(sorted(set(refs) | {c.name for c in cands})) + "\n", encoding="utf-8")
                report.update({"simple_index_size": len(all_names), "candidate_pool": pool,
                               "candidates_sampled": len(cands), "references": len(refs)})
            names = _read_list(ds.sample_list)

        rep = collect_projects(names, ds.raw_dir, ds.manifest, client, net["pypi_base_url"], ds.name,
                               max_v, ds.data_cutoff, args.refresh)
        report.update(rep.as_dict())
        report["http_stats"] = client.stats.__dict__
    report["wall_time_s"] = round(time.perf_counter() - t0, 2)
    report["finished_at"] = utc_now_iso()
    out = ds.processed_dir / "collection_report_pypi.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({k: v for k, v in report.items() if k != "errors"}, indent=2))
    print(f"errors: {len(report['errors'])} (details in {out})")
    return 0


if __name__ == "__main__":
    sys.exit(main())

