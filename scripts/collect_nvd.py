"""Collect REAL NVD CVE records (CVE API 2.0, read-only) and propose UNVERIFIED CVE->PyPI candidates.

* Retrieval: keywordSearch=<reference project name> for the first N reference projects
  (keyword retrieval is incomplete by design - documented limitation).
* Rate limit: 6.5 s between requests without API key (public limit 5 req / 30 s).
* Output ``cve_mapping_candidates.csv`` (repo-URL matches, verified=false) for HUMAN review.
  Only rows copied into ``cve_mappings.csv`` with reviewer/evidence/verified=true are ever used.

Usage:
    python scripts/collect_nvd.py --dataset real [--max-projects 25] [--max-pages 2]
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
import sys
import time

from package_risk.collection.http import client_from_config
from package_risk.collection.nvd import collect_keyword, load_nvd_dir
from package_risk.layout import project_json_path
from package_risk.processing.cve_mapping import MAPPING_FIELDS, candidate_mappings, project_repo_keys
from package_risk.settings import get_dataset, load_config, nvd_api_key, utc_now_iso


def _read_list(path) -> list[str]:
    return [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.startswith("#")]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", default="real")
    ap.add_argument("--max-projects", type=int)
    ap.add_argument("--max-pages", type=int, default=2)
    ap.add_argument("--skip-fetch", action="store_true", help="only rebuild candidate mappings")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    cfg = load_config()
    ds = get_dataset(cfg, args.dataset)
    if ds.is_demo:
        print("Refusing to collect network data into the DEMO fixture dataset.")
        return 2
    if not ds.references.is_file():
        print(f"Reference list missing: {ds.references}. Run scripts/collect_pypi.py first.")
        return 1
    net, col = cfg["network"], cfg["collection"]
    refs = _read_list(ds.references)[: args.max_projects or col["nvd_max_reference_projects"]]
    key = nvd_api_key()
    interval = net["nvd_min_interval_with_key_s"] if key else net["nvd_min_interval_s"]
    t0 = time.perf_counter()
    report = {"started_at": utc_now_iso(), "keywords": refs, "api_key_used": bool(key), "results": []}

    if not args.skip_fetch:
        with client_from_config(cfg, min_interval_s=interval) as client:
            for name in refs:
                r = collect_keyword(name, ds.raw_dir, ds.manifest, client, net["nvd_base_url"], key,
                                    col["nvd_results_per_page"], args.max_pages, ds.name)
                report["results"].append(r)
                print(f"{name}: pages={r['pages']} records={r['records']} total={r['total_results']} "
                      f"errors={r['errors']}")
            report["http_stats"] = client.stats.__dict__

    cves, decisions, errors = load_nvd_dir(ds.raw_dir)
    keys = {}
    for name in _read_list(ds.sample_list) if ds.sample_list.is_file() else refs:
        p = project_json_path(ds.raw_dir, name)
        if p.is_file():
            ks = project_repo_keys(json.loads(p.read_bytes()).get("info") or {})
            if ks:
                keys[name] = ks
    cands = candidate_mappings(cves, keys)
    out = ds.cve_mappings.parent / "cve_mapping_candidates.csv"
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=MAPPING_FIELDS, lineterminator="\n")
        w.writeheader()
        w.writerows(cands)
    if not ds.cve_mappings.is_file():
        with open(ds.cve_mappings, "w", encoding="utf-8", newline="") as fh:
            csv.writer(fh, lineterminator="\n").writerow(MAPPING_FIELDS)  # no verified mapping yet
    report.update({"unique_cves": len(cves), "dedupe_decisions": len(decisions), "parse_errors": errors,
                   "candidate_mappings": len(cands), "projects_with_repo_url": len(keys),
                   "wall_time_s": round(time.perf_counter() - t0, 2), "finished_at": utc_now_iso()})
    rp = ds.processed_dir / "collection_report_nvd.json"
    rp.parent.mkdir(parents=True, exist_ok=True)
    rp.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({k: v for k, v in report.items() if k not in ("results", "keywords")}, indent=2))
    print(f"UNVERIFIED candidate mappings written to {out} (require human review).")
    return 0


if __name__ == "__main__":
    sys.exit(main())

