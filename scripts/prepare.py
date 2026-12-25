"""Import a raw snapshot into SQLite and write a missingness report.

Usage:
    python scripts/prepare.py --offline                 # DEMO fixture (default dataset)
    python scripts/prepare.py --offline --dataset real  # real snapshot already collected
    python scripts/prepare.py --offline --only httpkit  # incremental refresh of one project
Network is never used by this script (``--offline`` is accepted for plan compatibility).
"""

from __future__ import annotations

import argparse
import json
import sys
import time

from package_risk import storage
from package_risk.collection.manifest import write_bytes_atomic
from package_risk.processing.importer import import_dataset
from package_risk.settings import get_dataset, load_config, utc_now_iso

PROJECT_FIELDS = ["summary", "author", "author_email", "license", "home_page"]


def missingness_report(conn) -> dict:
    n = conn.execute("SELECT COUNT(*) FROM projects").fetchone()[0] or 1
    rep = {"projects": n, "project_field_missing_fraction": {}}
    for f in PROJECT_FIELDS:
        miss = conn.execute(f"SELECT COUNT(*) FROM projects WHERE {f} IS NULL OR TRIM({f})=''").fetchone()[0]  # noqa: S608
        rep["project_field_missing_fraction"][f] = round(miss / n, 4)
    miss = conn.execute("SELECT COUNT(*) FROM projects WHERE urls_json IS NULL OR urls_json='{}'").fetchone()[0]
    rep["project_field_missing_fraction"]["project_urls"] = round(miss / n, 4)
    rep["release_deps_metadata_status"] = {r[0]: r[1] for r in conn.execute(
        "SELECT deps_metadata_status, COUNT(*) FROM releases GROUP BY 1 ORDER BY 1")}
    rep["releases_yanked_unknown"] = conn.execute("SELECT COUNT(*) FROM releases WHERE yanked IS NULL").fetchone()[0]
    rep["releases_version_not_pep440"] = conn.execute(
        "SELECT COUNT(*) FROM releases WHERE version_normalized IS NULL").fetchone()[0]
    rep["cves_cvss_null"] = conn.execute("SELECT COUNT(*) FROM cves WHERE cvss_score IS NULL").fetchone()[0]
    rep["cvss_null_reasons"] = {r[0]: r[1] for r in conn.execute(
        "SELECT cvss_missing_reason, COUNT(*) FROM cves WHERE cvss_score IS NULL GROUP BY 1 ORDER BY 1")}
    rep["import_issues_by_kind"] = {r[0]: r[1] for r in conn.execute(
        "SELECT kind, COUNT(*) FROM import_issues GROUP BY 1 ORDER BY 1")}
    rep["note"] = "Missing values are UNKNOWN; they are never imputed as safe or malicious."
    return rep


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", default="fixture")
    ap.add_argument("--offline", action="store_true", help="(always offline)")
    ap.add_argument("--only", nargs="*", help="incremental: re-import only these projects")
    args = ap.parse_args(argv)
    ds = get_dataset(load_config(), args.dataset)
    if ds.is_demo:
        print("*** DEMO DATA (fictional fixture) - not research evidence ***")
    t0 = time.perf_counter()
    rep = import_dataset(ds, set(args.only) if args.only else None)
    elapsed = time.perf_counter() - t0
    conn = storage.connect(ds.db_path)
    try:
        miss = missingness_report(conn)
        miss.update({"dataset": ds.name, "evidence_level": ds.evidence_level,
                     "data_cutoff": ds.data_cutoff.isoformat(), "generated_at": utc_now_iso()})
        counts = storage.counts(conn)
    finally:
        conn.close()
    write_bytes_atomic(ds.processed_dir / "missingness_report.json",
                       (json.dumps(miss, indent=2, sort_keys=True) + "\n").encode())
    print(json.dumps({"import": rep.as_dict(), "db_counts": counts, "elapsed_s": round(elapsed, 3),
                      "db": str(ds.db_path)}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

