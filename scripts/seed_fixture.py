"""Generate (or verify) the offline DEMO fixture in data/fixtures/.

Usage:
    python scripts/seed_fixture.py            # (re)write data/fixtures deterministically
    python scripts/seed_fixture.py --check    # verify committed fixture matches the generator
"""

from __future__ import annotations

import argparse
import sys
import tempfile
from pathlib import Path

from package_risk.collection.manifest import read_manifest, verify_manifest
from package_risk.fixtures import write_fixture
from package_risk.settings import PROJECT_ROOT


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="verify instead of writing")
    args = ap.parse_args(argv)
    dest = PROJECT_ROOT / "data" / "fixtures"

    if args.check:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            write_fixture(tmp_root / "data" / "fixtures", root=tmp_root)
            expected = {e.get("local_path"): e.get("sha256")
                        for e in read_manifest(tmp_root / "data" / "fixtures" / "manifest.jsonl")}
        actual = {e.get("local_path"): e.get("sha256") for e in read_manifest(dest / "manifest.jsonl")}
        problems = verify_manifest(dest / "manifest.jsonl")
        if expected != actual:
            problems.append("committed manifest differs from generator output")
        if problems:
            print("FIXTURE CHECK FAILED:\n  " + "\n  ".join(problems))
            return 1
        print(f"Fixture OK: {len(actual)} manifest entries verified (DEMO DATA).")
        return 0

    counts = write_fixture(dest, root=PROJECT_ROOT)
    print("DEMO DATA fixture written to", dest)
    for k, v in counts.items():
        print(f"  {k}: {v}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

