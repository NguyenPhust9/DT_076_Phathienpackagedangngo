"""Run NVD feed loader on user-provided data/raw/nvd/nvdcve-2.0-modified.json.

Validates SHA256, generates detailed statistics, matches Python/PyPI packages,
distinguishes confident vs uncertain matches, and updates real database/reports.
"""

from __future__ import annotations

import csv
import json
import sqlite3
import sys
from pathlib import Path

# Fix Windows console UTF-8 output
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")

from package_risk.collection.manifest import append_manifest, make_entry
from package_risk.collection.nvd_feed import (
    EXPECTED_FEED_SHA256,
    calculate_sha256,
    filter_python_cves,
    load_nvd_feed,
    store_candidate_mapping,
)


def main() -> int:
    feed_path = Path("data/raw/nvd/nvdcve-2.0-modified.json")
    print("=== NVD FEED LOADER ===")
    print(f"Target file: {feed_path}")

    # 1. Verify existence and SHA256
    if not feed_path.is_file():
        print(f"ERROR: File not found: {feed_path}", file=sys.stderr)
        return 1

    file_size = feed_path.stat().st_size
    print(f"File size: {file_size:,} bytes (~{file_size / (1024*1024):.2f} MB)")

    print("Verifying SHA256 hash...")
    actual_hash = calculate_sha256(feed_path)
    print(f"Calculated SHA256: {actual_hash}")
    print(f"Expected SHA256:   {EXPECTED_FEED_SHA256}")

    if actual_hash.upper() != EXPECTED_FEED_SHA256.upper():
        print("ERROR: SHA256 HASH MISMATCH! STOPPING EXECUTION.", file=sys.stderr)
        return 2

    print("SUCCESS: SHA256 hash matches 100%!")

    # 2. Parse feed and calculate stats
    print("Parsing NVD JSON 2.0 feed...")
    records, stats = load_nvd_feed(feed_path, expected_sha256=EXPECTED_FEED_SHA256)

    print("\n--- THỐNG KÊ TOÀN TẬP NVD FEED ---")
    print(f"Tổng số CVE trong feed:               {stats.total_cves:,}")
    print(f"Khoảng thời gian published:           {stats.published_min}  ->  {stats.published_max}")
    print(f"Khoảng thời gian lastModified:        {stats.modified_min}  ->  {stats.modified_max}")
    print(f"Số CVE có điểm số CVSS:               {stats.count_with_cvss:,} ({stats.count_with_cvss/stats.total_cves*100:.1f}%)")
    print(f"Số CVE có cấu hình CPE:               {stats.count_with_cpe:,} ({stats.count_with_cpe/stats.total_cves*100:.1f}%)")
    print(f"Số CVE chứa từ khóa Python trong CPE: {stats.count_python_cpe:,}")
    print(f"Số CVE chứa từ khóa Python trong desc:{stats.count_python_desc_explicit:,}")

    # 3. Match against known PyPI packages in database
    db_path = Path("data/processed/real/package_risk.db")
    known_packages: set[str] = set()
    project_id_map: dict[str, int] = {}

    if db_path.is_file():
        conn = sqlite3.connect(db_path)
        cur = conn.cursor()
        for pid, name in cur.execute("SELECT id, normalized_name FROM projects").fetchall():
            known_packages.add(name)
            project_id_map[name] = pid
        conn.close()
        print(f"\nĐã tải {len(known_packages)} package từ database nghiên cứu thực tế ({db_path})")

    filter_res = filter_python_cves(records, known_packages=known_packages)
    confident_matches = filter_res["confident"]
    uncertain_matches = filter_res["uncertain"]

    print("\n--- KẾT QUẢ SO KHỚP VỚI HỆ SINH THÁI PYTHON/PYPI ---")
    print(f"Quy tắc 1 (CPE hoặc Python Context rõ ràng): {len(confident_matches)} CVE khớp chắc chắn")
    print(f"Quy tắc 2 (Từ ngữ mơ hồ trong mô tả, không có ngữ cảnh Python): {len(uncertain_matches)} CVE không chắc chắn (giữ nhãn UNCERTAIN)")

    # 4. Lưu CVE khớp vào database SQLite thực tế
    if db_path.is_file():
        conn = sqlite3.connect(db_path)
        cur = conn.cursor()

        # Insert / Upsert into cves table for confident records
        records_by_id = {r.cve_id: r for r in records}
        inserted_cves = 0
        inserted_mappings = 0

        for match_item in confident_matches:
            cid = match_item["cve_id"]
            rec = records_by_id.get(cid)
            if not rec:
                continue

            cur.execute(
                """
                INSERT INTO cves (cve_id, published, modified, status, cvss_version, cvss_score,
                                  cvss_missing_reason, description, references_json, raw_ref)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cve_id) DO UPDATE SET
                    modified=excluded.modified,
                    status=excluded.status,
                    cvss_version=excluded.cvss_version,
                    cvss_score=excluded.cvss_score,
                    cvss_missing_reason=excluded.cvss_missing_reason,
                    description=excluded.description,
                    references_json=excluded.references_json
                """,
                (
                    rec.cve_id,
                    rec.published_str,
                    rec.modified_str,
                    rec.vuln_status,
                    rec.cvss_version,
                    rec.cvss_score,
                    rec.cvss_missing_reason,
                    rec.description,
                    json.dumps(rec.references),
                    f"data/raw/nvd/nvdcve-2.0-modified.json#{rec.cve_id}",
                ),
            )
            inserted_cves += 1

            # Map to projects if matched
            for m in match_item.get("matches", []):
                pkgs = []
                if "product" in m:
                    pkgs = [m["product"]]
                elif "packages" in m:
                    pkgs = m["packages"]

                for p in pkgs:
                    p_norm = p.lower().replace("_", "-")
                    pid = project_id_map.get(p_norm)
                    if pid:
                        store_candidate_mapping(conn, cid, p_norm, pid)
                        inserted_mappings += 1

        conn.commit()
        conn.close()
        print(f"Đã cập nhật SQLite ({db_path}): {inserted_cves} CVEs, {inserted_mappings} ứng viên ánh xạ (CHƯA xác minh).")

    # 5. Export uncertain matches to CSV for audit transparency (không tự bịa nhãn)
    uncertain_csv_path = Path("data/labels/real/cve_mapping_uncertain.csv")
    uncertain_csv_path.parent.mkdir(parents=True, exist_ok=True)
    with open(uncertain_csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["cve_id", "matched_words", "cvss_score", "published", "status", "caveat"])
        for u in uncertain_matches:
            pkgs = ",".join(u["matches"][0].get("packages", []))
            writer.writerow([u["cve_id"], pkgs, u["cvss_score"], u["published"], "UNCERTAIN", u["caveat"]])
    print(f"Đã xuất {len(uncertain_matches)} trường hợp không chắc chắn ra file kiểm định: {uncertain_csv_path}")

    # 6. Save full audit JSON report
    report_path = Path("data/processed/real/nvd_feed_report.json")
    report_data = {
        "source": "https://nvd.nist.gov/vuln/data-feeds",
        "file": str(feed_path),
        "file_size_bytes": file_size,
        "sha256": actual_hash,
        "sha256_match": True,
        "provenance": "User-provided manual download (CVE-Modified feed, JSON 2.0)",
        "download_date": "2026-10-13",
        "total_cves": stats.total_cves,
        "published_min": stats.published_min,
        "published_max": stats.published_max,
        "modified_min": stats.modified_min,
        "modified_max": stats.modified_max,
        "count_with_cvss": stats.count_with_cvss,
        "count_with_cpe": stats.count_with_cpe,
        "confident_matches_count": len(confident_matches),
        "uncertain_matches_count": len(uncertain_matches),
        "sample_confident_matches": confident_matches[:5],
        "sample_uncertain_matches": uncertain_matches[:5],
    }
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report_data, f, indent=2)
    print(f"Báo cáo chi tiết đã lưu tại: {report_path}")

    # 7. Update manifest.jsonl
    manifest_path = Path("data/manifest.jsonl")
    manifest_entry = make_entry(
        dataset="real",
        source_url="https://nvd.nist.gov/vuln/data-feeds (CVE-Modified)",
        local_path=feed_path,
        content=None,
        schema="NVD_CVE 2.0",
        usage_note=(
            "User-provided manual download from https://nvd.nist.gov/vuln/data-feeds "
            "(CVE-Modified JSON 2.0, downloaded 2026-10-13). Public Domain. "
            "Used as the SHA256-checked NVD vulnerability source for the real dataset."
        ),
        status=200,
        record_count=stats.total_cves,
        extra={
            "sha256_verified": True,
            "published_range": f"{stats.published_min} to {stats.published_max}",
            "modified_range": f"{stats.modified_min} to {stats.modified_max}",
            "cvss_count": stats.count_with_cvss,
            "cpe_count": stats.count_with_cpe,
        },
    )
    # Check if already in manifest
    manifest_lines = manifest_path.read_text(encoding="utf-8").splitlines() if manifest_path.is_file() else []
    already_present = any(str(feed_path).replace("\\", "/") in line for line in manifest_lines)
    if not already_present:
        append_manifest(manifest_path, manifest_entry)
        print(f"Đã ghi nhận provenance vào: {manifest_path}")

    print("\nHOÀN THÀNH XỬ LÝ NVD FEED THÀNH CÔNG.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
