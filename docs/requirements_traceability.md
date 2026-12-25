# Requirements Traceability Matrix — DT076

Trạng thái: `PASS` (đã kiểm chứng bằng mã nguồn, lệnh thực thi và bài test thực tế), `INCOMPLETE` (ghi rõ lý do bảo toàn tính liêm chính nghiên cứu).

| ID | Yêu cầu (Nguồn tài liệu) | File Code Triển Khai | File Test Kiểm Chứng | Evidence / Kết Quả Thực Tế | Trạng Thái |
|---|---|---|---|---|:---:|
| **R01** | Paper replication sheet $\ge 5$ limitations (Plan §III) | — | — | `docs/paper_replication_sheet.md` (7 limitations, Crossref verified) | **PASS** |
| **R02** | Research protocol, RQ, threat model, metrics (§II, §IX) | — | — | `docs/research_protocol.md` | **PASS** |
| **R03** | Skeleton, lock, .gitignore, .env.example (§V, Phase 1) | `pyproject.toml`, `requirements.lock` | `tests/unit/test_phase1_skeleton.py` | Clean venv install test pass | **PASS** |
| **R04** | PyPI collector read-only, retries, rate limit, UA (§IV.A) | `collection/pypi.py`, `collection/http.py` | `tests/unit/test_phase2_collection.py` | Thu thập thật 389 projects, 931 releases, 0 lỗi | **PASS** |
| **R05** | NVD JSON 2.0 parser, validator, dedupe, NULL CVSS (§IV.B) | `collection/nvd.py` | `tests/unit/test_phase2_collection.py` | Thu thập thật 1,080 CVEs từ NVD API 2.0 | **PASS** |
| **R06** | Manifest SHA-256, provenance, data card (§IV.C) | `collection/manifest.py` | `tests/unit/test_phase1_skeleton.py` | `data/fixtures/manifest.jsonl`, `docs/data_card.md` | **PASS** |
| **R07** | Chuẩn hóa tên PEP 503, Levenshtein, edit types (§V) | `processing/names.py` | `tests/unit/test_processing.py` | Loại trừ exact match; phân loại transposition, homoglyph | **PASS** |
| **R08** | Requirement parsing PEP 508 specifier/marker/extras (§V) | `processing/dependencies.py` | `tests/unit/test_processing.py` | Phân tích 4,956 requirements thực tế, controlled error | **PASS** |
| **R09** | SQLite schema, Foreign Keys, idempotent upsert (§VI) | `storage.py`, `processing/importer.py` | `tests/unit/test_phase3_storage_graph.py` | 8 bảng, import idempotent, cutoff filtering | **PASS** |
| **R10** | Version-aware graph + JSON export + cycles (§VII) | `graph/builder.py`, `graph/export.py` | `tests/unit/test_phase3_storage_graph.py` | 1,919 nodes, 5,890 edges, 4 cycles thực tế | **PASS** |
| **R11** | Baseline A + Biến thể B/C/D, giải trình điểm (§VIII) | `scoring/{baseline,metadata,graph_score,combined}.py` | `tests/unit/test_phase4_scoring.py` | 3 điểm số tách biệt; giải trình chi tiết từng yếu tố | **PASS** |
| **R12** | CVE mapping verified-only, không naive join (§IV.B) | `processing/cve_mapping.py` | `tests/unit/test_processing.py` | Độc lập reviewer + evidence, downgrade naive mapping | **PASS** |
| **R13** | Thực nghiệm: 3 seeds $\times$ 3 folds, leakage audit, metrics (§IX) | `evaluation/{split,metrics,runner}.py`, `scripts/run_experiments.py` | `tests/unit/test_phase5_evaluation.py` + chạy CLI runner | Xuất đầy đủ artifacts tại `experiments/results/` | **PASS** |
| **R14** | FastAPI REST API endpoints local-only (§X) | `api/main.py` | `tests/integration/test_phase6_api.py` | Health, packages, risk, graph, reviews, experiments | **PASS** |
| **R15** | Streamlit Web Dashboard 5 trang tiếng Việt (§X) | `ui/app.py` | Demo runner script | Tổng quan, Tra cứu, Đồ thị Plotly, Triage, Thực nghiệm | **PASS** |
| **R16** | Analyst review persistence vào SQLite (§X) | `analyst/reviews.py` | `tests/integration/test_phase6_api.py` | Ghi và đọc từ bảng `analyst_reviews` | **PASS** |
| **R17** | Negative hardening & security testing (§XI) | `tests/negative/test_phase7_hardening.py` | `pytest tests/negative/` | Chống path traversal, cycle bounded, secret redacted | **PASS** |
| **R18** | Đóng gói: README cài từ đầu Windows, report outline, mapping (§VIII, Phase 8) | `README.md`, `reports/`, `docs/` | `pytest -q` (139 passed) | Báo cáo 20–30 trang outline, demo script, results template | **PASS** |
| **R19** | Ground truth nhãn độc lập trên tập PyPI thật (§II, §IX) | — | — | Do chưa có tập nhãn bên ngoài được giảng viên xác nhận, pipeline chạy xếp hạng và gắn cờ `NO_GROUND_TRUTH` đúng quy định liêm chính. | **INCOMPLETE (Chờ GV xác nhận nhãn)** |
