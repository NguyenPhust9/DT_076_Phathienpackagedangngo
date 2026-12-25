# DT076 — KẾ HOẠCH TRIỂN KHAI CHI TIẾT CHO AI CODING AGENT

Phiên bản: 1.0 | Ngày lập: 2026-10-11 | Loại: specification và acceptance plan, KHÔNG PHẢI kết quả nghiên cứu

## I. Thông tin và phạm vi
- Tên: Phát hiện package dependency đáng ngờ bằng metadata và graph.
- Hệ sinh thái: PyPI/Python, chỉ metadata công khai và feed công khai. Local-only MVP, không quét mục tiêu thật.
- Đối tượng: project(package), releases(package versions), dependency requirements, CVE records, review labels.
- Quy mô mục tiêu chạy thử: 300–1.000 packages, 3–5 versions/package nếu dữ liệu/phần cứng cho phép; mở rộng có điều kiện. Số này là đề xuất, không phải requirement nguyên gốc.
- Kết quả mong đợi: mã nguồn, API, web dashboard, graph, risk ranking, dataset provenance, tests, 3-run evaluation, paper mapping, report 20–30 trang theo quy định môn học.
- Out of scope: deep learning, malware execution, scanning hosts/domains, active vulnerability exploitation, cross-registry matching đa hệ sinh thái, production cloud.

## II. Câu hỏi và giả thuyết nghiên cứu
- RQ1: Xếp hạng độ giống tên giúp phát hiện ứng viên typosquatting thế nào trên dữ liệu đã được gán nhãn độc lập?
- RQ2: Metadata và graph features có làm tăng Precision@K so với baseline string similarity không?
- RQ3: Tín hiệu verified CVE tác động thế nào đến triage/coverage/update time? Không đánh đồng CVE risk với typosquatting.
- H1: mô hình + metadata/graph tăng Precision@K trên bộ test cố định. Chỉ kết luận nếu thực nghiệm hỗ trợ.
- Đối tượng đánh giá: positive examples đã xác minh nguồn gốc; negatives được kiểm chứng và ghi tính bất định; synthetic typo samples dùng riêng để smoke tests, KHÔNG làm bằng chứng malware detection.

## III. Paper nền: đọc chính xác, không ngoại suy
- DOI: https://doi.org/10.1093/cybsec/tyae032
- Title: Measuring the size and severity of the integrated cyber attack surface across US county governments.
- Journal of Cybersecurity, published 2025-01-17. Nghiên cứu đo exposure Internet-facing county-government systems, không phải dependency graph/typosquatting.
- Artifact bắt buộc `docs/paper_replication_sheet.md`: bibliographic entry; câu hỏi; giả định; data scope; pipeline mỗi bước; metrics; actual paper numbers with quotes/pages; những gì replicable; những gì chỉ là adaptation; mapping paper-to-project; ít nhất 5 limitations/điểm cần tái lập; ambiguity logs.
- Không tự tuyên bố tác giả chia sẻ raw dataset hoặc code. Nếu không tìm thấy -> ghi NOT_AVAILABLE và bằng chứng tìm kiếm.
- Nguồn chính: https://academic.oup.com/cybersecurity/article/11/1/tyae032/7959399 hoặc DOI. Trích đúng số liệu khi đã đọc; không sao chép đoạn dài.
- Đối chiếu: OSINT acquisition → public metadata; surface entities → package/version/dep; CVE severity → known vulnerability evidence; size/diversity → graph characteristics; KHÔNG so sánh trực tiếp metric hai miền.

## IV. Data sources / ethics
### A. PyPI
- Docs: https://docs.pypi.org/api/json/
- Endpoints metadata read-only: `/pypi/{project}/json`, `/pypi/{project}/{version}/json`.
- Lưu raw JSON + retrieval ISO UTC, source URL, status, SHA256, response schema sampling, license/ToS note.
- Không giả sử mọi project có metadata đầy đủ. Không dùng `downloads` từ PyPI JSON như lượt tải thực (deprecated).
- Registry API chỉ là metadata, không download/install packages; nếu cần core metadata, không chạy setup.py.
- Sample list được version-control kèm xuất xứ; xác định trusted list trước evaluation, không dùng popularity giả định.

### B. NVD
- Data feeds: https://nvd.nist.gov/vuln/data-feeds
- Ưu tiên NVD CVE JSON 2.0 APIs hoặc feeds; ghi timestamp, feed name, SHA256 calculated, meta SHA256 (nếu có), schema info, retrieved headers nếu có.
- NVD có thể cung cấp CPE, CVSS, versions; NVD không cung cấp nhãn 'malicious typosquatting'.
- CVE→PyPI link chỉ khi mapping thủ công xác nhận hoặc nguồn authoritative. Lưu `mapping_evidence`, `confidence`, `reviewer`, `date`, `affected_version_range`; ambiguous→UNKNOWN. Không join naive chỉ bằng exact name.
- Không trộn các bản ghi trùng `cve.id` mà không xét `lastModified`; log dedupe policy.
- Không gán CVSS thiếu bằng 0; lưu NULL và missing reason.

### C. Provenance / legal
- `data/manifest.jsonl`: source URL, collected_at, sha256, size, document/schema version, usage conditions/access date, local path, record count.
- `docs/data_card.md`: sampling, inclusion/exclusion, label definition, license/terms/restrictions, completeness, bias, snapshots, security.
- Không commit API keys, tokens, private identifiers hoặc data không có quyền chia sẻ. `.env.example`, `.gitignore`.

## V. Kiến trúc và cấu trúc thư mục
```
project/
  README.md  STATUS.md  DECISIONS.md  pyproject.toml  uv.lock(or requirements.lock)  .env.example  .gitignore
  configs/default.yaml  configs/experiment.yaml
  data/raw/.gitkeep  data/interim/.gitkeep  data/processed/.gitkeep
  data/fixtures/  data/labels/  data/manifest.jsonl
  src/package_risk/
    __init__.py  settings.py  schemas.py  storage.py
    collection/pypi.py  collection/nvd.py  collection/manifest.py
    processing/names.py  processing/dependencies.py  processing/cve_mapping.py
    graph/builder.py  graph/features.py  graph/export.py
    scoring/baseline.py  scoring/metadata.py  scoring/graph_score.py  scoring/combined.py
    analyst/reviews.py  evaluation/split.py  evaluation/metrics.py  evaluation/runner.py
    api/main.py  ui/app.py
  scripts/seed_fixture.py  scripts/collect_pypi.py  scripts/collect_nvd.py  scripts/prepare.py
  scripts/build_graph.py  scripts/run_experiments.py  scripts/export_results.py
  tests/unit/  tests/integration/  tests/negative/
  experiments/results/  docs/  reports/  assets/
```
- Stack: Python 3.11+, FastAPI, Pydantic, requests/httpx, SQLite/SQLAlchemy, NetworkX, packaging, RapidFuzz, Pandas, Streamlit, pytest, Ruff; Matplotlib/Plotly khi hợp lý.
- Offline fixture must be runnable on Windows 10/11 without Docker; optional Dockerfile only after MVP.
- Semantic version parsing use `packaging.version`; requirements use `packaging.requirements.Requirement` including specifier, markers, extras; PEP 503 normalizing names using `packaging.utils.canonicalize_name`.
- Avoid hard-coded package names or CVE for production scoring.

## VI. Database entities and constraints
Tables:
1. `projects`: normalized_name unique, original_name, summary, urls_json, metadata_timestamp, source_id.
2. `releases`: id, project_id, version_raw, version_normalized, released_at nullable, yanked flag nullable, metadata_source_id; unique project_id + version_raw.
3. `dependency_requirements`: id, from_release_id, target_project_id nullable, target_name_normalized, raw_requirement, specifier, marker, extras, parsed_ok, parse_error.
4. `cves`: cve_id primary, published, modified, status, cvss_version, cvss_score nullable, raw_ref.
5. `cve_mappings`: cve_id, project_id/release/range, evidence_source, reviewer, verified boolean, confidence, recorded_at.
6. `risk_scores`: release_id or project_id, score_type, model_version, score, calculated_at, explanation_json, data_cutoff.
7. `analyst_reviews`: candidate_id, label (positive/negative/unknown), evidence_url, reviewer, reviewed_at, notes.
8. `data_sources`: source URL, acquired_at, sha256, schema, usage_note, artifact_path.
- SQLite migrations or idempotent create schema; foreign keys active; deterministic upserts.

## VII. Graph semantics
- Nodes: `project:{normalized_name}`, `release:{normalized_name}@{version}`; optionally `cve:CVE-...` for validated mapping.
- Edges: `HAS_RELEASE(project→release)`, `DEPENDS_ON_REQUIREMENT(release→project)` with specifier, extras, marker, optional flag; `AFFECTED_BY` only verified CVE mapping.
- Never misrepresent requirement edge as a resolved exact release. If resolution is not implemented, explain unresolved range.
- Features: in/out degree by type, number of direct dependencies, depth-limited reachable packages, dependency fan-out, fraction of missing metadata, vulnerability-bearing reachable nodes if verified. Avoid cyclic traversal loops and cap growth.
- Deterministic graph export to JSON suitable for Streamlit/Plotly; labels must display node/edge types.

## VIII. Models
- Baseline A: normalized Levenshtein similarity to a fixed, predeclared reference list; exact normalized name is not suspicious. Distinguish 1-character transpositions, insertion/deletion, homoglyph (optional) and benign forks; flag is candidate for review only.
- Variant B: baseline + documented metadata indicators (`age_available`, author metadata completeness, suspicious URL patterns ONLY with explicit defensible rationale). Missing is UNKNOWN, never auto malicious.
- Variant C: + graph features, defined and normalized consistently; no labels used during feature construction.
- Variant D: + verified CVE, preferably separate known-vulnerability severity and triage priority; preserve independent `typo_score`.
- Configurable weights (not assumed optimal); calibrate thresholds on train/validation, then freeze before test; report ablation.
- Score explanations show inputs, source, date, missingness, similar reference package, version constraints and score formula. No unsupported malicious verdicts.

## IX. Evaluation protocol
- Ground-truth label protocol: 2-way confirmed/uncertain; link to evidence, reviewer, collection date, disputed resolution. Synthetic typos are a separate test set.
- Leakage controls: group by target typo family/reference project, avoid highly similar name/version across train and test; maintain historical snapshot cutoff so no future metadata, CVEs or labels influence earlier predictions.
- Fix three seeds e.g. 42, 123, 2026 for stochastic sampling; if deterministic method has no variability, use independent grouped folds or temporal splits (do not pretend repeated identical evaluations are independent).
- Evaluate common fixed labeled test set, group disjoint; report support, prevalence, label uncertainty; do not optimize on test.
- Primary: Precision@5/10/20 (for available labeled K), coverage (clearly define denominator: analyzed / eligible), update time (end-to-end incremental refresh).
- Secondary: recall/PR-AUC or F1 if labels permit, false positives/false negatives, memory peak MB, wall time, package counts, versions, edges, network requests, API failure counts.
- Confidence intervals via bootstrap grouped by project/family; caution if n small. Compare B/C vs A paired ranking on same test. No unsupported significance claim.
- Output `experiments/results/<run_id>/config.json`, `metrics.json`, `ranked_candidates.csv`, `timings.csv`, `errors.csv`, `system_info.json`, `run.log`, charts and data manifest reference.
- Analysis: at least 10 concrete errors if available; analyze short names, forks, namespace effects, absent metadata, incomplete NVD mapping, transitive dependencies; report limitations and bias honestly.

## X. API, UI and analyst review
- FastAPI `GET /health`, `GET /packages`, `GET /packages/{name}`, `GET /packages/{name}/graph`, `GET /packages/{name}/risk`, `GET /experiments`, `POST /reviews` local-only (no exposed public mutation without authentication).
- Swagger/OpenAPI available locally; consistent JSON error schemas; pagination and filters. Avoid query routes that imply internet data is live if snapshot only.
- Streamlit Vietnamese UI pages:
  1. Tổng quan: projects, versions, dependency edges, reviewed alerts, timestamp.
  2. Tra cứu package: normalized input, version selection, metadata, risk score factors, citations/source URLs.
  3. Graph: interactive nodes and edges, relationship legend, click/node selection, max nodes and depth filters.
  4. Cảnh báo: ranking, type badges, reason, unknown-data indicators; analyst review form.
  5. Thực nghiệm: baseline/variants, Precision@K, coverage, update time and runtime plots.
- No fabricated results in charts: empty state when no experiments.
- Demo fixture visually clear but explicitly marked DEMO DATA.

## XI. Unit, integration, negative testing
Must cover:
- PEP 503 normalization; case/dot/underscore/hyphen equivalence; exact matches produce no typo alarm.
- Requirement syntax with specifiers, extras, markers; invalid requirement raises controlled error.
- Cyclic graphs, missing release, missing fields, null CVSS, duplicate CVE, yanked version, renamed/deleted package, HTTP 404/429/500, timeout.
- NVD parsing on valid JSON 2.0 fixtures and malformed/unexpected schema fixtures.
- No unverified CVE mapping to project and no default SAFE for missing mapping.
- Idempotent imports and stable hashes/results for fixed snapshots.
- API error responses, analyst review persistence, offline demo startup and experiment integration.
- Security: no shell execution of downloaded packages, no secrets in logs, no unrestricted filesystem paths in API.

## XII. Phases and acceptance gates
### Phase 0 — Paper and research protocol
Deliver `docs/paper_replication_sheet.md`, `docs/research_protocol.md`, `docs/requirements_traceability.md`; classify direct replication/adaptation/non-replicable; identify at least 5 limitations; describe label plan and success metrics. Gate: no unsupported connection between paper and typosquatting.

### Phase 1 — Reproducible skeleton
Initialize repo, project config, pinned env lock, CLI instructions for Windows and Unix, .gitignore, fixtures, status logs, pytest and ruff. Gate: clean install and `pytest` from empty state.

### Phase 2 — Collection and data provenance
Implement PyPI + NVD read-only collectors, manifest with SHA-256, cache, rate-limiting, retries, normalize and dedupe, data card. Offline fixture. Gate: collect sample manually, store raw snapshot, no use of installation/execution.

### Phase 3 — Storage and dependency graph
SQLite schemas, parsing requirements and building version-aware graph, idempotent import, node/edge exports and stats. Gate: graph invariants verified by tests.

### Phase 4 — Baseline and variants
Baseline Levenshtein; metadata features; graph features; validated CVE matching module; explained scores and unknown handling. Gate: deterministic fixture scores and feature ablation tests.

### Phase 5 — Evaluation
Label protocol, grouped/temporal split, leakage audit, repeated/fold experiments, metrics, bootstrap intervals if applicable, runtime/memory measurements, artifacts. Gate: ability to reproduce same results from fixed snapshot and seed; missing labels fail clearly rather than fabricated evaluation.

### Phase 6 — API and dashboard
FastAPI endpoints, Streamlit pages, graph visualization, analyst review persistence, empty/no-data states, local-only. Gate: demo walkthrough with offline fixtures.

### Phase 7 — Hardening
Negative tests, invalid inputs, performance small benchmark, docstrings/logging, limits, dependency vulnerability check with approved dev-only tooling if desired. Gate: all automated tests pass and runtime benchmark recorded.

### Phase 8 — Final packaging
README from fresh environment, `docs/paper_to_project_mapping.md`, `reports/report_outline.md`, `reports/results_table_template.md`, slides outline, short demo script, known limitations, evidence screenshots. Gate: requirements traceability all fields PASS/INCOMPLETE with evidence.

## XIII. Required operational commands
Document and implement equivalents of:
```
python -m venv .venv
pip install -r requirements.txt
pytest -q
python scripts/seed_fixture.py
python scripts/prepare.py --offline
python scripts/build_graph.py --offline
python scripts/run_experiments.py --dataset fixture
uvicorn package_risk.api.main:app --reload
streamlit run src/package_risk/ui/app.py
```
Adjust import/package invocation to actual project architecture; do not claim exact commands work unless executed. If experiment fixture lacks real ground truth, runner must print DEMO_ONLY and avoid claiming research metrics.

## XIV. Report outline (20–30 pages excluding appendices as applicable)
1. Tóm tắt, giới thiệu và vấn đề (2–3 trang)
2. Tổng quan, paper review, related work (3–5)
3. RQ/hypotheses, threat model, risk & ethics (2–3)
4. Dataset, collection, schema, provenance, leakage (3–4)
5. Kiến trúc, graph schema, baseline, variants (4–5)
6. Protocol, metrics, hardware, computational cost (2–3)
7. Results, ablation, confidence intervals, errors (3–5)
8. Limitations, reproducibility, conclusion (2–3)
9. References, appendix: configs, screenshots, commands, paper mapping.
Do not prefill numeric findings before actual experiments.

## XV. Những quyết định cần người hướng dẫn xác nhận
1. Mức độ 'tái lập có chọn lọc' của paper cross-domain có được chấp thuận? Nếu yêu cầu tái lập kết quả gốc thì phải đổi phạm vi hoặc bổ sung thí nghiệm đúng miền paper.
2. Nhãn confirmed typo/malicious lấy từ nguồn nào và định nghĩa positive/negative hợp lệ?
3. Được phép dùng PyPI bổ sung NVD feed không? Đề yêu cầu NVD nhưng metadata dependency cần registry.
4. Ngưỡng dữ liệu, kỳ đánh giá, time snapshot và thời lượng chạy thí nghiệm.
5. 20–30 trang tính phụ lục và citation style thế nào?

## XVI. Sources to read before coding
- Paper official: https://doi.org/10.1093/cybsec/tyae032
- NVD data feeds: https://nvd.nist.gov/vuln/data-feeds
- NVD developer docs: https://nvd.nist.gov/developers
- PyPI JSON API: https://docs.pypi.org/api/json/
- Python package name normalization: https://packaging.python.org/en/latest/specifications/name-normalization/
- Dependency requirement format: https://packaging.python.org/en/latest/specifications/dependency-specifiers/

## XVII. Completion definition
A project is NOT DONE merely because code was generated. DONE requires commands executed and evidence: tests passing, offline demo, real dataset manifest (if collection performed), experiment artifacts from actual run, mapped claims to source, reporting limitations, and reproducible instructions. Anything not verified must be marked INCOMPLETE.
