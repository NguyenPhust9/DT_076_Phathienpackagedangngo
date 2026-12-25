# Research Protocol — DT076

Phiên bản 1.0 (Phase 0, 2026-10-11). Tài liệu này **khai báo trước** (pre-registration nhẹ) phương pháp,
nhãn, split và metric **trước khi** chạy thực nghiệm. Thay đổi sau này phải ghi vào `DECISIONS.md`.

## 1. Câu hỏi & giả thuyết
- **RQ1**: Xếp hạng theo độ giống tên (Baseline A) phát hiện ứng viên typosquatting thế nào trên dữ liệu có nhãn độc lập?
- **RQ2**: Metadata (B) và graph features (C) có tăng Precision@K so với A không?
- **RQ3**: Tín hiệu CVE đã xác minh (D) tác động thế nào đến triage, coverage, update time? (Không đánh đồng CVE với typosquatting.)
- **H1**: Precision@K(C) > Precision@K(A) trên cùng test set cố định. Chỉ kết luận khi có nhãn hợp lệ và thực nghiệm hỗ trợ; nếu không → "chưa đủ bằng chứng".

## 2. Ba điểm số tách biệt (không trộn lẫn)
| Điểm | Ý nghĩa | Không có nghĩa là |
|---|---|---|
| `typosquatting_suspicion` | Mức đáng ngờ để analyst xem xét (tên giống + metadata + graph) | Không phải phán quyết "độc hại" |
| `known_vulnerability_exposure` | Bằng chứng CVE **đã xác minh** ánh xạ tới project/release | Thiếu CVE ≠ an toàn (UNKNOWN) |
| `triage_priority` | Thứ tự ưu tiên review, kết hợp có trọng số hai điểm trên | Không phải xác suất |

`typo_score` (Baseline A) luôn được giữ nguyên độc lập trong output.

## 3. Threat model
- **Kẻ tấn công**: đăng package trên PyPI với tên gần giống package phổ biến (transposition, insertion, deletion, substitution, homoglyph, separator/affix), có thể sao chép summary/URL của package gốc, có thể phụ thuộc vào package gốc để giữ chức năng.
- **Người phòng thủ**: analyst có metadata công khai, không thực thi code.
- **Ngoài phạm vi**: phân tích mã độc động/tĩnh, dependency confusion nội bộ, account takeover, đa registry.
- **Rủi ro sai**: false positive gây oan cho fork/plugin hợp lệ (ví dụ `flask-xyz`); false negative với tên ngắn hoặc tấn công không dựa vào tên.

## 4. Dữ liệu
- **PyPI JSON API** (`/pypi/{project}/json`, `/pypi/{project}/{version}/json`) — read-only metadata; không tải/cài wheel/sdist.
- **PyPI Simple API** (`/simple/`, JSON `application/vnd.pypi.simple.v1+json`) — danh sách tên project để sinh ứng viên (cùng registry PyPI). Xem DECISIONS D-004.
- **NVD CVE API 2.0** (`https://services.nvd.nist.gov/rest/json/cves/2.0`) — CVE, CVSS, references.
- **Reference list** (danh sách package "được tin cậy" cố định trước đánh giá): xem DECISIONS D-003 (`NEEDS_INSTRUCTOR_CONFIRMATION`).
- Snapshot cutoff: `data_cutoff` (UTC) cấu hình trong `configs/*.yaml`; release/CVE/label sau cutoff bị loại khỏi feature.

## 5. Kế hoạch nhãn (label plan)
- File: `data/labels/<dataset>/labels.csv` với cột: `candidate`, `reference`, `label` (`positive|negative|unknown`), `status` (`confirmed|uncertain`), `evidence_url`, `reviewer`, `reviewed_at`, `source`, `notes`.
- **Positive** hợp lệ: package được nguồn độc lập với scoring xác nhận là typosquat/malicious (ví dụ thông báo gỡ bỏ của PyPI, báo cáo bảo mật công khai có định danh). Nguồn cụ thể: `NEEDS_INSTRUCTOR_CONFIRMATION` (D-002).
- **Negative** hợp lệ: được reviewer xác minh là fork/plugin/package hợp pháp, ghi bằng chứng (repo, tổ chức); ghi tính bất định ở `status`.
- **Unknown**: không dùng trong Precision@K (loại khỏi mẫu số), báo cáo số lượng.
- Hai lớp xác nhận (2-way): `confirmed` / `uncertain`; tranh chấp ghi ở `notes` và giải quyết bởi reviewer thứ hai.
- **Synthetic typos** (sinh từ reference list bằng seed cố định) là **tập riêng** chỉ dùng smoke test; output gắn nhãn `SYNTHETIC_SMOKE_ONLY`; không dùng làm bằng chứng phát hiện malware.
- **Fixture DEMO**: nhãn trong `data/fixtures/labels.csv` là hư cấu, output gắn `DEMO_ONLY`.
- Nếu không có file nhãn hợp lệ → runner báo lỗi rõ ràng (hoặc chạy `--allow-unlabeled`: chỉ ranking, coverage, runtime; precision = `NO_GROUND_TRUTH`).

## 6. Split & chống leakage
- **Group** = family theo reference project gần nhất (mỗi ứng viên thuộc family của reference có độ giống cao nhất). Cùng family không xuất hiện ở cả train và test.
- **Grouped K-fold** (K=3) với gán nhóm ngẫu nhiên theo **3 seed: 42, 123, 2026** → 9 lần đánh giá; báo cáo mean ± std theo seed và theo fold. Phương pháp deterministic không được lặp lại trên cùng dữ liệu để giả độc lập.
- **Leakage audit** tự động: (a) không family nào ở cả train/test; (b) không cặp tên train/test có similarity ≥ 0.95 khác family (cảnh báo); (c) không feature nào dùng dữ liệu sau `data_cutoff`; (d) feature graph/metadata không đọc nhãn.
- Ngưỡng cảnh báo (alert threshold) chọn trên train fold (tối đa F1), **đóng băng** rồi áp lên test. Trọng số là cấu hình, không tối ưu trên test.

## 7. Metrics (công thức)
- **Precision@K** = (#positive trong top-K của test fold, chỉ tính ứng viên có nhãn positive/negative) / K', với K' = min(K, số ứng viên có nhãn). K ∈ {5, 10, 20}; nếu K' < K, báo cáo K' thực tế.
- **Coverage**:
  - `name_coverage` = #project được tính `typo_score` / #project eligible (project trong snapshot, không thuộc reference list).
  - `metadata_coverage` = #project có đủ mọi chỉ báo metadata (không UNKNOWN) / #eligible.
  - `graph_coverage` = #project có release với dependency parse được hoặc xác nhận rỗng / #eligible.
  - `cve_evidence_coverage` = #project có ≥1 mapping CVE **verified** / #eligible (thiếu ≠ an toàn).
- **Update time** = wall time end-to-end của lần refresh tăng dần: import lại raw JSON của các project thay đổi + rebuild graph + rescore, so với full rebuild.
- Phụ: recall, F1 (ngưỡng đóng băng), PR-AUC (average precision) nếu nhãn đủ; FP/FN; peak memory (MB, `tracemalloc` + RSS `psutil`), wall time, số package/version/edge, số request, số lỗi API.
- **Bootstrap CI** 95% (1000 lần, resample theo family), cảnh báo khi n < 30.
- So sánh A vs B/C: paired trên cùng test fold; không tuyên bố ý nghĩa thống kê nếu không kiểm định.

## 8. Ablation
A; A+metadata (B); A+graph; A+metadata+graph (C); C+verified CVE (D, xếp theo `triage_priority`).

## 9. Đạo đức & an toàn
- Không tải/cài/thực thi package; chỉ đọc JSON metadata.
- Rate limit, timeout, retry exponential backoff, User-Agent định danh dự án.
- Không lưu secret; `NVD_API_KEY` tùy chọn qua biến môi trường, không ghi log.
- Không công bố danh sách "độc hại" dựa trên điểm số; mọi cảnh báo là "ứng viên cần review".

## 10. Tiêu chí thành công
- Kỹ thuật: pipeline offline chạy trọn, test pass, artifact tái lập cùng snapshot+seed cho kết quả giống hệt.
- Nghiên cứu: chỉ trả lời RQ1/RQ2 khi có nhãn độc lập hợp lệ; nếu không, báo cáo **INCOMPLETE** với lý do.

