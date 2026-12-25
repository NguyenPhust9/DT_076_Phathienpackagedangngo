# DECISIONS.md — Quyết định thiết kế ảnh hưởng tính hợp lệ nghiên cứu

Quy ước: `NEEDS_INSTRUCTOR_CONFIRMATION` = cần giảng viên xác nhận trước khi dùng kết quả chính thức.

| ID | Quyết định | Lý do | Trạng thái |
|---|---|---|---|
| D-001 | Paper DOI 10.1093/cybsec/tyae032 được dùng ở mức **adaptation có chọn lọc** (không direct replication). | Paper đo attack surface county, không nghiên cứu typosquatting/dependency graph. | `NEEDS_INSTRUCTOR_CONFIRMATION` |
| D-002 | Nguồn nhãn ground truth chưa được chọn. Hệ thống nhận `labels.csv` với evidence/reviewer; **không tự tạo nhãn thật**. Ứng viên nguồn: thông báo gỡ bỏ package trên PyPI, báo cáo bảo mật công khai, OpenSSF malicious-packages (OSV `MAL-*`) — tất cả là nguồn ngoài PyPI/NVD nên chưa dùng. | Kế hoạch §XV.2. | `NEEDS_INSTRUCTOR_CONFIRMATION` |
| D-003 | Reference list (package "được tin cậy") cho dữ liệu thật: lấy top-N từ snapshot công khai *top-pypi-packages* (hugovk, dựa trên PyPI BigQuery download stats), lưu snapshot + SHA256 vào manifest, cố định **trước** đánh giá. Nếu không được chấp thuận: thay bằng danh sách thủ công trong `configs/reference_list.txt`. | Kế hoạch yêu cầu "không dùng popularity giả định" → cần nguồn popularity có provenance. | `NEEDS_INSTRUCTOR_CONFIRMATION` |
| D-004 | Sinh ứng viên từ **PyPI Simple API** (danh sách tên project) — cùng registry PyPI, read-only, một request. Ứng viên = tên có similarity ≥ ngưỡng sinh ứng viên với một reference. | Cần tập ứng viên thực tế; không quét hệ thống. | Áp dụng (đơn giản, an toàn) |
| D-005 | Ánh xạ CVE→PyPI tự động chỉ tạo **candidate** (`verified=false`) khi URL tham chiếu NVD trùng repo nguồn trong `project_urls` của PyPI. Chỉ mapping `verified=true` (có reviewer + evidence) mới tạo cạnh `AFFECTED_BY` và vào Variant D. | Kế hoạch §IV.B cấm join naive theo tên. | Áp dụng |
| D-006 | Dependency edge là **requirement chưa resolve** (release → project, giữ specifier/marker/extras); không resolve sang release cụ thể. | Kế hoạch §VII. | Áp dụng |
| D-007 | Fixture offline dùng **tên package hư cấu** và đánh dấu `DEMO DATA`; nhãn fixture chỉ cho smoke/integration test (`DEMO_ONLY`). | Tránh gán nhãn sai cho package thật. | Áp dụng |
| D-008 | Lưu trữ dùng `sqlite3` (stdlib) với schema SQL idempotent thay vì ORM. | Đơn giản, deterministic, ít phụ thuộc; kế hoạch cho phép SQLite. | Áp dụng |
| D-009 | Môi trường: `.venv` riêng (Python 3.13.5). Global Anaconda của máy có xung đột `typing_extensions` nên không dùng. | Kiểm tra môi trường Phase 1. | Áp dụng |
| D-010 | Graph features (in-degree trong snapshot) phụ thuộc phạm vi mẫu: chỉ đếm dependents **trong snapshot**, không phải toàn PyPI. | Không có reverse-dependency API chính thức. | Áp dụng, ghi vào limitations |
| D-011 | Chỉ nhãn `positive`/`negative` có `status=confirmed` được tính vào Precision@K; `uncertain` và `unknown` bị loại và báo số lượng. | Nhãn còn tranh chấp không phải ground truth. Quyết định sau khi đã xem kết quả fixture (2026-12-25), trước khi có nhãn thật. | `NEEDS_INSTRUCTOR_CONFIRMATION` |
