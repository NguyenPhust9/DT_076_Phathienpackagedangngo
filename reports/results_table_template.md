# Mẫu Bảng Kết Quả Thực Nghiệm & Đo Lường Tài Nguyên (DT076)

Bảng tổng hợp kết quả chạy thực nghiệm thực tế từ thư mục `experiments/results/` (IMPLEMENTATION_PLAN §IX, §XIV).

---

## 1. Bảng So Sánh Các Biến Thể Mô Hình (Ablation Study)

Được trích xuất từ đợt chạy thực nghiệm trên tập **Fixture Thử Nghiệm** (3 seeds: 42, 123, 2026 $\times$ 3 grouped folds):

| Biến thể | Thành phần | P@5 | 95% CI | P@10 | 95% CI | P@20 | 95% CI | P@5 chênh so với A (95% CI) |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **Baseline A** | Tên (Levenshtein, PEP 503) | 0.60 | [0.20, 1.00] | 0.70 | [0.40, 0.90] | 0.50 | [0.33, 0.64] | — |
| **A+graph** | A + graph | 1.00 | [0.80, 1.00] | 0.80 | [0.40, 1.00] | 0.50 | [0.33, 0.64] | [0.00, 0.60] |
| **B** | A + metadata | 1.00 | [0.80, 1.00] | 0.80 | [0.40, 1.00] | 0.50 | [0.33, 0.64] | [0.00, 0.80] |
| **C** | A + metadata + graph | 1.00 | [0.80, 1.00] | 0.80 | [0.40, 1.00] | 0.50 | [0.33, 0.64] | [0.00, 0.80] |
| **D** | C + CVE đã xác minh | 1.00 | [0.80, 1.00] | 0.80 | [0.40, 1.00] | 0.50 | [0.33, 0.64] | [0.00, 0.80] |

Nguồn: `experiments/results/run_20261225_015142/metrics.json`; 16 nhãn `confirmed`, loại 3 nhãn `unknown`/`uncertain` (D-011). CI của mức chênh đều chứa 0, nên **chưa đủ bằng chứng** để kết luận biến thể nào tốt hơn Baseline A.

*Lưu ý: Kết quả trên tập Fixture mang tính minh họa kiểm thử quy trình (`DEMO_ONLY`), không được coi là kết luận an ninh thực tế.*

---

## 2. Bảng Kết Quả Thực Nghiệm Trên Tập Dữ Liệu PyPI Thực Tế (RESEARCH)

Được trích xuất từ đợt chạy thực nghiệm trên tập **PyPI Real Snapshot** (379 projects, 931 releases, 279 candidates):

| Chỉ số Đo lường | Giá trị thực tế | Đơn vị / Diễn giải | Trạng thái Nghiên cứu |
|---|:---:|---|:---:|
| **Số lượng ứng viên đánh giá** | 279 | Ứng viên có similarity $\ge 0.80$ so với Top 100 Reference projects | Đã thu thập và lưu trữ |
| **Độ bao phủ tên (Name Coverage)** | **100.0%** (1.0000) | Tỷ lệ ứng viên được tính điểm tương đồng tên | Hoàn tất |
| **Độ bao phủ metadata đầy đủ** | **62.7%** (0.6272) | Tỷ lệ ứng viên có đầy đủ thông tin tác giả, email, URLs | Phần còn lại là UNKNOWN |
| **Độ bao phủ đồ thị phụ thuộc** | **50.9%** (0.5090) | Tỷ lệ ứng viên có metadata dependencies được thu thập | Phần còn lại là UNKNOWN |
| **Độ bao phủ bằng chứng CVE** | **0.0%** (0.0000) | Tỷ lệ ứng viên có ánh xạ CVE đã qua thẩm định thủ công | Chưa có verified mapping cho candidates |
| **Precision@5 / @10 / @20** | `NO_GROUND_TRUTH` | Không bịa đặt nhãn khi chưa có nguồn ground-truth xác minh độc lập | **Tuân thủ đạo đức nghiên cứu** |

---

## 3. Bảng Đo Lường Hiệu Năng & Chi Phí Tính Toán (Hardware & Workload)

Thông số thu thập trực tiếp từ hệ thống thực nghiệm (`system_info.json` và `timings.csv`):

| Hạng mục Đo lường | Kết quả Tập Fixture (DEMO) | Kết quả Tập Real PyPI (RESEARCH) | Đơn vị đo |
|---|:---:|:---:|:---:|
| **Tổng thời gian chạy (Wall Time)** | 1.844 | 3.253 | Giây (seconds) |
| **Thời gian làm mới tăng dần (Incremental Update)** | 0.0195 | 0.5097 | Giây / 1 package thay đổi |
| **Đỉnh bộ nhớ theo dõi (Peak Tracemalloc)** | 0.77 | 20.63 | Megabytes (MB) |
| **Độ lệch bộ nhớ RSS (Process RSS Delta)** | 2.41 | 21.44 | Megabytes (MB) |
| **Số luồng CPU sử dụng** | 1 (Đơn luồng kiểm soát) | 1 (Đơn luồng kiểm soát) | Cores |
| **Hệ điều hành thực nghiệm** | Windows 11 / x64 | Windows 11 / x64 | OS Platform |
| **Phiên bản Python** | Python 3.13.5 (trong môi trường `.venv`) | Python 3.13.5 (trong môi trường `.venv`) | Runtime |
| **Số cảnh báo rò rỉ dữ liệu (Leakage Warnings)** | 0 | 0 | Hoàn toàn tách biệt Train/Test |

