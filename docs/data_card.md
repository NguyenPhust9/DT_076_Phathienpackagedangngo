# Data Card — DT076 Datasets

Tài liệu mô tả nguồn gốc dữ liệu (data provenance), phương pháp lấy mẫu, giới hạn và đạo đức theo kế hoạch `IMPLEMENTATION_PLAN.md` (§IV.C).

---

## 1. Tổng quan hai bộ dữ liệu

Dự án duy trì hai tập dữ liệu độc lập:

| Đặc tả | `fixture` (DEMO DATA) | `real` (RESEARCH SNAPSHOT) |
|---|---|---|
| **Mục đích** | Kiểm thử tự động offline, CI/CD, demo nguyên mẫu | Nghiên cứu, thẩm định và đánh giá thực nghiệm |
| **Bản chất dữ liệu** | Hư cấu (fictional names, CVE-2099-*, synthetic labels) | Dữ liệu thật từ PyPI JSON API + Tập NVD CVE-Modified do người dùng cung cấp |
| **Phân loại bằng chứng** | `DEMO_ONLY` (Cấm báo cáo kết quả này là kết quả nghiên cứu) | `RESEARCH` |
| **Số lượng projects** | 31 projects (10 references, 20 candidates, 1 HTTP 404) | 400 projects (100 references, 300 candidates pool) |
| **Số lượng releases** | 71 releases | 931 releases được thu thập |
| **Data cutoff** | `2026-01-01T00:00:00Z` | `2026-10-11T00:00:00Z` |
| **Vị trí lưu trữ** | `data/fixtures/` | `data/raw/nvd/`, `data/raw/real/`, `data/labels/real/` |
| **Manifest provenance** | `data/fixtures/manifest.jsonl` | `data/manifest.jsonl` |

---

## 2. Nguồn dữ liệu & Giao thức thu thập

### 2.1. PyPI (Python Package Index)
- **APIs sử dụng**:
  - `PEP 691 Simple API`: `https://pypi.org/simple/` với header `Accept: application/vnd.pypi.simple.v1+json`. Thu thập toàn bộ danh mục 912,555 project names hiện hữu trên PyPI.
  - `JSON API`: `GET /pypi/{project}/json` và `GET /pypi/{project}/{version}/json`.
- **Nguyên tắc an toàn (Ethical Constraints)**:
  - Chỉ đọc metadata dạng JSON qua HTTP GET.
  - **Không tải** `.whl`, `.tar.gz`, source distributions.
  - **Không cài đặt** (`pip install`) và **không thực thi code** (`setup.py`).
  - Lịch sự (Politeness): Rate-limit tối thiểu 250ms giữa các request, exponential backoff khi gặp lỗi mạng, User-Agent khai báo rõ mục đích nghiên cứu học thuật.

### 2.2. Reference List (Trusted Top Projects)
- **Nguồn**: Snapshot công khai `top-pypi-packages` (hugovk, thống kê lượt tải BigQuery từ PyPI).
- **Lý do**: Cần danh sách reference projects cố định, có provenance và định danh trước khi đánh giá (tránh dùng "popularity giả định").
- **Quy mô**: Top 100 packages phổ biến nhất (ví dụ: `boto3`, `requests`, `urllib3`, `packaging`,...).

### 2.3. Candidate Pool (Ứng viên typosquatting)
- **Phương pháp sinh ứng viên**: So khớp độ tương đồng chuỗi Levenshtein chuẩn hóa PEP 503 giữa danh mục Simple API (912,555 tên) và Top 100 references.
- **Tiêu chí**: Normalized Levenshtein similarity $\ge 0.80$, độ dài $\ge 4$ ký tự, không trùng exact với reference.
- **Lấy mẫu**: Lấy ngẫu nhiên có cố định seed (`seed=42`) tối đa 300 candidates để tạo tập đại diện không bị thiên lệch.

### 2.4. NIST NVD (National Vulnerability Database) — Tập Feed Do Người Dùng Cung Cấp
- **Nguồn cung cấp**: **Tập dữ liệu do Người dùng cung cấp trực tiếp** (User-provided manual download), KHÔNG phải do crawler tự động tải qua API và KHÔNG sinh dữ liệu giả.
- **URL nguồn**: `https://nvd.nist.gov/vuln/data-feeds` (Mục CVE-Modified, định dạng JSON 2.0).
- **Ngày tải về**: `13/10/2026`.
- **Tên file gốc**: `nvdcve-2.0-modified.json` (giải nén từ feed).
- **Vị trí lưu trữ trong project**: `data/raw/nvd/nvdcve-2.0-modified.json`.
- **Kích thước file**: `89,405,083 bytes` (~85.26 MB).
- **Mã băm SHA256**: `58D28CCEFC71DCF1D917828C9E4F53B4CDA149003901262FD42012D69639263E` (Đã kiểm tra đối chiếu sau khi copy vào project: **Khớp 100%**).
- **Định dạng dữ liệu**: `NVD_CVE 2.0` JSON (`format: NVD_CVE`, `version: 2.0`).
- **Giấy phép & Điều khoản sử dụng (License & Terms)**:
  - Dữ liệu do NIST (National Institute of Standards and Technology, U.S. Department of Commerce) công bố, thuộc phạm vi công cộng (Public Domain) theo luật pháp Hoa Kỳ.
  - Người sử dụng được phép lưu trữ, phân tích và nghiên cứu miễn phí; phải trích dẫn nguồn NIST NVD; không được phép ngụ ý rằng NIST xác thực, bảo trợ hay chứng thực cho bất kỳ sản phẩm hoặc kết luận nào của dự án.
- **Quy tắc xử lý kỹ thuật**:
  - CVSS bị thiếu được lưu là `NULL` kèm lý do (`cvss_missing_reason`), **tuyệt đối không gán bằng 0**.
  - Quy tắc deduplication: bản ghi có `lastModified` mới nhất sẽ được giữ lại, ghi log rõ ràng chính sách dedupe.

---

## 3. Phân biệt rõ Ba loại Dữ liệu trong Toàn bộ Hệ thống

Để bảo đảm tính liêm chính học thuật và độ tin cậy trong nghiên cứu, hệ thống phân biệt rạch ròi 3 loại dữ liệu:
1. **Dữ liệu thực tế (`real`)**: Kết hợp giữa tập **NVD do người dùng cung cấp** (`nvdcve-2.0-modified.json`) và metadata thu thập từ **PyPI JSON API**. Đây là tập duy nhất được phép dùng cho nghiên cứu và thẩm định.
2. **Dữ liệu kiểm thử (`fixture`)**: Dữ liệu thu nhỏ, có tính chất giả định/mô phỏng, **chỉ dùng cho Unit Test và demo giao diện offline**, **tuyệt đối không dùng để báo cáo kết quả nghiên cứu**.
3. **Nhãn Chân lý (`ground truth`)**: Danh sách package độc hại / lành tính đã được cộng đồng hoặc tài liệu bảo mật độc lập xác thực. Nếu chưa có tập nhãn kiểm chứng cho các package trong snapshot, hệ thống phải giữ nguyên cờ **`NO_GROUND_TRUTH`** và chạy ở chế độ xếp hạng rủi ro (Risk Ranking/Triage), **tuyệt đối không tự bịa đặt nhãn**.

---

## 4. Quy chuẩn nhãn Ground Truth & Bất định

- **Nhãn phân loại**: `positive` (typosquatting đáng ngờ / độc hại), `negative` (dự án độc lập / extension / fork hợp lệ), `unknown` (chưa đủ dữ liệu thẩm định).
- **Trạng thái**: `confirmed` (có bằng chứng công khai độc lập), `uncertain` (còn tranh chấp / chưa chắc chắn).
- **Phân tách rủi ro**:
  1. `typosquatting_suspicion`: mức độ tương đồng tên và chỉ báo giả mạo.
  2. `known_vulnerability_exposure`: bằng chứng lỗ hổng CVE đã qua xác minh.
  3. `triage_priority`: thứ tự ưu tiên cho chuyên viên rà soát.

---

## 4. Kiểm soát rò rỉ dữ liệu (Leakage Controls) & Snapshot Cutoff

1. **Snapshot Cutoff**: Mọi release, CVE hoặc nhãn có timestamp sau mốc `data_cutoff` đều bị loại bỏ khỏi tính toán đặc trưng.
2. **Family-grouped Disjoint Split**: Khi chia tập huấn luyện và kiểm thử, toàn bộ ứng viên thuộc cùng một "family" (cùng reference project gần nhất) sẽ nằm trọn trong một fold duy nhất, ngăn chặn triệt để rò rỉ tương đồng tên giữa train và test.
3. **No Target Peeking**: Không sử dụng nhãn trong quá trình trích xuất đặc trưng đồ thị hoặc metadata.

---

## 5. Giới hạn & Điểm thiên lệch đã biết (Known Biases & Limitations)

1. **Snapshot-limited in-degree**: PyPI không cung cấp API reverse-dependency chính thức, do đó số lượng phụ thuộc ngược (`dependents_in_snapshot`) chỉ đo được trong phạm vi các package có mặt trong mẫu thu thập.
2. **Keyword retrieval NVD**: Tìm kiếm CVE theo keyword tên package có thể bỏ sót các CVE nếu phần mô tả không chứa tên chính xác của thư viện.
3. **Chưa có nhãn thực tế toàn diện**: Tập nhãn chính thức cần nguồn kiểm chứng độc lập. Khi thiếu nhãn, pipeline sẽ chạy ở chế độ ranking và báo cáo `NO_GROUND_TRUTH` thay vì tự tạo số liệu giả.

