# Đề Cương Báo Cáo Nghiên Cứu Khoa Học Đề Tài DT076

**Tên đề tài**: Phát hiện package dependency đáng ngờ bằng metadata và graph.
**Hệ sinh thái nghiên cứu**: PyPI (Python Package Index) kết hợp NIST NVD.
**Dung lượng dự kiến**: 20–30 trang (không tính phụ lục) theo quy chuẩn môn học (IMPLEMENTATION_PLAN §XIV).

---

## Cấu Trúc Các Chương

### Chương 1. Tóm tắt, Giới thiệu & Đặt vấn đề (2–3 trang)
- 1.1. Tóm tắt đề tài (Abstract tiếng Việt và tiếng Anh).
- 1.2. Bối cảnh an ninh chuỗi cung ứng phần mềm (Software Supply Chain Security).
- 1.3. Nguy cơ tấn công Typosquatting và Dependency Confusion trong kho gói mở PyPI.
- 1.4. Đặt vấn đề: Tại sao phân tích metadata kết hợp đồ thị phụ thuộc là hướng tiếp cận cần thiết (không phụ thuộc vào việc thực thi mã độc).
- 1.5. Mục tiêu nghiên cứu và giới hạn phạm vi (metadata-only, local prototype).

### Chương 2. Tổng quan, Paper Review & Các nghiên cứu liên quan (3–5 trang)
- 2.1. Tổng quan các kỹ thuật phát hiện package độc hại hiện nay (phân tích tĩnh, phân tích động, phân tích hành vi).
- 2.2. Paper nền tảng: Harry et al. (2025) trên *Journal of Cybersecurity* (DOI: 10.1093/cybsec/tyae032).
  - Phân tích phương pháp luận đo lường diện tích tấn công (attack surface measurement).
  - Khái niệm về quy mô (size), độ đa dạng (diversity) và mức độ nghiêm trọng (severity).
  - Luận điểm: Mật độ CVE không đồng nhất với khả năng bị khai thác thực tế (CVE density $\neq$ exploitation).
- 2.3. Thích ứng có chọn lọc (Adaptation) sang bài toán dependency graph:
  - Chuyển đổi thực thể: Thiết bị/Dịch vụ $\rightarrow$ Package/Release/Dependency requirement.
  - Phân định rõ ràng: Tại sao paper không nghiên cứu typosquatting và ranh giới nghiên cứu của đề tài DT076.
- 2.4. Ít nhất 5 giới hạn của việc áp dụng paper vào hệ sinh thái PyPI.

### Chương 3. Câu hỏi nghiên cứu, Threat Model & Nguyên tắc Đạo đức (2–3 trang)
- 3.1. Các câu hỏi nghiên cứu (RQ1, RQ2, RQ3) và Giả thuyết $H_1$.
- 3.2. Mô hình đe dọa (Threat Model): Khả năng của kẻ tấn công, giả định về analyst phòng thủ.
- 3.3. Rủi ro sai lầm: Đánh đổi giữa False Positive (ảnh hưởng forks/plugins hợp lệ) và False Negative.
- 3.4. Nguyên tắc an toàn và đạo đức dữ liệu:
  - Không tải / không cài đặt / không thực thi mã độc.
  - Tuân thủ rate limit và User-Agent có trách nhiệm đối với PyPI và NIST NVD.
  - Không lưu trữ bí mật (secrets/tokens) trong mã nguồn.

### Chương 4. Dữ liệu, Thu thập, Lược đồ & Provenance (3–4 trang)
- 4.1. Quy trình thu thập dữ liệu công khai:
  - PyPI PEP 691 Simple API (912,555 project names) và JSON API (389 projects, 931 releases).
  - NIST NVD CVE API 2.0 (1,080 CVEs, xử lý deduplication theo `lastModified`).
  - Danh sách chuẩn tin cậy (Top-100 references từ `top-pypi-packages` BigQuery).
- 4.2. Quản lý xuất xứ và toàn vẹn dữ liệu (`data/manifest.jsonl`, băm SHA-256).
- 4.3. Thiết kế lược đồ cơ sở dữ liệu SQLite (8 bảng chuẩn + import issues).
- 4.4. Cơ chế Snapshot Cutoff: Đảm bảo tính đóng băng thời gian và chống rò rỉ dữ liệu (No future peeking).
- 4.5. Phân tích dữ liệu thiếu (Missingness Analysis): Coi dữ liệu thiếu là `UNKNOWN`, tuyệt đối không gán ngầm là an toàn hoặc nguy hiểm.

### Chương 5. Kiến trúc Hệ thống, Đồ thị Phụ thuộc & Mô hình Đánh giá (4–5 trang)
- 5.1. Kiến trúc tổng thể của nguyên mẫu DT076.
- 5.2. Ngữ nghĩa đồ thị phụ thuộc nhận biết phiên bản (Version-aware Graph):
  - Các loại nút: `project`, `release`, `cve`.
  - Các loại cạnh: `HAS_RELEASE`, `DEPENDS_ON_REQUIREMENT` (unresolved range), `AFFECTED_BY`.
  - Xử lý các chu trình phụ thuộc thực tế (Dependency cycles).
- 5.3. Trích xuất đặc trưng đồ thị nhãn-tự-do (Label-free Graph Features): bậc vào/ra, fan-out, lân cận BFS có giới hạn độ sâu (cycle-safe, capped depth).
- 5.4. Thiết kế các mô hình xếp hạng rủi ro:
  - **Baseline A**: Normalized Levenshtein similarity chuẩn hóa PEP 503 so với danh sách tham chiếu (loại trừ exact match).
  - **Biến thể B**: Baseline A + Các chỉ báo metadata có kiểm chứng.
  - **Biến thể C**: Baseline A + Metadata + Đặc trưng đồ thị phụ thuộc.
  - **Biến thể D**: Biến thể C + Tín hiệu lỗ hổng CVE đã qua xác minh ánh xạ (Triage Priority).
- 5.5. Cơ chế giải trình điểm số (Explainable Scoring) và giao diện hỗ trợ chuyên viên (Human-in-the-loop).

### Chương 6. Giao thức Thực nghiệm, Đo lường & Chi phí Tính toán (2–3 trang)
- 6.1. Thiết kế thực nghiệm: 3 seeds độc lập (42, 123, 2026) kết hợp 3 Grouped Folds theo Reference Family.
- 6.2. Kiểm toán rò rỉ dữ liệu (Leakage Audit Matrix): Triệt tiêu hoàn toàn rò rỉ họ package giữa train và test.
- 6.3. Định nghĩa các chỉ số đánh giá: Precision@5, Precision@10, Precision@20, 4 chiều Coverage (Name, Metadata, Graph, CVE Evidence), Update Time (thời gian làm mới tăng dần so với toàn phần).
- 6.4. Phương pháp ước lượng khoảng tin cậy Bootstrap 95% theo cụm họ package.
- 6.5. Môi trường phần cứng, hệ điều hành và công cụ đo lường tài nguyên (RAM, CPU, Wall-clock time).

### Chương 7. Kết quả Thực nghiệm, Phân tích Ablation & Sai số (3–5 trang)
- 7.1. Bảng kết quả thực nghiệm tổng hợp trên tập Fixture có kiểm soát.
- 7.2. Phân tích bóc tách thành phần (Ablation Study): Đánh giá đóng góp thực tế của Metadata và Graph so với Baseline A.
- 7.3. Kết quả đánh giá trên tập dữ liệu PyPI thực tế (279 ứng viên thực):
  - Phân tích xếp hạng rủi ro và các chỉ số Coverage.
  - Báo cáo trung thực tình trạng thiếu nhãn độc lập (`NO_GROUND_TRUTH`) và lý do không tạo nhãn giả.
- 7.4. Phân tích chi phí tính toán: Thời gian chạy (Wall time 3.253s), đỉnh bộ nhớ RAM (20.63 MB), khả năng mở rộng quy mô.
- 7.5. Phân tích các trường hợp lỗi điển hình (Error Analysis):
  - Các package tên ngắn (short names: 4 ký tự).
  - Các package plugin/extension hợp lệ bị cảnh báo nhầm (False Positives).
  - Các package có metadata trống hoặc bị xóa khỏi PyPI (HTTP 404).

### Chương 8. Thảo luận, Giới hạn Nghiên cứu & Kết luận (2–3 trang)
- 8.1. Thảo luận và trả lời 3 câu hỏi nghiên cứu (RQ1, RQ2, RQ3).
- 8.2. Các giới hạn cố hữu của đề tài (Snapshot-limited in-degree, Keyword CVE search, thiếu ground-truth toàn diện).
- 8.3. Hướng phát triển trong tương lai (Mở rộng đa hệ sinh thái, tích hợp feed OSV, cải thiện quy trình human triage).
- 8.4. Kết luận chung.

### Chương 9. Tài liệu tham khảo & Phụ lục (2–4 trang)
- Tài liệu tham khảo theo chuẩn IEEE / APA.
- Phụ lục A: Lược đồ cơ sở dữ liệu SQL chi tiết.
- Phụ lục B: Cấu hình hệ thống `default.yaml` và `experiment.yaml`.
- Phụ lục C: Ảnh chụp màn hình giao diện Web Streamlit 5 trang và Swagger REST API.
- Phụ lục D: Bảng ánh xạ đối chiếu chi tiết với Paper gốc.

