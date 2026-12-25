# Bảng Ánh Xạ Paper Nền và Đề Tài DT076

> Tài liệu bắt buộc theo `IMPLEMENTATION_PLAN.md` (§III, §VIII).
> Paper nền: **Charles Harry, Ido Sivan-Sevilla, Mark McDermott (2025). "Measuring the size and severity of the integrated cyber attack surface across US county governments". Journal of Cybersecurity, 11(1), tyae032.** https://doi.org/10.1093/cybsec/tyae032

---

## 1. Nguyên Tắc Cốt Lõi Về Mối Quan Hệ Nghiên Cứu

1. **Khác biệt về phạm vi và miền bài toán**:
   - Paper gốc nghiên cứu đo lường diện tích tấn công mạng (*cyber attack surface*) của **hạ tầng máy chủ/thiết bị Internet-facing của 3,095 chính quyền cấp quận (US County Governments)**.
   - Đề tài DT076 nghiên cứu **phát hiện package dependency đáng ngờ / typosquatting trên hệ sinh thái mã nguồn mở PyPI**.
2. **Không có sự so sánh trực tiếp hay tuyên bố vượt trội**:
   - Hai bài toán thuộc hai miền ứng dụng khác nhau. Dự án **không** tuyên bố đạt kết quả "tốt hơn" hoặc "vượt qua" paper.
   - Mọi sự kế thừa từ paper đều ở dạng **ADAPTATION (Thích ứng có chọn lọc về mặt phương pháp luận)**, tuyệt đối không có **DIRECT REPLICATION** số liệu.

---

## 2. Bảng Đối Chiếu Thành Phần (Mapping Matrix)

| Khái niệm trong Paper gốc (Harry et al., 2025) | Bản chất trong Paper | Thích ứng sang Đề tài DT076 (Hệ sinh thái PyPI) | Phân loại | Ghi chú & Giới hạn |
|---|---|---|---|---|
| **OSINT Attack Surface Enumeration** | Thu thập thông tin thiết bị công khai qua DNS, Shodan, Censys, quét cổng. | Thu thập metadata công khai chỉ đọc qua PyPI Simple API và PyPI JSON API. | **ADAPTATION** | Đề tài tuyệt đối không quét host, không quét port, không tải/thực thi mã độc. |
| **Attack Surface Entities** | Thiết bị mạng, dịch vụ (services/ports), phiên bản daemon. | Projects (packages), Releases (versions), Dependency requirements. | **ADAPTATION** | Thực thể chuyển từ thiết bị vật lý/dịch vụ sang module mã nguồn và cây phụ thuộc. |
| **Dependency / Integration Structure** | Mối liên kết dịch vụ nội bộ giữa các phòng ban county. | Đồ thị có hướng đa cạnh: `HAS_RELEASE`, `DEPENDS_ON_REQUIREMENT` (unresolved range). | **ADAPTATION** | Paper đo liên kết hạ tầng; DT076 dựng đồ thị phụ thuộc phiên bản. |
| **Surface Size & Diversity** | Số lượng thiết bị lộ diện, độ đa dạng của các loại service. | Thống kê bậc (in/out-degree), fan-out phụ thuộc, số lượng dự án có thể tiếp cận (reachable nodes). | **ADAPTATION** | Dùng các thuật toán đồ thị có giới hạn độ sâu (cycle-safe, capped depth). |
| **CVE Severity Metric** | Đo lường mức độ nghiêm trọng dựa trên điểm CVSS của các CVE gắn với service. | Tín hiệu `known_vulnerability_exposure` từ các CVE thuộc NIST NVD **đã qua xác minh ánh xạ**. | **ADAPTATION** | Paper gắn CVE qua banner; DT076 bắt buộc ánh xạ thủ công có bằng chứng, thiếu CVE coi là UNKNOWN chứ không gán bằng 0. |
| **CVE Density $\neq$ Likelihood of Exploitation** | Tác giả nhấn mạnh số lượng CVE không đồng nhất với khả năng bị khai thác thực tế. | Tách biệt triệt để 3 điểm số: `typosquatting_suspicion` (nghi ngờ giả mạo tên), `known_vulnerability_exposure` (lỗ hổng CVE), và `triage_priority` (thứ tự ưu tiên xử lý). | **ADAPTATION (Triết lý cốt lõi)** | Không đánh đồng "có CVE" là "mã độc typosquatting"; không coi "thiếu CVE" là "an toàn". |
| **Typosquatting & String Similarity** | *Hoàn toàn không có trong paper gốc.* | Baseline A (Levenshtein chuẩn hóa PEP 503) và các biến thể kết hợp metadata/graph. | **NEW CONTRIBUTION (Đóng góp mới của DT076)** | Phần nghiên cứu đặc thù của đề tài DT076. |

---

## 3. Ít Nhất 5 Giới Hạn và Điểm Cần Tái Lập Thận Trọng

1. **Giới hạn tiếp cận toàn văn**: Toàn văn paper bị trả về mã HTTP 403 khi truy cập tự động từ script ngày 2026-10-11. Mọi đối chiếu đều dựa trên metadata xác minh từ Crossref API và phần Abstract. Cần người đọc xác minh đối chiếu lại khi có quyền truy cập toàn văn tại thư viện trường.
2. **Khác biệt nền tảng định danh**: Trong paper, việc ánh xạ CVE vào thiết bị được thực hiện qua CPE của dịch vụ mạng. Trong PyPI, không có ánh xạ tự động 1-1 chính thức giữa PyPI project và CPE. Naive matching theo tên sẽ dẫn đến tỷ lệ dương tính giả cực cao.
3. **Dữ liệu thô và mã nguồn của paper**: Không có đường dẫn repository công khai chia sẻ mã nguồn trong bản Crossref metadata (`NOT_AVAILABLE`).
4. **Không có nhãn Typosquatting trong paper**: Paper không nhằm mục đích phát hiện giả mạo phần mềm, do đó không thể kế thừa bất kỳ nhãn dữ liệu huấn luyện nào từ paper.
5. **Thước đo xác suất khai thác (Exploitation Probability)**: Paper có xem xét xác suất khai thác thực tế (có thể dùng EPSS hoặc dữ liệu CISA KEV). Đề tài DT076 trong phạm vi local prototype chỉ sử dụng CVSS từ NVD cho các CVE đã xác minh ánh xạ.

