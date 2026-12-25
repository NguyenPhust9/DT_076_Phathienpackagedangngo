# Phiếu tái lập / thích ứng paper (Paper Replication Sheet)

> Trạng thái: **Phase 0 — chỉ dựa trên metadata Crossref và abstract đã đọc được**.
> Toàn văn (full text) trên academic.oup.com trả về **HTTP 403** khi truy cập tự động
> ngày 2026-10-11 (xem Ambiguity log). Mọi số liệu ngoài abstract được đánh dấu
> `NOT_VERIFIED` và **không** được dùng trong báo cáo cho đến khi người thực hiện đọc toàn văn.

## 1. Bibliographic entry (đã xác minh qua Crossref API)

| Trường | Giá trị | Nguồn |
|---|---|---|
| Title | Measuring the size and severity of the integrated cyber attack surface across US county governments | `https://api.crossref.org/works/10.1093/cybsec/tyae032` |
| Authors | Charles Harry; Ido Sivan-Sevilla; Mark McDermott (University of Maryland) | Crossref |
| Journal | Journal of Cybersecurity, Vol. 11, Issue 1, article `tyae032` | Crossref |
| Published online | 2025-01-17 | Crossref (`published-online`) |
| DOI | https://doi.org/10.1093/cybsec/tyae032 | Crossref |
| License | CC BY-NC-ND 4.0 (theo trường `license` trong Crossref) | Crossref |

Trích dẫn đề xuất (APA): Harry, C., Sivan-Sevilla, I., & McDermott, M. (2025). Measuring the size and severity of the integrated cyber attack surface across US county governments. *Journal of Cybersecurity, 11*(1), tyae032. https://doi.org/10.1093/cybsec/tyae032

## 2. Câu hỏi nghiên cứu của paper (theo abstract)
- Đo lường, liệt kê, tổng hợp và đánh giá *attack surface* Internet-facing của chính quyền cấp quận (county) Hoa Kỳ.
- So sánh các thước đo đa dạng (diversity) và mức độ nghiêm trọng (severity) dựa trên *service* và dựa trên *CVE*; tương quan với dân số county.
- Mối quan hệ giữa mật độ CVE và khả năng bị khai thác (likelihood of exploitation).

## 3. Giả định (suy ra từ abstract — cần xác nhận với toàn văn)
- Thiết bị Internet-facing có thể quy về county bằng phương pháp OSINT. (`NOT_VERIFIED` chi tiết phương pháp)
- CVE gắn với dịch vụ/phiên bản phát hiện được là đại diện cho mức độ dễ tổn thương. (`NOT_VERIFIED`)

## 4. Data scope (chỉ phần có trong abstract)
- "42 735 Internet-facing devices across 3095 US county governments (98% of all counties)" — trích abstract (Crossref).
- Nguồn dữ liệu OSINT cụ thể (ví dụ công cụ/search engine nào): `NOT_VERIFIED`.
- Thời điểm thu thập: `NOT_VERIFIED`.

## 5. Pipeline (mức khái quát theo abstract)
1. Thu thập OSINT về thiết bị/dịch vụ công khai của county.
2. Gán thiết bị → county (attribution).
3. Liệt kê service và CVE liên quan.
4. Tính các thước đo size, diversity (service-based, CVE-based), severity.
5. Phân tích tương quan với dân số; phân tích CVE density vs. probability of exploitation.
6. Tổng hợp "integrated/aggregated attack surface" quốc gia.

Chi tiết từng bước (công thức, ngưỡng, công cụ): `NOT_VERIFIED` — cần đọc toàn văn.

## 6. Metrics của paper
- Size (số thiết bị/dịch vụ exposed), diversity (service- và CVE-based), severity (dựa CVE), xác suất khai thác.
- Công thức chính xác: `NOT_VERIFIED`.

## 7. Số liệu thực của paper (chỉ trích từ abstract)
| Số liệu | Trích dẫn | Vị trí |
|---|---|---|
| 42 735 thiết bị | "By collecting data on 42 735 Internet-facing devices…" | Abstract |
| 3095 county | "…across 3095 US county governments (98% of all counties)" | Abstract |

Không có số trang vì chỉ đọc được abstract. Các số khác: chưa trích.

## 8. Phân loại khả năng tái lập

| Thành phần paper | Phân loại | Lý do |
|---|---|---|
| Thu thập OSINT thiết bị county | **NON-REPLICABLE trong đề tài** | Ngoài phạm vi (cấm quét host/domain); khác miền. |
| Kết quả số (42 735, 3095, tương quan) | **NON-REPLICABLE** | Khác miền; không có raw data/code (xem §11). |
| Ý tưởng "thu thập dữ liệu công khai có provenance" | **ADAPTATION** | → metadata công khai PyPI JSON API + NVD feed. |
| Thực thể attack surface (device/service) | **ADAPTATION** | → project / release / dependency requirement. |
| Severity dựa CVE | **ADAPTATION** | → `known_vulnerability_exposure` từ CVE đã xác minh ánh xạ. |
| Size / diversity của surface | **ADAPTATION** | → thống kê graph (số node, cạnh, fan-out, reachable). |
| CVE density ≠ exploitation | **ADAPTATION (cảnh báo)** | → không đồng nhất "có CVE" với "nguy hiểm/độc hại"; tách 3 điểm số. |
| Direct replication | **KHÔNG CÓ** | Không có thành phần nào được tái lập trực tiếp. |

## 9. Mapping paper → project
Xem chi tiết tại [`paper_to_project_mapping.md`](paper_to_project_mapping.md). Tóm tắt:
- OSINT acquisition → public metadata (PyPI JSON API, NVD CVE API 2.0).
- Surface entities → package / version / dependency.
- CVE severity → known vulnerability evidence (chỉ mapping đã xác minh).
- Size/diversity → graph characteristics.
- **Không so sánh trực tiếp metric giữa hai miền.** Paper **không** nghiên cứu typosquatting hay dependency graph; mọi phần typosquatting là đóng góp/thiết kế riêng của đề tài.

## 10. Hạn chế / điểm cần tái lập (≥5)
1. Chỉ đọc được abstract; phương pháp chi tiết và số liệu ngoài abstract chưa xác minh.
2. Khác miền: hạ tầng Internet-facing của county vs. hệ sinh thái package PyPI; kết luận paper không chuyển giao trực tiếp.
3. Paper dùng OSINT quét/thu thập thiết bị; đề tài cấm quét hệ thống, chỉ dùng registry/feed công khai → bước thu thập không thể tái lập.
4. Ánh xạ CVE → thực thể trong paper (service banner → CVE) khác bản chất với CVE → PyPI project (CPE không phải tên PyPI); cần xác minh thủ công.
5. Paper không cung cấp nhãn "malicious/typosquatting"; đề tài phải tự xây ground truth độc lập — điểm nghẽn chính của đánh giá.
6. Tính sẵn có của raw dataset/code: `NOT_AVAILABLE` (chưa tìm thấy, xem §11).
7. Thước đo xác suất khai thác (exploitation probability) trong paper không có tương đương được kiểm chứng trong đề tài (không dùng EPSS vì ngoài nguồn được phép).

## 11. Data/code availability
- Kết quả tìm kiếm (2026-10-11): truy vấn web theo tiêu đề paper trả về trang OUP, bài giới thiệu (afcea.org), trang odu.edu; **không** thấy liên kết repository dữ liệu/mã nguồn trong kết quả.
- Trạng thái: **NOT_AVAILABLE** (chưa xác nhận; cần kiểm tra mục "Data availability" trong toàn văn).

## 12. Ambiguity log
| Ngày | Vấn đề | Xử lý |
|---|---|---|
| 2026-10-11 | `academic.oup.com/.../7959399` trả HTTP 403 với client tự động | Dùng Crossref API (metadata + abstract). Đánh dấu chi tiết `NOT_VERIFIED`. |
| 2026-10-11 | Nguồn thứ cấp (afcea.org) nhắc cùng số liệu 42 735 / 3095 | Chỉ dùng số liệu có trong abstract Crossref. |
| 2026-10-11 | Mức "tái lập có chọn lọc" cho paper khác miền | `NEEDS_INSTRUCTOR_CONFIRMATION` (DECISIONS.md D-001). |

