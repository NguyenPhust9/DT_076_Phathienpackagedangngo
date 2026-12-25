# Kịch Bản Trình Diễn & Bảo Vệ Đồ Án (Demo Script) — DT076

Tài liệu hướng dẫn sinh viên hoặc nghiên cứu viên thực hiện demo trực tiếp đồ án DT076 trong 5–7 phút (IMPLEMENTATION_PLAN §VIII, §X).

---

## 1. Chuẩn Bị Trước Khi Demo (1 Phút)

Mở 2 cửa sổ terminal PowerShell tại thư mục gốc của dự án:
```powershell
# Di chuyển vào thư mục project
cd G:\DT076_CK_1150080030\DT076

# Kích hoạt môi trường ảo Python
.\.venv\Scripts\Activate.ps1
```

Kiểm tra nhanh tình trạng hệ thống:
```powershell
pytest -q
```
*Kết quả kỳ vọng: 139 passed (100% tests thành công).*

---

## 2. Kịch Bản Demo Từng Bước

### Bước 1: Trình diễn Khả Năng Tái Lập Offline & Xây Dựng Đồ Thị (1 Phút)
- **Hành động**: Chạy lệnh import và dựng đồ thị từ snapshot:
  ```powershell
  python scripts/prepare.py --offline --dataset fixture
  python scripts/build_graph.py --offline --dataset fixture
  ```
- **Lời thuyết minh**:
  > *"Kính thưa Hội đồng, hệ thống hoạt động hoàn toàn offline trên snapshot dữ liệu đã được băm SHA-256 và lập danh mục xuất xứ trong `data/manifest.jsonl`. Tại bước này, hệ thống đã nạp 30 package, phân tích cú pháp 69 dependency requirements nhận biết phiên bản theo chuẩn PEP 508, loại bỏ các bản ghi sau mốc snapshot cutoff, và phát hiện tự động 2 chu trình phụ thuộc thực tế trong hệ thống."*

---

### Bước 2: Chạy Thực Nghiệm Đánh Giá Đa Lần & Ablation (1 Phút)
- **Hành động**: Chạy thực nghiệm 3 seeds $\times$ 3 grouped folds:
  ```powershell
  python scripts/run_experiments.py --dataset fixture
  ```
- **Lời thuyết minh**:
  > *"Hệ thống thực thi giao thức đánh giá nghiêm ngặt: chia nhóm theo reference family (chống rò rỉ tên 100%), lặp 3 seed [42, 123, 2026] và tính khoảng tin cậy Bootstrap 95%. Kết quả bóc tách (Ablation) cho thấy khi kết hợp Metadata và Graph (Variant C), trên fixture hư cấu, Precision@5 là 1.00 so với 0.60 của Baseline A. Tuy nhiên khoảng tin cậy của mức chênh vẫn chứa 0 và đây chỉ là dữ liệu demo, nên chưa kết luận được Variant C tốt hơn."*

---

### Bước 3: Khởi Động REST API & Trình Diễn Swagger UI (1 Phút)
- **Hành động**: Khởi chạy FastAPI server:
  ```powershell
  uvicorn package_risk.api.main:app --port 8000
  ```
- **Thao tác**: Mở trình duyệt tại `http://127.0.0.1:8000/docs`
- **Các điểm cần chỉ ra**:
  1. `GET /health`: Trạng thái hệ thống và mốc snapshot cutoff.
  2. `GET /packages/htpkit/risk`: Điểm số rủi ro giải trình chi tiết (Score Explanation), tách biệt hoàn toàn 3 điểm số: `typosquatting_suspicion`, `known_vulnerability_exposure`, và `triage_priority`.
  3. `POST /reviews`: Endpoint cho phép analyst ghi nhận đánh giá vào cơ sở dữ liệu.

---

### Bước 4: Trình Diễn Giao Diện Web Dashboard Streamlit (2–3 Phút)
- **Hành động**: Mở terminal thứ 2 và chạy:
  ```powershell
  streamlit run src/package_risk/ui/app.py
  ```
- **Thao tác lần lượt trên 5 trang**:
  1. **Trang 1 - Tổng quan**:
     - Cho thấy tổng quan số lượng project, release, quan hệ phụ thuộc, và báo cáo dữ liệu thiếu (Missingness report).
     - Chuyển đổi giữa chế độ `fixture` (DEMO) và `real` (RESEARCH).
  2. **Trang 2 - Tra cứu package**:
     - Chọn `httpkit` (reference): giải thích tại sao dù có CVE nhưng phiên bản mới nhất đã vá lỗi thì exposure là `None` và trạng thái là `VERIFIED_NOT_AFFECTED_LATEST`.
     - Chọn `htpkit` (typosquatting candidate): chỉ ra các chỉ báo nghi ngờ (trùng summary, trỏ về repo của httpkit, suspicion C cao).
  3. **Trang 3 - Đồ thị phụ thuộc (Graph)**:
     - Chọn `httpkit`, điều chỉnh thanh trượt độ sâu (Depth).
     - Trình diễn đồ thị tương tác Plotly: nút màu xanh lá (reference), nút cam (releases), nút đỏ (verified CVEs).
  4. **Trang 4 - Cảnh báo & Triage**:
     - Bảng xếp hạng các ứng viên theo thứ tự ưu tiên `Triage Priority`.
     - Nhập form đánh giá analyst: ghi nhận nhãn `positive`, nhập tên reviewer, ấn nút "Lưu kết quả thẩm định". Xem kết quả cập nhật ngay lập tức bên dưới.
  5. **Trang 5 - Kết quả thực nghiệm**:
     - Xem lại các đợt chạy thực nghiệm trước đó, biểu đồ so sánh Precision@K giữa Baseline A và các biến thể B/C/D.

---

## 3. Câu Hỏi Thường Gặp Của Hội Đồng & Cách Trả Lời

- **Hỏi**: *Tại sao điểm số không kết luận một package là "MÃ ĐỘC" (Malicious)?*
  - **Đáp**: *"Theo nguyên tắc an toàn thông tin, metadata công khai chỉ cho phép xác định 'Mức độ đáng ngờ để ưu tiên thẩm định' (Candidate for Analyst Review). Chúng tôi không thực thi mã độc nên không được phép đưa ra phán quyết độc hại khi chưa có bằng chứng động/tĩnh chuyên sâu."*
- **Hỏi**: *Tại sao kết quả trên tập PyPI thật lại ghi là `NO_GROUND_TRUTH`?*
  - **Đáp**: *"Để tuân thủ tính liêm chính học thuật và nguyên tắc số 1 trong Master Prompt: không tự ý bịa đặt nhãn hay ngụy tạo kết quả nghiên cứu. Tập PyPI thật đã được thu thập 379 projects và 1,080 CVEs thật, nhưng nhãn ground-truth cần nguồn xác minh độc lập được giảng viên phê duyệt trước khi tính Precision@K."*

