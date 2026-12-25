# DT076: Phát hiện package dependency đáng ngờ bằng metadata và đồ thị

Báo cáo cuối kỳ môn **An toàn và bảo mật hệ thống thông tin**.

| | |
|---|---|
| Sinh viên | Nguyễn Văn Phú, MSSV 1150080030, lớp 11_ĐH_CNPM1 |
| Giảng viên hướng dẫn | ThS. Phạm Trọng Huynh |
| Trường | Đại học Tài nguyên và Môi trường TP. Hồ Chí Minh, Khoa Công nghệ Thông tin |

## Giới thiệu

Typosquatting là kiểu tấn công đăng gói phần mềm có tên gần giống một gói phổ biến để người dùng cài nhầm. DT076 xếp hạng các gói PyPI cần được xem trước và nêu lý do cho từng điểm số, dựa trên ba nhóm tín hiệu:

- **Tên gói:** độ giống với 100 gói được tải nhiều nhất.
- **Metadata:** số release, tác giả, kho mã nguồn, mô tả trùng với gói thật...
- **Đồ thị phụ thuộc:** vị trí của gói trong quan hệ project, release và phụ thuộc.

Mức phơi nhiễm lỗ hổng CVE được tính riêng. Kết quả là danh sách ưu tiên để chuyên viên xem xét, **không phải kết luận gói độc hại**. Hệ thống chỉ đọc metadata công khai, không tải, cài hay chạy mã của các gói được xét.

## Kết quả chính

| Nội dung | Kết quả |
|---|---|
| Dữ liệu thật (mốc 11/10/2026) | 379 project, 17.545 release, 1.141 CVE |
| Đồ thị phụ thuộc | 1.919 đỉnh, 5.890 cạnh |
| Chấm điểm | 279 ứng viên trong 3,25 giây |
| So với chỉ so sánh tên | Thay đổi 8 trong 10 gói đứng đầu, số mức điểm tăng từ 14 lên 106 |
| P@5 trên bộ minh họa (16 nhãn) | 0,60 lên 1,00; khoảng tin cậy 95% của mức tăng có cận dưới bằng 0 |

Bộ dữ liệu thật chưa có nhãn nên không tính được Precision@K. P@5 ở trên đo trên bộ minh họa do đề tài tự xây dựng.

Xem thêm: [toàn bộ hình ảnh, sơ đồ](docs/hinh-anh/README.md) và [toàn bộ bảng biểu](docs/bang-bieu/README.md).

## Cài đặt

Yêu cầu: Git, **Python 3.12 trở lên** (đã chạy trên Python 3.13.5, Windows 11) và khoảng 1,5 GB ổ đĩa.

**Windows (PowerShell):**

```powershell
git clone https://github.com/NguyenPhust9/DT_076_Phathienpackagedangngo.git
cd DT_076_Phathienpackagedangngo
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.lock
pip install -e . --no-deps
```

**Linux / macOS:** thay hai dòng tạo và kích hoạt môi trường bằng:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

## Chạy chương trình

Repository đã có sẵn cơ sở dữ liệu và đồ thị, nên cài xong là mở được giao diện, không cần mạng:

```powershell
python app.py
```

Mở <http://localhost:8501>. Giao diện có năm trang: Tổng quan, Dữ liệu & Tiền xử lý, Xây dựng đồ thị, Phát hiện & Phân tích, Đánh giá & Kết quả.

Chạy API (tài liệu tại <http://127.0.0.1:8000/docs>):

```powershell
uvicorn package_risk.api.main:app --port 8000
```

| Endpoint | Chức năng |
|---|---|
| `GET /health` | Trạng thái hệ thống |
| `GET /packages` | Danh sách gói |
| `GET /packages/{name}` | Chi tiết gói |
| `GET /packages/{name}/risk` | Điểm và lời giải thích |
| `GET /packages/{name}/graph` | Đồ thị quanh gói |
| `GET /experiments` | Các lần chạy thí nghiệm |
| `POST /reviews` | Lưu kết luận của chuyên viên |

Chạy 139 kiểm thử tự động (không cần mạng):

```powershell
pytest -q
```

## Chạy lại từ dữ liệu thô

`--dataset` nhận `fixture` (bộ minh họa) hoặc `real` (bộ thật). Các lệnh dưới đây ghi đè lên `data/processed/`:

```powershell
python scripts/prepare.py --offline --dataset real
python scripts/build_graph.py --offline --dataset real
python scripts/run_experiments.py --dataset real --allow-unlabeled
```

Kết quả mỗi lần chạy nằm trong `experiments/results/<run_id>/`. Với bộ minh họa, đổi thành `--dataset fixture` và bỏ `--allow-unlabeled`.

Thu thập dữ liệu mới (cần mạng, sẽ thay đổi snapshot dùng trong báo cáo):

```powershell
python scripts/collect_pypi.py --dataset real
python scripts/collect_nvd.py --dataset real --max-projects 10
```

## Cấu hình và bảo mật

Không bắt buộc cấu hình thêm. Khi cần, chép `.env.example` thành `.env`:

| Biến | Ý nghĩa |
|---|---|
| `NVD_API_KEY` | Khóa NVD để tăng tốc thu thập, có thể để trống |
| `PACKAGE_RISK_DATASET` | `real` hoặc `fixture`, dùng cho API và giao diện |
| `PACKAGE_RISK_CONTACT` | Thông tin liên hệ gửi kèm yêu cầu HTTP |

File `.env` đã nằm trong `.gitignore`. Repository không chứa mật khẩu, API key hay token.

## Cấu trúc thư mục

```text
├── app.py                 # Khởi động giao diện
├── configs/               # Tham số, trọng số và ngưỡng
├── data/
│   ├── fixtures/          # Bộ minh họa (gói hư cấu, có nhãn)
│   ├── raw/               # JSON gốc từ PyPI và NVD
│   ├── labels/            # Gói tham chiếu, ứng viên, ánh xạ CVE
│   ├── processed/         # SQLite và đồ thị
│   └── manifest.jsonl     # Nguồn và mã băm SHA-256 của từng file
├── docs/
│   ├── hinh-anh/          # Hình, sơ đồ, ảnh giao diện
│   ├── bang-bieu/         # Bảng biểu (Markdown và CSV)
│   └── *.md               # Mô tả dữ liệu, phương pháp nghiên cứu
├── experiments/results/   # Kết quả thí nghiệm dùng trong báo cáo
├── reports/               # Đề cương, kịch bản demo
├── scripts/               # Các lệnh thu thập, xử lý, thí nghiệm
├── src/package_risk/      # Mã nguồn chính
└── tests/                 # Kiểm thử tự động
```

## Nguồn dữ liệu và bài báo nền

- [PyPI](https://docs.pypi.org/api/), [NVD](https://nvd.nist.gov/) và [Top PyPI Packages](https://hugovk.github.io/top-pypi-packages/). Dữ liệu thuộc về các nguồn tương ứng, chỉ dùng cho mục đích học tập.
- C. Harry, I. Sivan-Sevilla, M. McDermott, "Measuring the size and severity of the integrated cyber attack surface across US county governments", *Journal of Cybersecurity*, 2025. [doi:10.1093/cybsec/tyae032](https://doi.org/10.1093/cybsec/tyae032)
