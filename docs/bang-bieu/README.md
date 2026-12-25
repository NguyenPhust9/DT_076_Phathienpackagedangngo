# Bảng biểu

Các bảng trong báo cáo DT076, kèm bản CSV.

## Bảng 1.1. Ảnh hưởng của gói mạo danh đến ba mục tiêu an toàn

[Tải CSV](bang-1-01-anh-huong-cua-goi-mao-danh-den-ba-muc-tieu-an-toan.csv)

| Mục tiêu | Nội dung | Ảnh hưởng khi cài gói mạo danh |
|---|---|---|
| Tính bí mật | Chỉ người có quyền mới đọc được thông tin | Đọc và gửi ra ngoài mật khẩu, khóa API, biến môi trường |
| Tính toàn vẹn | Thông tin không bị sửa đổi trái phép | Sửa mã nguồn hoặc chèn mã vào sản phẩm được dựng trên máy đã nhiễm |
| Tính sẵn sàng | Hệ thống hoạt động được khi cần | Xóa file, chiếm tài nguyên hoặc làm ứng dụng ngừng chạy |

## Bảng 1.2. Các kiểu khác biệt tên được nhận biết

[Tải CSV](bang-1-02-cac-kieu-khac-biet-ten-duoc-nhan-biet.csv)

| Kiểu | Cách nhận biết | Ví dụ |
|---|---|---|
| Chèn, bỏ, thay ký tự | Khoảng cách Levenshtein bằng 1 | numpyr, httpkt |
| Đổi chỗ hai ký tự | Khoảng cách OSA bằng 1, Levenshtein bằng 2 | jsonfsat và jsonfast |
| Khác dấu phân cách | Bỏ dấu gạch ngang thì hai tên trùng nhau | attr-s và attrs |
| Ký tự gần giống hình | Quy đổi các cặp như rn và m, 1 và l | webfrarne và webframe |
| Thêm tiền tố, hậu tố | Tên gốc là một phần của tên mới | websockets3 |
| Sửa nhiều chỗ | Khoảng cách từ 2, không thuộc kiểu nào ở trên | (các trường hợp còn lại) |

## Bảng 1.3. Các mức nghiêm trọng theo phiên bản CVSS

[Tải CSV](bang-1-03-cac-muc-nghiem-trong-theo-phien-ban-cvss.csv)

| Mức nghiêm trọng | CVSS v2 | CVSS v3 và v4 |
|---|---|---|
| Không | – | 0,0 |
| Thấp | 0,0 – 3,9 | 0,1 – 3,9 |
| Trung bình | 4,0 – 6,9 | 4,0 – 6,9 |
| Cao | 7,0 – 10,0 | 7,0 – 8,9 |
| Nghiêm trọng | – | 9,0 – 10,0 |

## Bảng 1.4. Tóm tắt các hướng tiếp cận liên quan

[Tải CSV](bang-1-04-tom-tat-cac-huong-tiep-can-lien-quan.csv)

| Hướng | Công trình | Nội dung chính | Liên hệ với đề tài |
|---|---|---|---|
| Khảo sát và phân loại tấn công | [1] | Thu thập các vụ tấn công, phân loại điểm bị tấn công và nêu hướng nghiên cứu | Xác định typosquatting là mối đe dọa cần xử lý |
| So sánh tên gói | [2], [4] | Tìm gói có tên gần giống gói phổ biến trên PyPI và npm | Cơ sở của biến thể A |
| Phân tích nội dung gói | [5], [6] | Phân tích mã nguồn, metadata và hành vi khi chạy | Tín hiệu mạnh hơn nhưng phải tải hoặc chạy gói |
| Đối chiếu mã nguồn và bản phát hành | [7] | Kiểm tra gói phát hành có khớp với kho mã nguồn hay không | Gợi ý dùng liên kết kho mã làm dấu hiệu |

## Bảng 1.5. Phần kế thừa từ bài báo nền

[Tải CSV](bang-1-05-phan-ke-thua-tu-bai-bao-nen.csv)

| Ý trong bài báo [8] | Cách áp dụng trong DT076 |
|---|---|
| Đo rủi ro từ dữ liệu công khai, không can thiệp vào đối tượng | Chỉ đọc metadata của PyPI và NVD, không tải hoặc chạy gói |
| Dùng nhiều thước đo thay vì một con số | Tách điểm tên, metadata, đồ thị và phơi nhiễm CVE |
| Mật độ CVE không phản ánh khả năng bị khai thác | Không dùng số lượng CVE làm dấu hiệu gói đáng ngờ |

## Bảng 1.6. Tính khoảng cách Levenshtein giữa paandas và pandas

[Tải CSV](bang-1-06-tinh-khoang-cach-levenshtein-giua-paandas-va-pandas.csv)

|  | – | p | a | n | d | a | s |
|---|---|---|---|---|---|---|---|
| – | 0 | 1 | 2 | 3 | 4 | 5 | 6 |
| p | 1 | 0 | 1 | 2 | 3 | 4 | 5 |
| a | 2 | 1 | 0 | 1 | 2 | 3 | 4 |
| a | 3 | 2 | 1 | 1 | 2 | 2 | 3 |
| n | 4 | 3 | 2 | 1 | 2 | 3 | 3 |
| d | 5 | 4 | 3 | 2 | 1 | 2 | 3 |
| a | 6 | 5 | 4 | 3 | 2 | 1 | 2 |
| s | 7 | 6 | 5 | 4 | 3 | 2 | 1 |

## Bảng 1.7. Các câu hỏi nghiên cứu của đề tài

[Tải CSV](bang-1-07-cac-cau-hoi-nghien-cuu-cua-de-tai.csv)

| Mã | Câu hỏi nghiên cứu |
|---|---|
| RQ1 | Metadata và đồ thị làm thay đổi thứ hạng ứng viên như thế nào so với chỉ dùng độ giống tên? |
| RQ2 | Thêm metadata và đồ thị có làm tăng Precision@K so với biến thể A không? |
| RQ3 | Dữ liệu công khai đủ đến mức nào để tính các dấu hiệu, và dấu hiệu nào thật sự phân biệt được các gói? |
| RQ4 | Chi phí thời gian và bộ nhớ để chấm điểm và cập nhật là bao nhiêu? |

## Bảng 2.1. Các yêu cầu chức năng

[Tải CSV](bang-2-01-cac-yeu-cau-chuc-nang.csv)

| Mã | Yêu cầu | Người dùng | Module |
|---|---|---|---|
| CN1 | Thu thập tên gói, metadata và CVE, ghi nguồn vào manifest | Người vận hành | collection |
| CN2 | Chuẩn hóa tên, phân tích yêu cầu phụ thuộc và nhập vào cơ sở dữ liệu | Người vận hành | processing, storage |
| CN3 | Dựng đồ thị phụ thuộc và tính đặc trưng | Người vận hành | graph |
| CN4 | Chấm điểm theo năm biến thể, kèm lời giải thích | Người vận hành | scoring |
| CN5 | Đánh giá bằng P@K, bootstrap và chia fold | Người vận hành | evaluation |
| CN6 | Tra cứu gói, điểm số và đồ thị lân cận | Chuyên viên | api, ui |
| CN7 | Ghi kết luận kèm liên kết bằng chứng | Chuyên viên | analyst, ui |

## Bảng 2.2. Các yêu cầu phi chức năng

[Tải CSV](bang-2-02-cac-yeu-cau-phi-chuc-nang.csv)

| Yêu cầu | Cách đáp ứng |
|---|---|
| An toàn | Chỉ đọc metadata, không tải và không chạy mã của gói |
| Truy vết | Mỗi file dữ liệu thô có địa chỉ nguồn, thời điểm tải và mã SHA-256 |
| Chạy lại được | Cùng một bộ dữ liệu thô, chạy lại nhiều lần không tạo bản ghi trùng |
| Ngoại tuyến | Chỉ bước thu thập cần mạng; các bước sau dùng dữ liệu đã lưu |
| Minh bạch | Dữ liệu thiếu được ghi là UNKNOWN và lưu cùng kết quả chấm điểm |
| Bảo vệ khóa API | Đọc từ biến môi trường và che khi ghi log |

## Bảng 2.3. Nguồn dữ liệu và đặc tả kỹ thuật

[Tải CSV](bang-2-03-nguon-du-lieu-va-dac-ta-ky-thuat.csv)

| Nguồn | Nội dung sử dụng | Địa chỉ |
|---|---|---|
| PyPI API | Danh sách tên, metadata | https://docs.pypi.org/api/ |
| PEP 503 | Quy tắc chuẩn hóa tên gói | https://peps.python.org/pep-0503/ |
| PEP 508 | Cú pháp yêu cầu phụ thuộc | https://peps.python.org/pep-0508/ |
| NVD API 2.0 | CVE, CVSS, CPE | https://nvd.nist.gov/developers/vulnerabilities |
| NVD Data Feeds | File Modified | https://nvd.nist.gov/vuln/data-feeds |
| Top PyPI Packages | 100 gói được tải nhiều nhất | https://hugovk.github.io/top-pypi-packages/ |

## Bảng 2.4. Số ứng viên còn lại qua từng bước

[Tải CSV](bang-2-04-so-ung-vien-con-lai-qua-tung-buoc.csv)

| Bước | Điều kiện | Số lượng |
|---|---|---|
| 1 | Tên gói trong snapshot | 912.555 |
| 2 | Dài từ bốn ký tự, độ giống từ 0,80 với một gói tham chiếu | 494 |
| 3 | Lấy mẫu ngẫu nhiên với seed 42 | 300 |
| 4 | PyPI trả về metadata | 289 |
| 5 | Có dữ liệu trước mốc 11/10/2026 | 279 |

## Bảng 2.5. Thống kê bộ dữ liệu thật

[Tải CSV](bang-2-05-thong-ke-bo-du-lieu-that.csv)

| Đối tượng | Số lượng | Ghi chú |
|---|---|---|
| Project | 379 | 100 tham chiếu, 279 ứng viên |
| Release | 17.545 | 934 release có thu thập metadata phụ thuộc |
| Release có khai báo phụ thuộc | 563 | Trong 934 release đã thu thập |
| Yêu cầu phụ thuộc | 4.956 | 2.659 tùy chọn; 2.796 có điều kiện môi trường |
| CVE | 1.141 | Từ API và data feed của NVD |
| Ánh xạ CVE chưa xác minh | 29 | Không đưa vào tính điểm |
| Ánh xạ CVE đã xác minh | 0 | Không gói nào có điểm phơi nhiễm |

## Bảng 2.6. Các module chính trong mã nguồn

[Tải CSV](bang-2-06-cac-module-chinh-trong-ma-nguon.csv)

| Module | File chính | Vai trò |
|---|---|---|
| collection | http, pypi, nvd, nvd_feed, references, manifest | Tải dữ liệu, thử lại khi lỗi tạm thời, chọn ứng viên và ghi manifest |
| processing | names, dependencies, cve_mapping, importer | Chuẩn hóa tên, phân tích yêu cầu phụ thuộc, kiểm tra ánh xạ CVE và nhập dữ liệu |
| storage | storage | Tạo bảng và truy vấn SQLite |
| graph | builder, features, export | Dựng đồ thị, tính đặc trưng và xuất JSON |
| scoring | baseline, metadata, graph_score, combined | Tính điểm từng thành phần, năm biến thể và lời giải thích |
| evaluation | metrics, split, runner | Tính P@K, bootstrap, chia fold và ghi kết quả |
| analyst | reviews | Kiểm tra và lưu kết luận của chuyên viên |
| api | main | Bảy endpoint FastAPI |
| ui | app, graph_view | Năm trang Streamlit và phần vẽ đồ thị |

## Bảng 2.7. Năm biến thể chấm điểm

[Tải CSV](bang-2-07-nam-bien-the-cham-diem.csv)

| Biến thể | Tên | Metadata | Đồ thị | CVE đã xác minh | Mục đích |
|---|---|---|---|---|---|
| A | Có | Không | Không | Không | Mốc so sánh |
| A+graph | Có | Không | Có | Không | Tách ảnh hưởng của đồ thị |
| B | Có | Có | Không | Không | Tách ảnh hưởng của metadata |
| C | Có | Có | Có | Không | Điểm nghi ngờ chính |
| D | Có | Có | Có | Có | Thứ tự ưu tiên xử lý |

## Bảng 2.8. Các dấu hiệu và trọng số

[Tải CSV](bang-2-08-cac-dau-hieu-va-trong-so.csv)

| Nhóm | Dấu hiệu | Điều kiện | Trọng số |
|---|---|---|---|
| Metadata | Release đầu mới xuất hiện | Chưa tới 90 ngày trước mốc dữ liệu | 1,00 |
| Metadata | Chỉ có một release | Tổng số release bằng 1 | 0,50 |
| Metadata | Thông tin tác giả thiếu | Có dưới 2 trong 4 trường tác giả, email, giấy phép, mô tả | 0,75 |
| Metadata | Không có liên kết mã nguồn | Không có địa chỉ kho mã nhận biết được | 0,50 |
| Metadata | Chép mô tả | Mô tả trùng với gói tham chiếu | 1,50 |
| Metadata | Trỏ tới kho mã tham chiếu | Có chung kho mã với gói tham chiếu | 1,50 |
| Metadata | Mọi release bị thu hồi | Tất cả release có trạng thái yanked | 0,50 |
| Đồ thị | Không có gói phụ thuộc vào | Không project khác trong snapshot cần gói này | 0,50 |
| Đồ thị | Phụ thuộc vào gói giống tên | Release mới nhất cần chính gói tham chiếu | 1,50 |
| Đồ thị | Ít phụ thuộc trực tiếp | Tối đa 1 phụ thuộc bắt buộc | 0,25 |
| Đồ thị | Tới gói thiếu metadata | Từ 50% gói đi tới được thiếu metadata | 0,25 |

## Bảng 2.9. Tính điểm cho gói htpkit

[Tải CSV](bang-2-09-tinh-diem-cho-goi-htpkit.csv)

| Biến thể | Phép tính | Điểm |
|---|---|---|
| A | 0,857 | 0,857 |
| A+graph | (0,60 × 0,857 + 0,15 × 1,00) / 0,75 | 0,886 |
| B | (0,60 × 0,857 + 0,25 × 0,84) / 0,85 | 0,852 |
| C | 0,60 × 0,857 + 0,25 × 0,84 + 0,15 × 1,00 | 0,874 |
| D | 0,70 × 0,874 + 0,30 × 0 | 0,612 |

## Bảng 2.10. Các endpoint của API

[Tải CSV](bang-2-10-cac-endpoint-cua-api.csv)

| Phương thức | Đường dẫn | Chức năng |
|---|---|---|
| GET | /health | Trạng thái và thống kê của bộ dữ liệu đang dùng |
| GET | /packages | Danh sách gói, có tìm kiếm và phân trang |
| GET | /packages/{name} | Metadata, release và phụ thuộc của một gói |
| GET | /packages/{name}/risk | Điểm và lời giải thích |
| GET | /packages/{name}/graph | Đồ thị lân cận, giới hạn độ sâu và số đỉnh |
| GET | /experiments | Danh sách các lần chạy thí nghiệm |
| POST | /reviews | Ghi kết luận của chuyên viên |

## Bảng 2.11. Các chỉ số đánh giá

[Tải CSV](bang-2-11-cac-chi-so-danh-gia.csv)

| Chỉ số | Cách đo | Câu hỏi |
|---|---|---|
| Độ trùng nhóm đầu | Số gói chung giữa K gói đầu của hai biến thể | RQ1 |
| Số mức điểm | Số giá trị điểm khác nhau trên 279 ứng viên | RQ1 |
| P@5, P@10, P@20 | Số nhãn dương chia cho số gói có nhãn đã xét, tối đa K | RQ2 |
| Khoảng tin cậy 95% | Bootstrap 1.000 lần theo nhóm gói tham chiếu | RQ2 |
| Độ bao phủ | Tỉ lệ ứng viên có đủ mọi dấu hiệu của một nhóm | RQ3 |
| Thời gian, bộ nhớ | Thời gian thực, tracemalloc và mức tăng RSS | RQ4 |
| Cập nhật một gói | Thời gian tính lại khi một project thay đổi | RQ4 |

## Bảng 3.1. Môi trường thực nghiệm

[Tải CSV](bang-3-01-moi-truong-thuc-nghiem.csv)

| Thành phần | Thông tin |
|---|---|
| Hệ điều hành | Windows 11 |
| Bộ xử lý, bộ nhớ | 6 nhân, 12 luồng; khoảng 24 GB RAM |
| Python | 3.13.5 |
| Đồ thị và so tên | networkx 3.7, RapidFuzz 3.14.6, packaging 26.3 |
| API và giao diện | FastAPI 0.143.0, Streamlit 1.65.0, Plotly 7.1.0 |
| Kiểm thử | pytest 9.1.1, ruff 0.17.0 |

## Bảng 3.2. Các lệnh chạy hệ thống

[Tải CSV](bang-3-02-cac-lenh-chay-he-thong.csv)

| Bước | Lệnh | Công việc |
|---|---|---|
| 1 | python scripts/collect_pypi.py --dataset real | Tải metadata PyPI (cần mạng) |
| 2 | python scripts/collect_nvd.py --dataset real --max-projects 10 | Tải CVE từ NVD (cần mạng) |
| 3 | python scripts/prepare.py --offline --dataset real | Tạo cơ sở dữ liệu SQLite |
| 4 | python scripts/build_graph.py --offline --dataset real | Dựng đồ thị và thống kê |
| 5 | python scripts/run_experiments.py --dataset real --allow-unlabeled | Chấm điểm và ghi kết quả |
| 6 | python app.py | Mở giao diện web |
| 7 | uvicorn package_risk.api.main:app --port 8000 | Mở API |
| 8 | pytest -q | Chạy kiểm thử tự động |

## Bảng 3.3. Quy mô đồ thị của hai bộ dữ liệu

[Tải CSV](bang-3-03-quy-mo-do-thi-cua-hai-bo-du-lieu.csv)

| Thành phần | Bộ minh họa | Bộ thật |
|---|---|---|
| Đỉnh project | 38 | 985 |
| Trong đó ngoài snapshot | 8 | 606 |
| Đỉnh release | 69 | 934 |
| Đỉnh CVE | 3 | 0 |
| Cạnh HAS_RELEASE | 69 | 934 |
| Cạnh DEPENDS_ON_REQUIREMENT | 68 | 4.956 |
| Cạnh AFFECTED_BY | 3 | 0 |
| Chu trình giữa các project | 2 | 4 |
| Tổng số đỉnh | 110 | 1.919 |
| Tổng số cạnh | 140 | 5.890 |

## Bảng 3.4. Mười ứng viên có điểm C cao nhất trên bộ dữ liệu thật

[Tải CSV](bang-3-04-muoi-ung-vien-co-diem-c-cao-nhat-tren-bo-du-lieu-that.csv)

| Hạng | Gói | Gói tham chiếu | Điểm A | Điểm C | Bổ sung |
|---|---|---|---|---|---|
| 1 | beautifulsoup | beautifulsoup4 | 0,9286 | 0,8124 | 0,2553 |
| 2 | pyyamlp | pyyaml | 0,8571 | 0,8043 | 0,2900 |
| 3 | websockets3 | websockets | 0,9091 | 0,7876 | 0,2421 |
| 4 | attr-s | attrs | 0,8333 | 0,7846 | 0,2846 |
| 4 | numpyr | numpy | 0,8333 | 0,7846 | 0,2846 |
| 4 | numpyt | numpy | 0,8333 | 0,7846 | 0,2846 |
| 4 | numpyu | numpy | 0,8333 | 0,7846 | 0,2846 |
| 8 | paandas | pandas | 0,8571 | 0,7604 | 0,2461 |
| 9 | panadas | pandas | 0,8571 | 0,7564 | 0,2421 |
| 10 | numpyv | numpy | 0,8333 | 0,7534 | 0,2534 |

## Bảng 3.5. Phân bố điểm của các biến thể trên 279 ứng viên thật

[Tải CSV](bang-3-05-phan-bo-diem-cua-cac-bien-the-tren-279-ung-vien-that.csv)

| Biến thể | Số mức điểm | Trung vị | Lớn nhất |
|---|---|---|---|
| A | 14 | 0,8333 | 0,9286 |
| B | 62 | 0,6192 | 0,7793 |
| C | 106 | 0,6500 | 0,8124 |
| D | 106 | 0,4550 | 0,5687 |

## Bảng 3.6. Thứ hạng của mười gói đứng đầu khi thay đổi trọng số

[Tải CSV](bang-3-06-thu-hang-cua-muoi-goi-dung-dau-khi-thay-doi-trong-so.csv)

| Gói | Ban đầu | Tên −20% | Tên +20% | Metadata −20% | Metadata +20% | Đồ thị −20% | Đồ thị +20% |
|---|---|---|---|---|---|---|---|
| beautifulsoup | 1 | 2 | 1 | 1 | 1 | 1 | 1 |
| pyyamlp | 2 | 1 | 2 | 2 | 2 | 2 | 2 |
| websockets3 | 3 | 7 | 3 | 3 | 7 | 3 | 3 |
| attr-s, numpyr, numpyt, numpyu | 4 | 3 | 4 | 4 | 3 | 4 | 4 |
| paandas | 8 | 8 | 8 | 8 | 8 | 8 | 8 |
| panadas | 9 | 9 | 9 | 9 | 10 | 10 | 9 |
| numpyv | 10 | 10 | 10 | 10 | 9 | 9 | 10 |

## Bảng 3.7. Precision@K và khoảng tin cậy 95% trên bộ minh họa

[Tải CSV](bang-3-07-precision-k-va-khoang-tin-cay-95-tren-bo-minh-hoa.csv)

| Biến thể | P@5 | P@10 | P@20 |
|---|---|---|---|
| A | 0,60 [0,20; 1,00] | 0,70 [0,40; 0,90] | 0,50 [0,33; 0,64] |
| A+graph, B, C, D | 1,00 [0,80; 1,00] | 0,80 [0,40; 1,00] | 0,50 [0,33; 0,64] |

## Bảng 3.8. P@5 trung bình các fold theo từng seed trên bộ minh họa

[Tải CSV](bang-3-08-p-5-trung-binh-cac-fold-theo-tung-seed-tren-bo-minh-hoa.csv)

| Biến thể | Seed 42 | Seed 123 | Seed 2026 | Trung bình ± độ lệch chuẩn |
|---|---|---|---|---|
| Cả năm biến thể | 0,550 | 0,567 | 0,578 | 0,565 ± 0,014 |

## Bảng 3.9. Độ bao phủ của các nhóm tín hiệu

[Tải CSV](bang-3-09-do-bao-phu-cua-cac-nhom-tin-hieu.csv)

| Nhóm | Bộ minh họa | Bộ thật |
|---|---|---|
| Tên | 100% | 100% |
| Metadata | 65% | 62,72% |
| Đồ thị | 70% | 50,90% |
| CVE đã xác minh | 0% | 0% |

## Bảng 3.10. Quan sát metadata của năm ứng viên trong nhóm đứng đầu

[Tải CSV](bang-3-10-quan-sat-metadata-cua-nam-ung-vien-trong-nhom-dung-dau.csv)

| Gói | Quan sát từ metadata | Nhận định |
|---|---|---|
| beautifulsoup | Tác giả Leonard Richardson; 3 release từ 2010 đến 2019; mô tả trùng với beautifulsoup4 | Bản cũ của cùng tác giả, trường hợp báo nhầm |
| pyyamlp | 1 release ngày 20/07/2023; mô tả, tác giả và kho mã trùng với PyYAML | Sao chép metadata của PyYAML, ưu tiên xem mã |
| websockets3 | Mô tả tự ghi là gói nghiên cứu slopsquatting vô hại | Tên được đặt gây nhầm có chủ đích, theo lời người đăng |
| attr-s | 1 release; hầu hết trường metadata để trống | Metadata không đủ để phân loại |
| paandas | 3 release trong 4 ngày; metadata để trống | Metadata không đủ để phân loại |

## Bảng 3.11. Điểm của beautifulsoup theo ba cách tính

[Tải CSV](bang-3-11-diem-cua-beautifulsoup-theo-ba-cach-tinh.csv)

| Thành phần | Cách hiện tại | Coi UNKNOWN là không có | Bỏ dấu hiệu chép mô tả |
|---|---|---|---|
| Điểm tên | 0,9286 | 0,9286 | 0,9286 |
| Điểm metadata | 0,4211 | 0,3200 | 0,1053 |
| Điểm đồ thị | 1,0000 | 0,2000 | 1,0000 |
| Điểm C | 0,8124 | 0,6671 | 0,7335 |

## Bảng 3.12. Chi phí tính toán của một lần chạy thí nghiệm

[Tải CSV](bang-3-12-chi-phi-tinh-toan-cua-mot-lan-chay-thi-nghiem.csv)

| Chỉ số | Bộ minh họa | Bộ thật |
|---|---|---|
| Thời gian chạy (giây) | 1,844 | 3,253 |
| Bộ nhớ Python cấp phát lớn nhất (MB) | 0,77 | 20,63 |
| Mức tăng RSS (MB) | 2,41 | 21,44 |
| Cập nhật khi một project thay đổi (giây) | 0,0195 | 0,5097 |

## Bảng 3.13. Phân bố kiểm thử tự động

[Tải CSV](bang-3-13-phan-bo-kiem-thu-tu-dong.csv)

| Nhóm | Nội dung | Số lượng |
|---|---|---|
| Khung dự án | Cấu hình, đường dẫn, che khóa bí mật | 18 |
| Thu thập | HTTP, thử lại, manifest, PyPI, NVD | 22 |
| Xử lý | Tên, phụ thuộc, ánh xạ CVE | 36 |
| Lưu trữ và đồ thị | Nhập lại không trùng, chu trình | 5 |
| Chấm điểm | Công thức và giá trị UNKNOWN | 5 |
| Đánh giá | P@K, bootstrap, chia fold | 5 |
| Data feed và vẽ đồ thị | Lọc CVE, màu và nhãn của đỉnh | 13 |
| API | Bảy endpoint và mã lỗi | 11 |
| Đầu vào xấu | Tên sai, dữ liệu hỏng, chèn mã, giới hạn | 24 |
| Tổng |  | 139 |

## Bảng 3.14. Các lỗi chính đã phát hiện và sửa

[Tải CSV](bang-3-14-cac-loi-chinh-da-phat-hien-va-sua.csv)

| Lỗi | Ảnh hưởng | Cách sửa |
|---|---|---|
| Bootstrap lấy K gói đầu theo thứ tự nhóm ngẫu nhiên, không theo điểm | Khoảng tin cậy sai và gần như giống nhau giữa các biến thể | Sắp lại mẫu theo thứ hạng trước khi tính P@K |
| Bộ lọc data feed tự ghi 29 ánh xạ là đã xác minh | Gói bị gán nhầm CVE, ví dụ CVE của jmespath bản Ruby | Luôn lưu ở trạng thái chưa xác minh, chờ chuyên viên |
| API trả mã 500 khi tên gói sai cú pháp | Lỗi của người dùng bị báo thành lỗi máy chủ | Bắt ngoại lệ và trả mã 400 |
| Một số kiểm thử cần cơ sở dữ liệu có sẵn | 7 kiểm thử lỗi trên bản sao mới của mã nguồn | Kiểm thử tự tạo dữ liệu tạm |

## Bảng 3.15. Trả lời các câu hỏi nghiên cứu

[Tải CSV](bang-3-15-tra-loi-cac-cau-hoi-nghien-cuu.csv)

| Mã | Kết quả | Cơ sở đánh giá |
|---|---|---|
| RQ1 | Thứ hạng thay đổi nhiều: 8 trong 10 gói đứng đầu theo C không thuộc 10 gói đầu theo A; số mức điểm tăng từ 14 lên 106 | Đo trực tiếp trên 279 ứng viên thật |
| RQ2 | P@5 trên bộ minh họa tăng từ 0,60 lên 1,00; khoảng tin cậy của chênh lệch có cận dưới bằng 0 nên mức tăng không có ý nghĩa thống kê; P@5 theo fold của năm biến thể bằng nhau | Bộ minh họa, 16 nhãn |
| RQ3 | 62,72% ứng viên đủ dấu hiệu metadata, 50,90% đủ dấu hiệu đồ thị; dấu hiệu không có gói phụ thuộc vào gần như không phân biệt được các gói trong snapshot này | Đo trực tiếp trên bộ thật |
| RQ4 | 3,25 giây cho một lần chạy đầy đủ, 0,51 giây khi một project thay đổi, khoảng 21 MB bộ nhớ | Đo trên một máy |
