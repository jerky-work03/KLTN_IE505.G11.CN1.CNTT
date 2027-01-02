# Quét dependency của một dự án (`kltn scan`, T62)

`kltn scan` đọc `package-lock.json` hoặc `requirements.txt`, tải từng gói vào bộ nhớ, chạy pipeline ML → LLM và in kết luận kèm lý do. Lệnh **không cài, không import và không chạy** gói nào, cũng không ghi archive ra đĩa.

## Chuẩn bị một lần

Mô hình không nằm trong Git. Tạo file mô hình từ `features.csv` của bộ dữ liệu:

```bash
pip install -e ".[ml]"
python scripts/export_model.py --features data/processed/features.csv
```

Script huấn luyện Random Forest đã chọn ở T45 trên tập train, ghi `artifacts/models/random_forest.npz` (khoảng 1 MB) và tự kiểm tra trên validation: điểm phải trùng với scikit-learn và số gói vượt ngưỡng phải trùng với T48 (689/1.205). Nếu lệch, script xóa file và báo lỗi.

File `.npz` chỉ chứa mảng số, không phải pickle, nên khi đọc không chạy mã. Máy chạy `kltn scan` chỉ cần Python 3.11 trở lên và `numpy`, không cần scikit-learn.

## Cách chạy

```bash
kltn scan package-lock.json                       # cần biến môi trường GEMINI_API_KEY
kltn scan requirements.txt --no-llm               # không gửi mã cho LLM
kltn scan --package npm:lodash@4.17.21            # quét một gói
kltn scan requirements.txt --archive pypi:ten-goi@1.0=goi.tar.gz   # dùng archive có sẵn
kltn scan requirements.txt --format json --output bao-cao.json
```

- Khi chưa cài gói, thay `kltn` bằng `python -m kltn` với `PYTHONPATH=src`.
- `prompt` trong `configs/experiments/llm.toml` phải là `zero_shot` hoặc `static_evidence`. Nếu còn `UNSELECTED`, chỉ chạy được với `--no-llm`.
- `--archive` dành cho gói không còn trên registry, ví dụ gói độc trong demo (T66). Chấp nhận cả ZIP có mật khẩu của Datadog. Chỉ dùng gói độc trong môi trường cô lập. Hash được đối chiếu như ở mục "Tải và kiểm tra file".
- Với `--no-llm`, gói đạt ngưỡng ML nhận `inconclusive`, không bao giờ thành `benign`.

## Mã thoát

| Mã | Ý nghĩa |
| --- | --- |
| 0 | Mọi khai báo đều được kiểm tra và là `benign` |
| 1 | Có ít nhất một gói `malicious` |
| 2 | Không có gói `malicious`, nhưng có mục chưa kiểm tra được (`inconclusive`, `error`, `unsupported`), hoặc lệnh sai cấu hình |

Tiến độ in ra stderr, báo cáo in ra stdout. Khi chạy trong CI nên coi cả mã 1 và mã 2 là cần xem lại.

## Tải và kiểm tra file

- Chỉ dùng HTTPS tới `registry.npmjs.org`, `pypi.org` và `files.pythonhosted.org`, kể cả khi bị chuyển hướng. File tối đa 100 MB.
- npm: hash phải khớp với `integrity` trong lockfile; nếu lockfile không có thì dùng hash do registry công bố.
- PyPI: ưu tiên sdist vì mô hình được huấn luyện chủ yếu trên sdist; không có sdist thì lấy một wheel. SHA-256 phải khớp với giá trị PyPI công bố.
- Sai hash, không tìm thấy hoặc lỗi mạng: gói nhận `error` và có lý do.
- `--archive`: file được so với `integrity` trong lockfile, không hỏi registry.
  - Khớp: báo cáo JSON ghi thuật toán ở `verified_by`.
  - Lệch: vẫn quét và có cảnh báo `local_archive_hash_mismatch`, nhưng không bao giờ kết luận `benign` (thành `inconclusive`). Không báo `error` vì bản đóng gói lại, như ZIP của Datadog, luôn khác hash của file gốc.
  - Không có hash để so (`requirements.txt`, `--package`, hoặc lockfile thiếu `integrity`): có cảnh báo `local_archive_not_verified` và cũng không bao giờ kết luận `benign`, vì không có gì chứng minh file đó đúng là gói được nêu tên. Muốn nhận `benign` (mã thoát 0), cần lockfile có `integrity` khớp với file.

## Quyết định

Dùng đúng quy tắc trong `configs/experiments/hybrid.toml`: điểm ML dưới 0,094 là `benign`, từ 0,094 trở lên thì hỏi LLM. LLM lỗi hoặc không chắc cho kết quả `inconclusive`. Archive không đọc hết được thì không bao giờ được kết luận `benign`: archive lỗi, rỗng, vượt giới hạn, hoặc có link, đường dẫn không an toàn hay file mã không đọc được (quá lớn hoặc nhị phân) đều cho `inconclusive` với lý do `archive_not_fully_read`. Điểm ML vẫn được giữ trong báo cáo nếu đọc được một phần.

Báo cáo của mỗi gói gồm điểm ML, ngưỡng, bằng chứng LLM (file, dòng, mô tả) và tối đa 5 dấu hiệu tĩnh. Báo cáo JSON có thêm hash, URL, token và chi phí.

## Hạn chế

- `benign` không chứng minh gói an toàn. Bước sàng lọc ML bỏ sót 12/607 gói độc trên validation và 51/627 trên test; LLM bỏ sót thêm một số gói khác.
- Với PyPI chỉ quét một file mỗi phiên bản, trong khi `pip` có thể cài một wheel khác. Trường hợp này có cảnh báo `other_published_files_not_scanned`.
- `requirements.txt` chỉ hỗ trợ `ten==phien-ban` và không tự tìm dependency gián tiếp.
- Khi bật LLM, một phần mã của gói được gửi tới Gemini. Không dùng cho gói nội bộ; thêm `--no-llm`.
