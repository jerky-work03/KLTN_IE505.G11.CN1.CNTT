# Demo

- **Demo chính (T66):** dự án npm mẫu có một gói độc, quét bằng `kltn scan`. Xem [kich-ban.md](kich-ban.md).
- **Demo ngoại tuyến:** đọc khai báo dependency và lập báo cáo từ dữ liệu giả lập, ở phần dưới.

## Đọc khai báo dependency

Chạy từ thư mục gốc của repo với Python 3.11 trở lên. Dùng fixture giả lập hoặc file dependency của dự án lành tính.

```powershell
$env:PYTHONPATH = "$PWD/src"
python -m kltn parse-dependencies path/to/package-lock.json
python -m kltn parse-dependencies path/to/requirements.txt
```

- `package-lock.json` dùng `lockfileVersion: 3` trong phạm vi triển khai hiện tại. Mỗi mục npm có phiên bản cố định và URL tarball HTTPS khớp với tên cùng phiên bản trên `registry.npmjs.org` nhận trạng thái `parsed`. CLI giữ đường dẫn cài đặt, URL `resolved` và giá trị `integrity` nếu có. Các mục Git, đường dẫn cục bộ, workspace, link và mục thiếu metadata nhận `unsupported`.
- `requirements.txt` hỗ trợ dạng `name==version` với phiên bản cố định theo PEP 440. CLI bỏ qua dòng trống và chú thích. Khoảng phiên bản, wildcard, extras, marker, URL, đường dẫn cục bộ, tùy chọn pip và khai báo nhiều dòng nhận `unsupported` kèm dòng bắt đầu và nội dung khai báo. Kết quả chỉ bao gồm các khai báo có trong file đầu vào.

CLI xuất JSON ra stdout. Mã thoát `0` cho file đã đọc được, kể cả khi có mục `unsupported`. Mã thoát `2` kèm trạng thái `error` hoặc `unsupported` ở cấp file khi đầu vào không hợp lệ hoặc ngoài phạm vi. `parsed` chỉ xác nhận metadata đã được trích xuất. Bước này chỉ đọc file cục bộ. Để tải và quét archive, dùng `kltn scan` ([docs/cli-scan.md](../docs/cli-scan.md)).

## Lập báo cáo ngoại tuyến

```powershell
python -m kltn report-dependencies demo/fixtures/requirements.txt --manifest demo/fixtures/manifest.csv --predictions demo/fixtures/predictions.jsonl
$LASTEXITCODE
```

Lệnh nối khai báo dependency với manifest archive và dự đoán đã lưu. Manifest cần các cột `sample_id`, `ecosystem`, `package`, `version`, `artifact_filename` và `sha256`. Lệnh so khớp tên chuẩn hóa của PyPI và giữ chuỗi phiên bản cố định. Mỗi hồ sơ dự đoán phải có `sample_id` duy nhất. Nếu dự đoán có `manifest_sha256`, giá trị phải khớp hash của manifest được cấp. Khi một phiên bản có nhiều archive, báo cáo ghi `inconclusive` cho tới khi manifest đầu vào chọn rõ một archive.

Báo cáo giữ từng vị trí khai báo, định danh archive, kết luận và bằng chứng có sẵn. Lệnh trả `1` nếu có ít nhất một kết luận `malicious` hợp lệ, kể cả khi còn mục chưa xử lý. Lệnh trả `0` khi danh sách có ít nhất một mục và tất cả đều có kết luận `benign`. Các báo cáo thiếu kết luận còn lại hoặc lỗi đầu vào trả `2`.

Fixture trong ví dụ chỉ chứa tệp văn bản và kết luận giả lập. Dự kiến mã thoát là `1`, với một mục `malicious`, một mục `benign`, một mục thiếu dự đoán và một mục không hỗ trợ. Luồng này dùng để diễn tập báo cáo và mã thoát từ hồ sơ có sẵn. Bước lấy archive và chạy phân tích thực hiện riêng.
