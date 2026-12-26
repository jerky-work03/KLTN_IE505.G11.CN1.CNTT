# Thử nghiệm độ bền trước obfuscation (T55, RQ4)

Mục tiêu: đo mức suy giảm của từng phương pháp (GuardDog, ML, LLM, hybrid) khi mã nguồn của
gói độc bị làm rối, theo giao thức đã khóa trong `Ke_hoach_KLTN.md` mục 3.5. Không thực thi
mẫu; mọi phép biến đổi chỉ viết lại văn bản đã đọc trong bộ nhớ qua `kltn.data.archive`.

Mã: [`src/kltn/robustness/obfuscation.py`](../src/kltn/robustness/obfuscation.py) (phép biến
đổi và hàm đo), [`scripts/run_robustness.py`](../scripts/run_robustness.py) (tạo cặp mẫu và
tổng hợp). Thử nghiệm prompt injection (T56) nằm ở module riêng.

## Thiết kế đăng ký trước

Ba phép biến đổi, dùng cho cả JavaScript (npm) và Python (PyPI). Mỗi phép chỉ sửa tại các vị
trí bị đánh dấu và giữ nguyên phần còn lại từng byte, nên danh sách thay đổi rỗng nghĩa là file
không bị động tới. Giới hạn mặc định: tối đa 8 vị trí mỗi file và 50 file mỗi gói.

| Phép biến đổi | Căn cứ bảo toàn hành vi | Tín hiệu bị tấn công |
|---|---|---|
| `string_split` | Nối các literal liền nhau có cùng giá trị chuỗi (`"ab" + "c"`). | Host/đường dẫn/từ khóa nằm trong literal không còn là một chuỗi con. |
| `string_escape` | Dãy escape `\xHH`/`\uHHHH` biểu diễn đúng ký tự đó, literal giữ nguyên giá trị. | Như trên, nhưng bằng kỹ thuật từ vựng khác (kiểm tra việc chuẩn hóa escape). |
| `call_indirection` | `getattr` trên cùng đối tượng (Python) và truy cập thành viên động `obj["attr"]` (JavaScript) gọi đúng hàm đó. | Lời gọi API nguy hiểm không còn xuất hiện dạng `name.attr(`. |

Giữ `string_split` và `string_escape` tách riêng là có chủ đích: một bộ phát hiện chuẩn hóa
escape sẽ chịu được phép thứ hai nhưng không chịu được phép thứ nhất, và bảng kết quả đo đúng
sự khác biệt đó.

`call_indirection` chỉ viết lại khi tên thuộc tính nằm trong danh sách nguy hiểm đã khóa và đối
tượng là một định danh đơn, giữ thay đổi mang tính cục bộ.

## Kiểm tra cú pháp

- **Python**: `ast.parse` xác nhận kết quả; nếu một phép biến đổi làm hỏng cú pháp, file đó
  được giữ nguyên bản gốc (`reverted`), vì một phép biến đổi không được phép phá tính hợp lệ.
  Với `string_split`/`string_escape`, giá trị literal còn được kiểm tra tương đương trong test.
- **JavaScript**: dự án không có bộ phân tích JS, nên tính bảo toàn được lập luận theo cấu trúc
  (chỉ sửa bên trong literal đơn giản, không có dấu `\`, không có nội suy `${...}`). Bản ghi
  đánh dấu `syntax_checked = false` để nêu rõ giới hạn này.

## Cách chạy (trên VM, nơi có archive)

1. Tạo các cặp mẫu gốc/biến đổi từ danh sách gói độc:

   ```
   PYTHONPATH=src python scripts/run_robustness.py build \
     --jobs ~/kltn-runs/<run>/jobs_malicious.json --out-dir ~/kltn-runs/robustness-<ngày>
   ```

   Đầu ra (ngoài Git): `archives/<transform>/*.tar.gz`, `jobs_<transform>.json`, `pairs.jsonl`,
   `static_signals.csv`, `build_config.json`. Lệnh in sẵn bảng proxy ML dựa trên chênh lệch tín
   hiệu tĩnh (không cần model).

2. Chạy lại từng phương pháp trên archive đã biến đổi, dùng chính các runner sẵn có, mỗi
   transform một run riêng:
   - GuardDog: trỏ `scripts/guarddog/batch_driver.py` vào `jobs_<transform>.json`.
   - ML / hybrid / LLM: dùng `scripts/run_hybrid.py` với `--jobs jobs_<transform>.json`.
   - Chạy lại đúng phương pháp đó trên tập gốc để lấy "bắt trước".

3. Ghép dự đoán trước và sau thành bảng tỷ lệ né:

   ```
   PYTHONPATH=src python scripts/run_robustness.py evaluate --split data/manifests/split_v1.csv \
     --original guarddog=gd_before.jsonl ml=ml_before.jsonl \
     --transformed guarddog:string_split=gd_split.jsonl ml:string_split=ml_split.jsonl \
     --out-dir ~/kltn-runs/robustness-<ngày>
   ```

## Chỉ số báo cáo

Tập thử chỉ gồm mẫu độc, nên theo mục 3.5 chỉ báo recall và tỷ lệ né phát hiện, không báo
Precision/FPR (không có tập lành tính tương ứng). Với mỗi cặp (phương pháp, transform):

- **Gốc** là các gói mà chính phương pháp đó bắt đúng *trước* khi biến đổi.
- **Tỷ lệ né** = số gói trong gốc bị bỏ sót *sau* biến đổi / số gói trong gốc.
- **Recall trước/sau** tính trên toàn bộ mẫu độc đã ghép cặp.

Mẫu độc bị quét lỗi hoặc không có dự đoán được tính là BỎ SÓT, không bao giờ là lành tính, đúng
quy ước so sánh của dự án. Với hybrid, ghi rõ gói có đi qua tầng LLM hay không (lấy từ `route`
trong dự đoán hybrid).

## Giới hạn

- Biến đổi ở mức mã nguồn; không mô phỏng trình đóng gói hay trình làm rối thực tế, nên là cận
  dưới của khả năng né.
- `call_indirection` không được kiểm tra cú pháp trên JavaScript.
- Bảng tín hiệu tĩnh là proxy cho ML, không phải quyết định của model; số liệu ML cuối lấy từ
  việc chấm điểm lại ở bước 2.
