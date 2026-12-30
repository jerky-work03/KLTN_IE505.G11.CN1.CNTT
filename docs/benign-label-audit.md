# Kiểm tra nhãn lành tính trên mẫu 120 gói

Thực hiện mục 1.2 của đề cương bổ sung. Mục tiêu là ước lượng tỉ lệ gói bị gán nhầm là lành tính trong `split_v1`.

**Trạng thái (30/12/2026):** đã xong cả hai lượt, không gói nào bị kết luận là độc hại nên không loại gói nào. Cả hai lượt đều do AI đọc mã và soạn nháp, người duyệt kết luận; không lượt nào là đọc tay độc lập. Xem mục [Kết quả lượt 39 gói](#kết-quả-lượt-39-gói).

## Mẫu

- Tổng thể: 2.999 gói lành tính của `split_v1`, gồm cả train, validation và test.
- 120 gói: 60 npm và 60 PyPI, 20 gói cho mỗi nhóm lượt tải (từ 100.000, từ 1.000, dưới 1.000 lượt mỗi tháng).
- Gói được xáo trộn với seed 42 rồi lấy lần lượt đến khi đủ từng nhóm. Không dùng kết quả của GuardDog, học máy hoặc LLM.
- Danh sách: [`benign_audit_120.csv`](../data/manifests/benign_audit_120.csv). Script: [`select_label_audit.py`](../scripts/select_label_audit.py).
- Manifest không lưu nhóm lượt tải, nên script tra lại lượt tải 30 ngày trước ngày thu thập metadata (npm đến 10/11/2026, PyPI đến 18/11/2026). Gói sát ngưỡng có thể khác nhóm lúc chọn dữ liệu.

## Lượt đầu: 120 gói, có AI đọc nháp

Hai phiếu lượt đầu được điền với AI đọc nháp, trước khi tài liệu này được merge, nên không được gọi là kiểm tra tay độc lập. Kết quả chỉ dùng để chọn gói cho lượt đọc tay.

| | Phiếu Hiếu | Phiếu Nhu |
| --- | ---: | ---: |
| Lành tính | 112 | 117 |
| Nghi ngờ | 7 | 3 |
| Độc hại | 1 | 0 |

Hai phiếu khớp 113/120 gói (94,2%), Cohen's kappa 0,34. Có 111 gói cả hai phiếu chấm lành tính và 9 gói có ít nhất một phiếu chấm khác.

## Lượt hai: 39 gói

Phần này là kế hoạch chốt ngày 28/12/2026, khi còn dự định đọc tay. Cách làm thực tế khác ở chỗ có dùng AI, xem mục kết quả.

- Gồm cả 9 gói nêu trên và 30 gói bốc ngẫu nhiên từ 111 gói còn lại: sắp theo số thứ tự rồi `random.Random(42).sample(..., 30)`. Xếp 9 gói trước, 30 gói sau, mỗi nhóm tăng dần theo số thứ tự, rồi trộn cả 39 gói với seed 43.
- Danh sách: [`benign_audit_recheck_39.csv`](../data/manifests/benign_audit_recheck_39.csv); cột `audit_number` là số thứ tự trong danh sách 120 gói, cột `group` là `disputed` (9 gói) hoặc `random` (30 gói).
- Tạo lại danh sách, không gọi mạng: `PYTHONPATH=src python scripts/select_label_audit.py --recheck-out data/manifests/benign_audit_recheck_39.csv`.
- Người đọc tay không mở file CSV này hoặc script trước khi cả hai chấm xong, vì cột `group` cho biết gói nào từng gây tranh luận. Phiếu chấm không có cột này.
- Hiếu và Nhu tự đọc mã và tự viết căn cứ, không trao đổi, không mở lại phiếu lượt đầu trước khi cả hai xong. Không dùng AI để kết luận hoặc viết căn cứ; nếu hỏi AI một đoạn mã làm gì thì ghi vào phiếu.
- Bốn điểm cần xem: script cài đặt, lời gọi mạng, mã chạy động, mã bị làm rối. Chỉ đọc mã, không cài hoặc chạy gói.

| Kết luận | Khi nào chọn |
| --- | --- |
| Lành tính | Đã xem các điểm cần xem và không thấy hành vi gây hại hoặc không giải thích được. Gói không có mã thực thi cũng thuộc mục này |
| Nghi ngờ | Có hành vi không giải thích được, hoặc phần cần kiểm tra không đọc được (tệp nhị phân, archive thiếu mà trên web cũng không xem được) |
| Độc hại | Chỉ ra được đoạn mã gây hại cho người cài hoặc người dùng gói, có ghi tệp và dòng |

Cột riêng **Gói rác** đánh dấu gói đăng hàng loạt hoặc để lấy thưởng, không có chức năng thật, dù không gây hại cho người cài. Các nguồn chưa thống nhất về loại này: OpenSSF cấp mã MAL cho các gói farm token tea.xyz, còn Socket coi đó là spam, không phải mã độc.

Mỗi gói ghi thêm căn cứ và mức độ đã đọc (trọn mã, hoặc chỉ các điểm cần xem). Phiếu chấm và trang đọc mã chứa mã của các gói nên không đưa lên Git.

## Quy tắc xử lý, chốt trước khi đọc tay

1. Tỉ lệ đồng thuận và Cohen's kappa tính trên điểm chấm riêng của 39 gói. Sau đó hai người mới cùng đọc lại các gói chấm khác nhau.
2. Gói được thống nhất là độc hại bị loại khỏi mọi chỉ số, có ghi lý do. Gói nghi ngờ và gói rác được giữ lại, báo số lượng riêng.
3. Nếu có gói độc hại trong 30 gói bốc ngẫu nhiên, tức lượt đầu đã bỏ sót, hai người đọc tay nốt 81 gói còn lại.
4. Báo số gói sai nhãn kèm khoảng tin cậy, tách nhóm 9 gói và nhóm 30 gói. Nếu 30 gói đều đúng nhãn, cận trên 95% (một phía) là 9 trong 111 gói (8,1%).
5. Khóa luận ghi rõ: AI đọc nháp 120 gói, người đọc tay 39 gói. (Sửa ngày 30/12/2026: lượt 39 gói cũng do AI soạn nháp, nên khóa luận ghi đúng như mục kết quả, không ghi "đọc tay".)
6. Không đổi các quy tắc này sau khi đã xem chỉ số trên tập test.

## Cách tính sau khi đọc xong

1. Khi cả hai phiếu đã điền đủ, chạy script để lấy tỉ lệ đồng thuận, kappa và danh sách gói cần thống nhất. Script dừng nếu phiếu còn thiếu ô hoặc danh sách gói không khớp.

   ```
   PYTHONPATH=src python scripts/score_label_audit.py --hieu <phiếu Hiếu.xlsx> --nhu <phiếu Nhu.xlsx>
   ```

2. Hai người đọc lại các gói đó và ghi kết luận vào một file CSV có cột `number,verdict,reason`. `number` là số trong phiếu 39 gói. File phải có đúng các gói chấm khác nhau và các gói cả hai chấm độc hại, mỗi gói có lý do.
3. Chạy lại với file thống nhất. Script áp dụng quy tắc 2 đến 4: số gói sai nhãn từng nhóm, cận trên 95%, có phải đọc tiếp 81 gói không, và danh sách gói bị loại.

   ```
   ... --agreed <thống nhất.csv> --exclusions-out data/manifests/label_exclusions.csv --out <kết quả.json>
   ```

4. Tính chỉ số với `--exclude data/manifests/label_exclusions.csv` ở cả `scripts/group_tables.py` và `scripts/run_llm.py report`, cho validation lẫn test. Ngưỡng ML không chọn lại khi loại gói.

Nếu mọi gói đều được cả hai chấm cùng một mức thì kappa không xác định; script ghi `null`, chỉ báo tỉ lệ đồng thuận. Nếu gói bị loại thuộc tập huấn luyện thì mô hình đã học với nhãn sai của gói đó; quy tắc hiện không yêu cầu huấn luyện lại, nên phải nêu số gói này trong báo cáo.

## Kết quả lượt 39 gói

Cách làm thực tế: AI đọc mã và soạn căn cứ cho cả 39 gói, Hiếu và Nhu mỗi người duyệt và chọn kết luận trên phiếu riêng. Phiếu của Nhu ghi rõ điều này; phần căn cứ trong phiếu của Hiếu trùng với bản AI soạn.

| | Phiếu Hiếu | Phiếu Nhu |
| --- | ---: | ---: |
| Lành tính | 34 | 36 |
| Nghi ngờ | 5 | 3 |
| Độc hại | 0 | 0 |
| Gói rác | 6 | 5 |

| Nhóm | Số gói | Khớp | Cohen's kappa |
| --- | ---: | ---: | ---: |
| Từng gây tranh luận | 9 | 7 | 0,57 |
| Bốc ngẫu nhiên | 30 | 30 | không xác định |
| Tất cả | 39 | 37 (94,9%) | 0,72 |

Hai gói chấm khác nhau được thống nhất ngày 30/12/2026 là lành tính theo tiêu chí ở trên: `npm:grapefruit-maca@1.1.1` (gói rác, script đăng gói hàng loạt không chạy khi cài) và `pypi:xl2roefact@0.6` (không có mã thực thi).

Kết luận cuối: 36 gói lành tính, 3 gói nghi ngờ, 0 gói độc hại. Ba gói nghi ngờ đều có phần chính là tệp nhị phân không đọc được, vẫn giữ trong dữ liệu. Có 4 gói cả hai phiếu đánh dấu gói rác và 3 gói chỉ một phiếu đánh dấu.

- Không loại gói nào, không phải đọc tiếp 81 gói còn lại (quy tắc 2 và 3), nên không cần tùy chọn `--exclude`.
- Nếu các kết luận trên là đúng, cận trên 95% của số gói sai nhãn là 9 trong 111 gói (8,1%).
- Tỉ lệ khớp và kappa so hai phiếu cùng dựa trên bản nháp AI, nên không phải độ đồng thuận giữa hai người đọc độc lập.
- Bảng kết quả thử nghiệm làm rối mã trên tập test, có recall của GuardDog và ML, đã bị mở một lần ngày 29/12/2026, trước khi việc kiểm tra này hoàn tất. Số liệu không được dùng để chọn hoặc đổi kết luận nào ở đây.

## Giới hạn

- Mẫu chia đều theo nhóm lượt tải, gần với cách chọn dữ liệu ban đầu, nhưng 120 gói không đủ để ước lượng riêng cho từng nhóm.
- Không có gói nào được người đọc tay độc lập. Nếu AI bỏ sót một dấu hiệu thì cả hai phiếu có thể cùng bỏ sót.
- Lượt hai chỉ gồm 39 gói, nên không kết luận chặt về cả 2.999 gói lành tính như khi kiểm tra kỹ đủ 120 gói.
- Người duyệt đã biết kết quả lượt đầu của các gói gây tranh luận, nên lượt này không hoàn toàn mù.
- Với gói lớn, người chấm có thể chỉ xem các chỗ có dấu hiệu tĩnh. Mã độc không có dấu hiệu nào có thể bị bỏ sót.
