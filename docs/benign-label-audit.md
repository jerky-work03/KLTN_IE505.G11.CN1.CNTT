# Kiểm tra tay nhãn lành tính trên 120 gói

Thực hiện mục 1.2 của đề cương bổ sung. Mục tiêu là ước lượng tỉ lệ gói bị gán nhầm là lành tính trong `split_v1`.

**Trạng thái (28/12/2026):** đã chốt mẫu, chưa ai chấm. LLM đã chạy xong trên tập test nhưng chưa tính chỉ số; chỉ số test chỉ được tính sau khi hoàn tất việc kiểm tra này.

## Mẫu

- Tổng thể: 2.999 gói lành tính của `split_v1`, gồm cả train, validation và test.
- 120 gói: 60 npm và 60 PyPI, 20 gói cho mỗi nhóm lượt tải (từ 100.000, từ 1.000, dưới 1.000 lượt mỗi tháng).
- Gói được xáo trộn với seed 42 rồi lấy lần lượt đến khi đủ từng nhóm. Không dùng kết quả của GuardDog, học máy hoặc LLM.
- Danh sách: [`benign_audit_120.csv`](../data/manifests/benign_audit_120.csv). Script: [`select_label_audit.py`](../scripts/select_label_audit.py).
- Manifest không lưu nhóm lượt tải, nên script tra lại lượt tải 30 ngày trước ngày thu thập metadata (npm đến 10/11/2026, PyPI đến 18/11/2026). Gói sát ngưỡng có thể khác nhóm lúc chọn dữ liệu.

## Cách chấm

Hiếu và Nhu chấm riêng, không trao đổi trước khi cả hai xong. Bốn điểm cần xem: script cài đặt, lời gọi mạng, mã chạy động, mã bị làm rối. Chỉ đọc mã, không cài hoặc chạy gói.

| Kết luận | Khi nào chọn |
| --- | --- |
| Lành tính | Đã xem các điểm cần xem và mọi hành vi đều hợp với mục đích của gói |
| Nghi ngờ | Có hành vi không giải thích được, hoặc không đọc được đủ mã để kết luận |
| Độc hại | Chỉ ra được đoạn mã gây hại, có ghi tệp và dòng |

Mỗi gói ghi thêm căn cứ và mức độ đã đọc (trọn mã, hoặc chỉ các điểm cần xem). Phiếu chấm và trang đọc mã chứa mã của các gói nên không đưa lên Git.

## Quy tắc xử lý, chốt trước khi chấm

1. Tỉ lệ đồng thuận và Cohen's kappa tính trên điểm chấm riêng. Sau đó hai người mới cùng đọc lại các gói chấm khác nhau.
2. Gói được thống nhất là độc hại bị loại khỏi mọi chỉ số, có ghi lý do. Gói nghi ngờ được giữ lại và báo số lượng riêng.
3. Báo số gói sai nhãn kèm khoảng tin cậy. Nếu không có gói nào trong 120 gói, cận trên 95% (một phía) của tỉ lệ sai nhãn khoảng 2,5%.
4. Không đổi các quy tắc này sau khi đã xem chỉ số trên tập test.

## Giới hạn

- Mẫu chia đều theo nhóm lượt tải, gần với cách chọn dữ liệu ban đầu, nhưng 120 gói không đủ để ước lượng riêng cho từng nhóm.
- Với gói lớn, người chấm có thể chỉ xem các chỗ có dấu hiệu tĩnh. Mã độc không có dấu hiệu nào có thể bị bỏ sót.
