# Đánh giá thủ công lời giải thích của LLM (T57)

**Trạng thái:** đã chốt mẫu và tiêu chí ngày 24/12/2026, chưa chấm.

Mục tiêu: khi LLM kết luận một gói là độc, bằng chứng nó đưa ra (file, dòng, mô tả) có đúng với mã và có giúp người đọc hiểu lý do không.

## Mẫu

- Nguồn: run `llm-val-20261222`, kiểu prompt `zero_shot` (kiểu đã chọn ở T46), 200 gói validation. Không dùng tập test.
- LLM chỉ kèm bằng chứng khi kết luận là độc: 83 gói (39 npm, 44 PyPI), 111 bằng chứng.
- Lấy 15 gói npm và 15 gói PyPI theo thứ tự SHA-256 của `sample_id`, tổng cộng 41 bằng chứng. Danh sách: `data/manifests/llm_explain_30.csv`.

## Cách chấm

Hiếu và Nhu chấm riêng, sau đó mới so kết quả. Điểm ban đầu được giữ nguyên để tính tỉ lệ chấm giống nhau; chỗ khác nhau thì cùng đọc lại và ghi kết luận riêng.

| Tiêu chí | Phạm vi | Thang |
| --- | --- | --- |
| Vị trí | Từng bằng chứng | 2: đúng file, dòng lệch không quá 3. 1: đúng file, sai hoặc thiếu dòng. 0: sai file, hoặc đoạn được mô tả không nằm trong file đó |
| Mô tả | Từng bằng chứng | 2: đúng với mã. 1: đúng ý chính, có chi tiết sai hoặc nói quá. 0: sai ý chính |
| Bịa chi tiết | Từng bằng chứng | Có / Không: nêu hành vi, dữ liệu hoặc địa chỉ không thấy trong mã |
| Đủ thuyết phục | Cả gói | Có / Không: chỉ đọc bằng chứng đã hiểu vì sao gói độc |
| Bỏ sót hành vi chính | Cả gói | Có / Không |

Phiếu chấm chứa đoạn mã của gói độc nên không đưa lên Git. Xem mã đầy đủ dạng văn bản trên VM: `bash ~/explain-20261224/xem.sh <số thứ tự gói>`.

## Kiểm tra tự động trên cả 111 bằng chứng

| Kiểm tra | Số lượng |
| --- | --- |
| File được nêu có trong gói | 110/111 |
| Không ghi số dòng | 4/111 |
| Số dòng vượt quá độ dài file, hoặc file không có trong gói | 3/111 |
| Dòng được ghi là dòng trống | 9/111 |

Các con số này chỉ cho biết vị trí có tồn tại, không cho biết mô tả có đúng không.

## Giới hạn

- Mẫu chỉ gồm các lần LLM kết luận đúng là độc. LLM không giải thích 100 gói lành tính và 17 gói độc bị bỏ sót, và không báo nhầm gói nào, nên không đánh giá được lời giải thích của các lần sai.
- 30 gói là mẫu nhỏ; khi báo cáo phải kèm số đếm, không chỉ tỉ lệ.
- Tiêu chí được viết sau khi đã kiểm tra tự động và đọc lướt câu trả lời, nhưng trước khi chấm.
