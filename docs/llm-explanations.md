# Đánh giá thủ công lời giải thích của LLM (T57)

**Trạng thái:** chốt mẫu và tiêu chí ngày 24/12/2026; hai người chấm riêng xong và thống nhất các chỗ khác nhau ngày 26/12/2026.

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

## Kết quả

Bảng từng bằng chứng: `results/tables/llm_explain_scores.csv`; bảng tổng hợp theo hệ sinh thái: `results/tables/llm_explain_summary.csv`. Cột Hiếu, Nhu và độ đồng thuận tính trên điểm chấm riêng ban đầu; cột Thống nhất là kết quả sau khi hai người duyệt.

| Tiêu chí | Hiếu | Nhu | Chấm giống nhau | Cohen's kappa | Thống nhất | npm | PyPI |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Vị trí 2 điểm | 30/41 | 36/41 | 34/41 | 0,48 | **36/41** | 21/23 | 15/18 |
| Mô tả 2 điểm | 33/41 | 32/41 | 32/41 | 0,33 | **35/41** | 23/23 | 12/18 |
| Có bịa chi tiết | 8/41 | 1/41 | 32/41 | -0,05 | **0/41** | 0/23 | 0/18 |
| Đủ thuyết phục | 22/30 | 23/30 | 27/30 | 0,73 | **24/30** | 12/15 | 12/15 |
| Bỏ sót hành vi chính | 9/30 | 1/30 | 22/30 | 0,15 | **1/30** | 1/15 | 0/15 |

Kappa của Vị trí và Mô tả tính trên ba mức 0/1/2. Nếu gộp Vị trí còn hai mức (đạt 2 điểm hay không) thì kappa là 0,55; Mô tả không đổi vì không ai chấm 0.

- Các bằng chứng không đạt 2 điểm đều được 1 điểm, không có điểm 0 sau khi thống nhất.
- Vị trí 1 điểm (5 bằng chứng, gói 11, 12, 19, 24, 29): đúng file nhưng sai dòng hoặc không ghi dòng.
- Mô tả 1 điểm (6 bằng chứng, đều là PyPI): gói 16, 17, 20, 22, 25, 26. Lỗi thường gặp là nói quá so với mã, ví dụ nói lấy token trong khi mã chỉ liệt kê service account, hoặc nói chạy khi import trong khi file đó không được import tự động.
- Gói 2 bị bỏ sót hành vi chính: LLM nêu tiến trình con được chạy nhưng không nói file đó làm gì.

### Cách thống nhất

Hai người khác nhau ở ít nhất một tiêu chí trên 17/41 bằng chứng. Claude đọc mã (không chạy) và soạn đề xuất cho 17 hàng này; Hiếu và Nhu duyệt cả 17, trong đó ba hàng (gói 7, 16, 25) Claude chỉ nêu hướng nghiêng về, hai người chọn kết luận. Điểm chấm riêng không bị sửa.

- Nguyên nhân lệch chính: phiếu chấm cắt các dòng quá dài hoặc chỉ hiện một đoạn mã. Khi chưa xác minh được, Hiếu thường chấm "Có bịa" và "Có bỏ sót", còn Nhu chấm "Không". Đọc mã đầy đủ cho thấy mô tả của LLM đúng ở cả 6 gói thuộc trường hợp này (11, 12, 19, 23, 24, 29).
- Lệch về Vị trí chủ yếu do cách áp dụng mức cho phép ±3 dòng.
- Ba bằng chứng (gói 12 `app.js`, gói 24, gói 29) được cả hai chấm Mô tả 1 vì chưa xem được mã, sau đó nâng lên 2. Đây là thay đổi ngoài những chỗ hai người khác nhau. Nếu giữ nguyên, Mô tả 2 điểm là 32/41.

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
- Kappa của "Có bịa chi tiết" và "Bỏ sót hành vi chính" thấp một phần do tỉ lệ "Có" thấp (nghịch lý kappa), một phần do hai người áp dụng tiêu chí khác nhau khi chưa xem được mã đầy đủ: Hiếu chấm "Có" 8/41 và 9/30, Nhu 1/41 và 1/30. Ở PyPI, Nhu không chấm "Có" lần nào nên kappa bằng 0 là trường hợp suy biến. Vì vậy hai tiêu chí này chỉ đáng tin ở mức kết quả đã thống nhất, không phải ở mức chấm độc lập.
- Kết quả thống nhất dựa trên đề xuất do một LLM khác soạn rồi hai người duyệt, nên không hoàn toàn độc lập với LLM.
- 0/41 bịa chi tiết không có nghĩa là LLM không bao giờ bịa.
- 30 gói là mẫu nhỏ; khi báo cáo phải kèm số đếm, không chỉ tỉ lệ.
- Tiêu chí được viết sau khi đã kiểm tra tự động và đọc lướt câu trả lời, nhưng trước khi chấm.
