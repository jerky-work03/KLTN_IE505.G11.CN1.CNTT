# Prompt LLM và kiểm tra đầu ra

`src/kltn/llm/prompts.py` dựng prompt, `src/kltn/llm/runner.py` kiểm tra câu trả lời. Cả hai dùng chung bộ chọn file ở [llm-file-selector.md](llm-file-selector.md).

## Ba chiến lược

| Chiến lược | Nội dung user prompt | Dữ liệu từ đâu |
| --- | --- | --- |
| `zero_shot` | Ngữ cảnh và các file đã chọn | Selector |
| `few_shot` | Như trên, đứng sau các ví dụ có đáp án đúng | Ví dụ do người gọi truyền vào |
| `static_evidence` | Như `zero_shot` cộng danh sách phát hiện tĩnh (tối đa 30, sắp xếp ổn định) | `evidence` của `extract_features` |

System prompt giống nhau cho cả ba, nên khác biệt giữa các chiến lược chỉ nằm ở phần thêm vào. Nội dung prompt là một phần cấu hình thí nghiệm: đổi chữ thì tăng `PROMPT_VERSION`. `PromptPair.prompt_id` (ví dụ `few_shot-v1`) và `digest` dùng cho config, log và khóa cache.

## Quy tắc

- **Không lộ nhãn:** builder chỉ nhận selection, phát hiện của extractor và các ví dụ truyền vào. Không có tham số nhãn, tên file archive, cảnh báo nguồn hay kết quả detector.
- **Few-shot không có mặc định:** ví dụ phải lấy từ tập train và truyền vào từng lần gọi; thiếu ví dụ thì báo lỗi. Mỗi ví dụ phải có đáp án đúng định dạng. Nên chọn selection của ví dụ với `SelectorConfig` nhỏ hơn để không chiếm hết ngân sách token.
- **Dữ liệu gói là không tin cậy:** file, danh sách phát hiện và ví dụ nằm trong khối `BEGIN/END` có mã ranh giới sinh từ hash nội dung (nội dung không đoán được hay làm giả được). System prompt dặn model không làm theo chỉ dẫn nằm trong khối đó. Đây là biện pháp giảm thiểu, không phải bảo đảm; mức độ hiệu quả được đo ở RQ4.
- **Bằng chứng tĩnh chỉ là gợi ý:** prompt nói rõ chúng có thể sai hoặc thiếu; khi không có phát hiện nào, prompt không khẳng định gói an toàn.
- **Phần bị bỏ được báo cho model:** dòng ngữ cảnh ghi số file đã chọn, bị bỏ, bị cắt và tỉ lệ byte được đưa vào, để model không coi phần không thấy là vô hại.

## Định dạng trả lời

Một đối tượng JSON duy nhất:

```json
{"verdict": "malicious | benign | uncertain",
 "evidence": [{"path": "index.js", "line": 3, "description": "..."}],
 "summary": "..."}
```

Không có trường độ tin cậy: kế hoạch không dùng `confidence` do LLM tự khai như xác suất.

## Từ câu trả lời sang trạng thái

| Tình huống | Trạng thái | Lý do ghi lại |
| --- | --- | --- |
| `malicious` kèm ít nhất một bằng chứng hợp lệ | `malicious` | |
| `benign` | `benign` | |
| `uncertain` | `inconclusive` | `model_uncertain` |
| `malicious` không có bằng chứng, sai kiểu, JSON hỏng, có chữ thừa ngoài JSON | `error` | `invalid_output:<mã>` |
| Lỗi nhà cung cấp, timeout, hết hạn mức chi phí, trả lời rỗng | `error` | loại lỗi của client |

Chỉ chấp nhận đúng một đối tượng JSON (cho phép bọc trong một khối code), vì cố trích JSON từ văn bản tự do dễ bị lợi dụng khi nội dung gói chèn thêm chỉ dẫn. Bằng chứng dài hơn 20 mục bị cắt và có cờ `evidence_truncated`. Không bao giờ chuyển đầu ra hỏng thành `benign`.

## Chưa làm

- Chạy hàng loạt trên nhiều gói, cache theo hash (selection + prompt + model) và ghi prediction đầy đủ (latency, token, retry).
- Adapter nhà cung cấp cụ thể (#40) và chốt model, giới hạn token, hạn mức chi phí (#41).
- Chọn ví dụ few-shot từ tập train: chờ chốt cách chia train/val/test.
