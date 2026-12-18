# Pipeline hybrid (task #49)

`src/kltn/hybrid/pipeline.py` ghép tầng sàng lọc ML với tầng LLM theo quy tắc ở mục 3.4 của [kế hoạch](../Ke_hoach_KLTN.md). Module chỉ áp dụng cấu hình. Ngưỡng và các quy tắc được chọn trên validation (#48) rồi ghi vào `configs/experiments/hybrid.toml`; module không đặt giá trị mặc định.

## Luồng

```text
prediction ML (score 0..1) ──┬─ score >= threshold ──────────────> LLM ─> kết luận LLM
                             ├─ score <  threshold ──────────────> below_threshold_rule
                             └─ ML lỗi / không có score hợp lệ ──> ml_failure_rule
```

| Tình huống | Kết quả |
| --- | --- |
| Score bằng ngưỡng | Chuyển LLM |
| Dưới ngưỡng | `benign` hoặc `inconclusive` theo `below_threshold_rule` |
| ML lỗi (`error`, `unsupported`, score thiếu, không hữu hạn hoặc ngoài [0, 1]) | Chuyển LLM hoặc giữ `error` theo `ml_failure_rule`; không bao giờ áp quy tắc dưới ngưỡng |
| LLM trả `malicious` hoặc `benign` | Giữ nguyên |
| LLM trả `uncertain` | `inconclusive` |
| LLM lỗi hoặc câu trả lời sai định dạng | `inconclusive` hoặc `error` theo `llm_failure_status`; không bao giờ `benign` |

Mỗi prediction ghi `decision_rule` (chuỗi mô tả đủ bốn quy tắc), `route`, `stage`, `routed_to_llm`, score ML, `ml_run_id`, trạng thái và lý do của từng tầng, evidence của LLM, độ trễ cộng hai tầng, token, retry và chi phí.

## Cấu hình

`load_config(path)` đọc bốn trường dưới đây và báo `ConfigNotReady` khi còn trường `"UNSELECTED"`:

| Trường | Giá trị |
| --- | --- |
| `threshold` | Số trong [0, 1] |
| `below_threshold_rule` | `benign` hoặc `inconclusive` |
| `llm_failure_status` | `inconclusive` hoặc `error` |
| `ml_failure_rule` | `route_to_llm` hoặc `error` |

Thay đổi các trường này là thay đổi decision rule hybrid, cần cả hai người review (TEAM_RULES mục 6).

## Hàm chính

- `run_pipeline(ml_predictions, config, call_llm, run_id)`: quyết định từng gói, chỉ gọi `call_llm` cho gói được chuyển. `call_llm` nhận prediction ML và trả `LLMOutcome`; `LLMOutcome.from_result(result, verdict)` dựng từ `LLMClient` và `kltn.llm.runner.interpret`.
- `summarize(predictions, labels)`: recall toàn luồng, FPR, precision, coverage, tỉ lệ gọi LLM, token và chi phí. Mẫu độc chưa được phát hiện luôn tính là bỏ sót và được tách theo nguyên nhân: dưới ngưỡng, ML lỗi không chuyển, LLM kết luận lành tính, LLM không kết luận. Nhãn chỉ dùng ở đây, không dùng khi quyết định.
- `routing_curve(ml_predictions, labels, thresholds)`: với mỗi ngưỡng, số gói chuyển LLM và tỉ lệ gói độc được chuyển. Tỉ lệ này là trần recall của hybrid ở ngưỡng đó. Chỉ dùng trên validation để hỗ trợ #48.

## Phụ thuộc còn thiếu

- Prediction ML (#35, #36): mỗi gói cần `sample_id`, `status`, `score` trong [0, 1] (càng cao càng nghi độc) và `run_id`.
- Ngưỡng và quy tắc (#48), chọn trên validation sau khi chốt cách chia tập (#27).
- Script chạy hybrid trên một tập cụ thể sẽ thêm khi có hai đầu vào trên.
