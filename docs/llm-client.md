# Client LLM

`src/kltn/llm/client.py` là lớp gọi LLM không phụ thuộc nhà cung cấp. Client không biết API key hay URL: việc gọi mạng nằm trong một `Transport` (hàm nhận `LLMRequest`, trả `TransportResponse` hoặc raise `TransportError`). Adapter cho nhà cung cấp cụ thể được thêm sau khi chọn model (task #40); key đọc từ biến môi trường trong adapter, không bao giờ vào Git (xem `.env.example`).

## Hành vi

| Việc | Cách xử lý |
| --- | --- |
| Lỗi của nhà cung cấp | Không raise. Trả `LLMResult(ok=False, error={type, message})`; runner phải đổi thành `error`/`inconclusive`, không bao giờ thành `benign` |
| Timeout | Truyền cho transport; `TimeoutError` được thử lại |
| Retry | Chỉ khi transport đánh dấu `retriable` (timeout, rate limit, 5xx). Backoff mũ, tôn trọng `retry_after`, tối đa `max_retries` |
| Trả lời rỗng | `ok=False`, `error.type = empty_response`; token vẫn được ghi |
| Giới hạn chi phí | `max_cost_usd` cần `pricing`; khi chi phí đã ghi nhận chạm trần thì không gọi nữa (`budget_exceeded`) |
| Thiếu số token | Cuộc gọi vẫn thành công nhưng không tính được chi phí; đếm ở `usage.usage_unknown_calls` để trần chi phí không bị bỏ qua âm thầm |
| Log | JSONL mỗi lần gọi: model, SHA-256 của prompt, token, latency (gồm cả thời gian chờ retry), số retry, chi phí, lỗi. Không ghi prompt và câu trả lời vì prompt chứa mã nguồn của gói độc hại |

`temperature` mặc định 0. Timeout, số retry, giá và hạn mức chi phí lấy từ pilot (task #41) và ghi trong `configs/experiments/llm.toml`; xem [llm-pilot.md](llm-pilot.md). `max_cost_usd` mặc định tắt trong `ClientConfig`, runner phải truyền giá trị từ config.

## Ví dụ

```python
from pathlib import Path

from kltn.llm.client import ClientConfig, LLMClient, LLMRequest, Pricing

client = LLMClient(transport, ClientConfig(max_cost_usd=5.0, pricing=Pricing(3.0, 15.0)),
                   log_path=Path("artifacts/logs/llm-calls.jsonl"))
result = client.complete(LLMRequest(model="<model>", system="...", user="..."))
if not result.ok:
    ...  # ghi status error, không đoán nhãn
```

`client.usage` giữ tổng số cuộc gọi, lỗi, retry, token và chi phí của client đó, dùng để ghi vào run metadata.
