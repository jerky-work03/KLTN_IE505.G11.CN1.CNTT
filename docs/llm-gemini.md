# Adapter Gemini (task #39)

`src/kltn/llm/gemini.py` là `Transport` cho `LLMClient`, gọi REST `generateContent` của Google Gemini bằng thư viện chuẩn (không thêm dependency).

## Thiết lập

1. Tạo API key ở Google AI Studio (tài khoản của bạn).
2. Sao chép `.env.example` thành `.env` và điền `GEMINI_API_KEY=...`. `.env` đã nằm trong `.gitignore`; không dán key vào chat hoặc commit.
3. Chạy `python scripts/smoke_llm.py` để gọi thử một request thật. Kết quả mong đợi: `ok=True`, có số token và một dòng trong `runs/llm-smoke/calls.jsonl`.

## Hành vi

| Tình huống | Kết quả | Retry |
|---|---|---|
| HTTP 429, 5xx, timeout, lỗi mạng | `TransportError` | có |
| HTTP 400/401/403/404 | `TransportError(http_<mã>)` | không |
| Prompt hoặc câu trả lời bị chặn | `blocked` | không |
| Câu trả lời bị cắt do hết `max_output_tokens` | `truncated` | không |

- Key gửi qua header `x-goog-api-key`, không nằm trong URL; thông báo lỗi không chứa key hay prompt.
- Token "thinking" được cộng vào output token vì được tính phí.
- Phần `thought` của model không được trả về như câu trả lời.
- Tên model, giá và `max_cost_usd` nằm trong `configs/experiments/llm.toml`, lấy theo pilot (#41) và trang giá của Google ngày 21/12/2026. Kiểm tra lại giá trước khi chạy ở paid tier.
