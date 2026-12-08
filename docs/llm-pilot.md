# Pilot LLM (task #41)

`scripts/pilot_llm.py` gọi Gemini trên khoảng 50 gói để đo token, độ trễ, tỉ lệ lỗi và độ phủ của bộ chọn file. Kết quả dùng để chốt ngân sách token, timeout, `max_cost_usd` và lịch chạy #46. Đây là run **exploratory**: không dùng để chọn prompt, ngưỡng hay mô hình.

## Chọn mẫu

- Nguồn: `jobs.json` đã đóng băng của run GuardDog `guarddog-batch-6000-20261207`, nên `sample_id`, đường dẫn archive và hash khớp với run đó.
- Chia đều 4 nhóm: npm độc, npm lành tính, PyPI độc, PyPI lành tính. Mỗi nhóm lấy các gói có ngày **sớm nhất** để chúng chắc chắn thuộc train khi chia theo thời gian (#27). Hòa ngày thì xếp theo `sample_id`.
- Gói lành tính dùng `release_date` của manifest. Gói độc của Datadog chỉ có ngày trong tên ZIP, là ngày phát hiện, nên được ghi `date_basis=discovery`. Gói thiếu ngày bị loại và được đếm trong `pilot_config.json`.

## Cách chạy

Chạy trên VM, từ thư mục gốc repo, với `GEMINI_API_KEY` trong `.env`:

```bash
PYTHONPATH=src python3 scripts/pilot_llm.py \
  --jobs ~/kltn-runs/guarddog-batch-6000-20261207/jobs.json \
  --malicious-csv ~/kltn-runs/<collection-run>/data/processed/selected_malicious_downloads.csv \
  --benign-manifest data/manifests/benign_npm_manifest.csv \
  --benign-manifest data/manifests/benign_pypi_manifest.csv \
  --out-dir ~/kltn-runs/llm-pilot-<ngày> --operator <tên>
```

Thêm `--dry-run` để chỉ chốt danh sách mẫu, không gọi API. Chạy lại cùng lệnh sẽ dùng lại danh sách đã chốt và bỏ qua request đã có câu trả lời.

## Hành vi

- Archive chỉ được đọc trong bộ nhớ bằng `kltn.data.archive`: không giải nén ra đĩa, không cài đặt, không chạy mã. Nhãn nguồn không vào prompt.
- Chạy `zero_shot` và `static_evidence` với cùng lựa chọn file. `few_shot` không chạy: ví dụ phải lấy từ tập train và có câu trả lời kèm bằng chứng đã kiểm tra tay. Chi phí few-shot ước lượng bằng zero-shot cộng kích thước các ví dụ.
- Mặc định một request mỗi 4,5 giây (free tier: 15 RPM, 250K TPM, 500 RPD). Khi request vẫn bị `rate_limited` sau retry, script dừng và trả exit code 3; chạy lại vào ngày sau để tiếp tục.
- Lỗi của nhà cung cấp được thử lại ở lần chạy sau. Câu trả lời sai định dạng được giữ là `error`, không hỏi lại vì temperature 0 sẽ cho cùng kết quả.

## Output

| File | Nội dung |
|---|---|
| `pilot_config.json` | Model, phiên bản prompt/selector, commit, hash input, danh sách mẫu đã chốt |
| `results.jsonl` | Một dòng mỗi request: token ước lượng và thật, độ trễ, retry, trạng thái, độ phủ |
| `calls.jsonl` | Log của `LLMClient` (chỉ hash prompt) |
| `summary.json` | Thống kê token, độ trễ, lỗi và trạng thái theo chiến lược và nhóm |

Không log nào chứa prompt hay câu trả lời, vì prompt chứa mã nguồn gói độc. Output nằm ngoài Git.
