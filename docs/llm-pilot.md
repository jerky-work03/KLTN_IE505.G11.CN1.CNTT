# Pilot LLM (task #41)

`scripts/pilot_llm.py` gọi Gemini trên khoảng 50 gói để đo token, độ trễ, tỉ lệ lỗi và độ phủ của bộ chọn file. Kết quả dùng để chốt ngân sách token, timeout, `max_cost_usd` và lịch chạy #46. Đây là run **exploratory**: không dùng để chọn prompt, ngưỡng hay mô hình.

## Chọn mẫu

- Nguồn: `jobs.json` đã đóng băng của run GuardDog `guarddog-batch-6000-20261207`, nên `sample_id`, đường dẫn archive và hash khớp với run đó.
- Chia đều 4 nhóm: npm độc, npm lành tính, PyPI độc, PyPI lành tính. Mỗi nhóm lấy các gói có ngày **sớm nhất** để chúng chắc chắn thuộc train khi chia theo thời gian (#27). Hòa ngày thì xếp theo `sample_id`.
- Gói lành tính dùng `release_date` của manifest. Gói độc của Datadog chỉ có ngày trong tên ZIP, là ngày phát hiện, nên được ghi `date_basis=discovery`. Gói thiếu ngày bị loại và được đếm trong `pilot_config.json`.
- Tên PyPI được chuẩn hóa theo PEP 503 khi ghép ngày, vì `jobs.json` giữ tên gốc (`PyLD`) còn manifest dùng tên chuẩn hóa (`pyld`).
- Gói không có file nào để đưa vào prompt (archive rỗng) được thay bằng gói kế tiếp trong nhóm và ghi ở `pool.skipped_no_content`.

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

## Kết quả run `llm-pilot-20261217b` (17/12/2026)

Model `gemini-3.5-flash-lite`, 50 gói (13 npm độc, 13 npm lành tính, 12 PyPI độc, 12 PyPI lành tính), tất cả thuộc train của `split_v1`. 100/100 request có câu trả lời hợp lệ, 1 lần retry, không bị rate limit. `pilot_config.json` ghi `project_commit=UNRECORDED` vì code được chép lên VM không kèm Git; SHA-256 của script nằm trong `script.sha256` (tính trên bản CRLF của Windows).

| Mỗi request | `zero_shot` | `static_evidence` |
|---|---|---|
| Token đầu vào: trung bình / trung vị / p95 / lớn nhất | 6.237 / 3.699 / 12.348 / 12.897 | 6.638 / 3.827 / 13.007 / 14.218 |
| Token ước lượng trước khi gọi: trung bình | 6.811 | 7.162 |
| Token đầu ra: trung bình / p95 / lớn nhất | 90 / 145 / 223 | 93 / 169 / 186 |
| Độ trễ (ms): trung vị / p95 / lớn nhất | 1.654 / 7.157 / 8.004 | 1.564 / 5.790 / 7.186 |

| Nhóm | Token đầu vào trung bình | Độ phủ trung bình của bộ chọn file | Số cụm gần trùng |
|---|---|---|---|
| npm độc | 3.254 | 0,99 | 6 |
| npm lành tính | 8.883 | 0,59 | 13 |
| PyPI độc | 3.332 | 0,82 | 5 |
| PyPI lành tính | 10.344 | 0,30 | 12 |

Ước lượng cho #46 với hai chiến lược trên: tập test (1.230 mẫu) cần 2.460 request, khoảng 5 ngày ở 500 RPD; validation và test (2.435 mẫu) cần 4.870 request, khoảng 10 ngày. Chưa gồm `few_shot`. Giá chưa được chốt: kiểm tra trang giá của Google trước khi điền `llm.toml`.

Hạn chế: 25 gói độc chỉ thuộc 11 cụm gần trùng và là các gói sớm nhất, nên run này không dùng để kết luận về độ chính xác.
