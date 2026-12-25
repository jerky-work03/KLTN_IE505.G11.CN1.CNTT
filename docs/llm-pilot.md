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

Model `gemini-3.5-flash-lite`, 50 gói (13 npm độc, 13 npm lành tính, 12 PyPI độc, 12 PyPI lành tính), tất cả thuộc train của `split_v1`. 100/100 request có câu trả lời hợp lệ, 1 lần retry, không bị rate limit. Code đã chạy là commit `c658178`: `pilot_config.json` ghi `project_commit=UNRECORDED` vì code được chép lên VM không kèm Git, nên commit được đối chiếu lại ngày 21/12/2026 bằng SHA-256 của `pilot_llm.py` (`script.sha256`), của các module `kltn` mà script dùng và của hai manifest (bản CRLF của Windows), tất cả đều khớp.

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

Ước lượng cho #46 với hai chiến lược trên: tập test (1.230 mẫu) cần 2.460 request, khoảng 5 ngày ở 500 RPD; validation và test (2.435 mẫu) cần 4.870 request, khoảng 10 ngày. Chưa gồm `few_shot`.

Hạn chế: 25 gói độc chỉ thuộc 11 cụm gần trùng và là các gói sớm nhất, nên run này không dùng để kết luận về độ chính xác.

## Giá trị chốt từ pilot

Pilot chạy với `selector-v1`. Sau đó selector đổi sang `selector-v2` với cùng ngân sách token; số token trung bình gần như không đổi (xem [llm-file-selector.md](llm-file-selector.md)).

Ghi trong `configs/experiments/llm.toml`. Tất cả giới hạn giữ đúng giá trị pilot đã dùng, nên số đo ở trên áp dụng trực tiếp cho #46.

| Tham số | Giá trị | Căn cứ |
|---|---|---|
| Model | `gemini-3.5-flash-lite` | 100/100 request có câu trả lời hợp lệ |
| Ngân sách token mỗi gói | 12.000 (tối đa 4.000 mỗi file) | Request lớn nhất 14.218 token; ở 4,5 giây mỗi request là khoảng 190.000 token/phút, dưới giới hạn 250.000. Tăng gấp đôi sẽ có thể vượt giới hạn này |
| `max_output_tokens` | 1.024 | Câu trả lời dài nhất 223 token |
| Timeout | 60 giây | Độ trễ lớn nhất 8,0 giây |
| Số lần thử lại | 3 | 1 lần thử lại trong 100 request |
| `max_cost_usd` | 8,0 mỗi run | Khoảng 1,5 lần chi phí ước lượng của #46 trên tập test |

Khi kết thúc pilot, `prompt` vẫn là `UNSELECTED`: kiểu prompt được chọn trên validation, không chọn từ pilot. T46 đã chọn `zero_shot` ngày 24/12/2026 (xem [llm-eval.md](llm-eval.md)).

Đổi lại của ngân sách 12.000 token là độ phủ thấp ở gói lớn (PyPI lành tính 0,30). Mã độc nằm ngoài phần được chọn sẽ không được LLM thấy, nên kết quả #46 phải báo cáo kèm độ phủ.

## Ước lượng chi phí cho #46

Giá paid tier (Standard) của `gemini-3.5-flash-lite` xem ngày 21/12/2026: 0,30 USD cho 1 triệu token đầu vào và 2,50 USD cho 1 triệu token đầu ra. Free tier không tính phí nhưng dữ liệu gửi lên có thể được Google dùng để cải thiện sản phẩm; paid tier thì không. Nguồn: https://ai.google.dev/gemini-api/docs/pricing.

| Phạm vi, hai kiểu prompt | Request | Chi phí ở paid tier | Thời gian ở free tier (500 RPD) |
|---|---|---|---|
| Tập con 300 gói | 600 | 1,30 USD | 2 ngày |
| Tập con 500 gói | 1.000 | 2,16 USD | 2 ngày |
| Tập test (1.230 gói) | 2.460 | 5,31 USD | 5 ngày |
| Validation và test (2.435 gói) | 4.870 | 10,52 USD | 10 ngày |

Ước lượng dùng token trung bình của pilot, chưa gồm `few_shot` và retry. Pilot lấy các gói sớm nhất và chia đều bốn nhóm, nên chi phí thật có thể lệch. Chạy validation và test trong cùng một run sẽ vượt `max_cost_usd`; tách thành hai run.

### Chi phí khi sàng lọc bằng ML trước (cho #49, #51)

Ngưỡng ML 0,094 của #48 chuyển 689/1.205 gói validation (57,2%) sang LLM (`results/screening_threshold.json`). Bảng dưới giả định tập test có cùng tỉ lệ; số thật chỉ biết khi chạy.

| Tập test (1.230 gói) | Gửi mọi gói cho LLM | Sàng lọc bằng ML trước |
|---|---|---|
| Gói gửi LLM | 1.230 | khoảng 703 |
| Một kiểu prompt | 2,58 đến 2,74 USD | 1,47 đến 1,56 USD |
| Hai kiểu prompt | 5,31 USD | 3,04 USD |
| Thời gian ở free tier, hai kiểu prompt | 5 ngày | 3 ngày |

Trên validation, phần lớn gói vượt ngưỡng là gói độc (595/689), và gói độc trong pilot ngắn hơn gói lành tính. Vì vậy chi phí thật của cách sàng lọc trước có thể thấp hơn bảng này.
