# Pipeline hybrid (T49)

`src/kltn/hybrid/pipeline.py` ghép tầng sàng lọc ML với tầng LLM theo quy tắc ở mục 3.4 của [kế hoạch](../Ke_hoach_KLTN.md). Module chỉ áp dụng cấu hình. Ngưỡng và các quy tắc được chọn trên validation (T48) rồi ghi vào `configs/experiments/hybrid.toml`; module không đặt giá trị mặc định.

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

| Trường | Giá trị cho phép | Đã chọn |
| --- | --- | --- |
| `threshold` | Số trong [0, 1] | `0.094` |
| `below_threshold_rule` | `benign` hoặc `inconclusive` | `benign` |
| `llm_failure_status` | `inconclusive` hoặc `error` | `inconclusive` |
| `ml_failure_rule` | `route_to_llm` hoặc `error` | `route_to_llm` |

Giá trị lấy từ `results/screening_threshold.json` (T48): ngưỡng lớn nhất giữ lại ít nhất 98% gói độc trên validation của `split_v1`. Mô hình ML là Random Forest trong `random_forest.toml` (T45). Một test kiểm tra hai file luôn khớp nhau.

Thay đổi các trường này là thay đổi decision rule hybrid, cần cả hai người review (TEAM_RULES mục 6).

## Hàm chính

- `run_pipeline(ml_predictions, config, call_llm, run_id)`: quyết định từng gói, chỉ gọi `call_llm` cho gói được chuyển. `call_llm` nhận prediction ML và trả `LLMOutcome`; `LLMOutcome.from_result(result, verdict)` dựng từ `LLMClient` và `kltn.llm.runner.interpret`.
- `summarize(predictions, labels)`: recall toàn luồng, FPR, precision, F1, coverage, tỉ lệ gọi LLM, token và chi phí. Mẫu độc chưa được phát hiện luôn tính là bỏ sót và được tách theo nguyên nhân: dưới ngưỡng, ML lỗi không chuyển, LLM kết luận lành tính, LLM không kết luận. Gói lành tính chưa có kết luận không tính vào FPR mà đếm ở `benign_undecided`, cùng quy ước với bảng GuardDog và ML. Nhãn chỉ dùng ở đây, không dùng khi quyết định.
- `routing_curve(ml_predictions, labels, thresholds)`: với mỗi ngưỡng, số gói chuyển LLM và tỉ lệ gói độc được chuyển. Tỉ lệ này là trần recall của hybrid ở ngưỡng đó. Chỉ dùng trên validation để hỗ trợ T48.

## Cách chạy

`scripts/run_hybrid.py` có hai bước. Bước `score` cần scikit-learn và `features.csv`; bước `run` chạy trên VM vì cần archive, với `GEMINI_API_KEY` trong môi trường hoặc `.env`.

```bash
export PYTHONPATH=src
python scripts/run_hybrid.py score --features data/processed/features.csv \
  --out ~/kltn-runs/<run>/ml_scores_val.jsonl
python scripts/run_hybrid.py run --scores ~/kltn-runs/<run>/ml_scores_val.jsonl \
  --jobs ~/kltn-runs/guarddog-batch-6000-20261207/jobs.json \
  --strategy zero_shot --out-dir ~/kltn-runs/<run> --operator <tên>
```

- `--dry-run` chỉ đếm số gói chuyển LLM. `--limit N` chạy N gói, chọn theo hash của `sample_id`, không theo nhãn hay điểm.
- Không dùng prediction của `train_ml.py`, vì script đó chạy tham số mặc định chứ không phải tham số đã chọn ở T45.
- Điểm ML được làm tròn 6 chữ số như ngưỡng. Trên validation có 3 gói nằm đúng ngưỡng 0,094; sai số dấu phẩy động khi cộng các cây song song có thể đổi nhánh của chúng.
- Hết quota ngày hoặc chạm `max_cost_usd` thì script dừng với exit code 3 và chưa ghi prediction. Chạy lại cùng lệnh sẽ dùng lại câu trả lời đã có. `max_cost_usd` tính cộng dồn mọi lần chạy trong cùng thư mục output.
- Archive được kiểm tra SHA-256 trước khi đọc. Archive thiếu, sai hash hoặc không có file để đưa vào prompt được tính là lỗi tầng LLM.
- Tập test bị khóa: cần `--final`, và `--strategy` phải trùng với `prompt` đã chọn trong `llm.toml`.

| File output | Nội dung |
| --- | --- |
| `run_config.json` | Quy tắc, model, `file_selector`, commit, hash của mọi đầu vào |
| `llm_results.jsonl` | Câu trả lời LLM từng gói, dùng để chạy tiếp |
| `calls.jsonl` | Log của `LLMClient`, chỉ có hash prompt |
| `predictions.jsonl` | Kết luận từng gói |
| `summary.json` | Chỉ số chung, npm, PyPI và `total_spend` |

Báo cáo phải nêu `file_selector` cùng kết quả của mọi kiểu prompt, kể cả `zero_shot`: selector-v2 chọn file theo dấu hiệu tĩnh nên ảnh hưởng tới nội dung `zero_shot` thấy (xem [llm-file-selector.md](llm-file-selector.md)). Script dừng nếu phiên bản trong `llm.toml` khác với code.

Bảng kết quả luôn ghi số gói lành tính chưa kết luận (`benign_undecided`) cạnh FPR, vì FPR không tính các gói đó.

Chi phí cho T47 lấy từ `total_spend`: cộng mọi lần gọi trong `calls.jsonl`, kể cả lần chạy tiếp và lần gọi lại. `cost_usd` trong `scopes` chỉ tính câu trả lời được dùng cho từng gói.

Output nằm ngoài Git vì bằng chứng của LLM có thể mô tả mã độc.

## Đã kiểm tra trên VM (21 và 22/12/2026)

- Định tuyến toàn bộ validation: 689/1.205 gói chuyển LLM, giữ 595/607 gói độc, trùng với T48.
- Chạy thử với Gemini thật trên 12 gói validation, selector-v2 (`hybrid-smoke-20261222-zero_shot` và `hybrid-smoke-20261222-static_evidence`): mỗi kiểu prompt gọi LLM 5 gói, cả 5 trả lời hợp lệ. 12 gói quá ít để kết luận về độ chính xác.
- Hai run `hybrid-smoke-20261221-*` dùng selector-v1, đã được thay bằng hai run trên. Kết luận của 12 gói giống nhau ở hai phiên bản.

## Còn lại

- T46 đã chọn `zero_shot` trên validation (xem [llm-eval.md](llm-eval.md)). Cần hai người đồng ý rồi ghi vào `prompt` trong `llm.toml`.
- `run_hybrid.py` không hỗ trợ `few_shot`. Kiểu này đã chạy bằng `run_llm.py` và không được chọn, nên hiện chưa cần thêm.
- T50 cần thêm baseline LLM-only trên một tập con 300–500 gói dùng chung cho mọi phương án.
- Recall của pipeline không vượt quá 98,0% trên validation, vì 12 gói độc nằm dưới ngưỡng.
