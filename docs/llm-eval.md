# Đánh giá riêng LLM (T46, T47)

`scripts/run_llm.py` gọi LLM cho mọi gói trong một danh sách cố định, không qua bước sàng lọc ML. Đây cũng là baseline LLM-only cho T50.

## Danh sách gói

`data/manifests/llm_val_200.csv`: 50 gói validation cho mỗi cặp (hệ sinh thái, nhãn), mỗi cụm gần trùng tối đa một gói, theo thứ tự hash. Danh sách được chốt trước khi gọi LLM và không dùng kết quả của phương pháp nào.

Danh sách bỏ gói gần trùng và cân bằng nhãn, nên không so trực tiếp chỉ số ở đây với bảng tính trên cả 1.205 gói validation. `report` tính lại GuardDog và hybrid trên đúng danh sách này.

Kế hoạch T46 là 300–500 gói. Ngày 24/12/2026 Hiếu quyết định giữ 200 gói, khi `few_shot` đang chạy và chưa tính chỉ số nào của kiểu này. Tăng lên 400 gói cần thêm khoảng 600 request cho ba kiểu prompt, tức hơn một ngày ở mức 500 request mỗi ngày của free tier, và phải chạy lại các bảng T50. Đổi lại, khoảng tin cậy của F1 rộng khoảng ±0,05, nên chênh lệch nhỏ giữa các phương pháp có thể không phát hiện được. Đây là hạn chế cần nêu trong báo cáo.

## Kết quả trên validation, run `llm-val-20261222` (22 và 24/12/2026)

Model `gemini-3.5-flash-lite`, `selector-v2`, 600 request, tất cả có câu trả lời hợp lệ, 28 lần thử lại. `zero_shot` và `static_evidence` chạy ngày 22/12, `few_shot` chạy ngày 24/12 với cùng cấu hình và 4 ví dụ train (SHA-256 của `examples.json`: `ab61dd07…`).

| Phương pháp | TP | FN | FP | TN | Precision | Recall | F1 (KTC 95%) | FPR |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| LLM, `zero_shot` | 83 | 17 | 0 | 100 | 1,000 | 0,830 | 0,907 (0,857–0,947) | 0,000 |
| LLM, `static_evidence` | 81 | 19 | 0 | 100 | 1,000 | 0,810 | 0,895 (0,844–0,936) | 0,000 |
| LLM, `few_shot` | 84 | 16 | 0 | 99 | 1,000 | 0,840 | 0,913 (0,870–0,953) | 0,000 |
| Hybrid, `zero_shot` | 81 | 19 | 0 | 100 | 1,000 | 0,810 | 0,895 (0,844–0,936) | 0,000 |
| Hybrid, `static_evidence` | 79 | 21 | 0 | 100 | 1,000 | 0,790 | 0,883 (0,830–0,925) | 0,000 |
| Hybrid, `few_shot` | 82 | 18 | 0 | 100 | 1,000 | 0,820 | 0,901 (0,851–0,942) | 0,000 |
| GuardDog | 84 | 16 | 9 | 91 | 0,903 | 0,840 | 0,870 (0,817–0,917) | 0,090 |
| ML Random Forest, ngưỡng 0,170 | 94 | 6 | 6 | 94 | 0,940 | 0,940 | 0,940 (0,905–0,970) | 0,060 |

`few_shot` không kết luận được 1 gói lành tính (`alibaba-cost`), nên TN là 99; FPR không tính gói này. Các dòng khác không có gói lành tính chưa kết luận.

Dòng ML do Nhu tính trên cùng danh sách (T50, PR #33, `results/tables/val200_methods.csv`). KTC bổ sung ngày 29/12/2026 bằng `f1_interval` của `scripts/run_llm.py`, từ mô hình đã xuất và ngưỡng 0,170; TP, FN, FP, TN tính lại khớp với bảng. Mô hình và ngưỡng ML được chọn trên validation, nên số ở đây có thể lạc quan; so sánh cuối phải dùng tập test.

`static_evidence` không hơn `zero_shot` (F1 0,895 so với 0,907, p = 0,69). Một cách giải thích là selector-v2 đã dùng dấu hiệu tĩnh để chọn file và dòng cho cả hai kiểu prompt, nên `zero_shot` cũng hưởng lợi từ phân tích tĩnh. Phép so sánh này chỉ đo phần danh sách phát hiện thêm vào prompt, không đo toàn bộ giá trị của bằng chứng tĩnh (xem [llm-file-selector.md](llm-file-selector.md)). Chưa có run nào dùng selector không có dấu hiệu tĩnh trên 200 gói này để kiểm chứng.

F1 theo hệ sinh thái:

| Phương pháp | npm | PyPI |
| --- | --- | --- |
| LLM, `zero_shot` | 0,876 | 0,936 |
| LLM, `static_evidence` | 0,837 | 0,947 |
| LLM, `few_shot` | 0,864 | 0,958 |
| Hybrid, `zero_shot` | 0,864 | 0,925 |
| Hybrid, `static_evidence` | 0,824 | 0,936 |
| Hybrid, `few_shot` | 0,851 | 0,947 |
| GuardDog | 0,842 | 0,898 |
| ML Random Forest | 0,911 | 0,970 |

Thời gian và chi phí mỗi gói (T47):

| Mỗi gói | `zero_shot` | `static_evidence` | `few_shot` |
| --- | --- | --- | --- |
| Token đầu vào / đầu ra, trung bình | 5.535 / 87 | 5.899 / 89 | 9.409 / 99 |
| Độ trễ trung vị / p95 (giây, gồm thử lại) | 1,7 / 9,6 | 1,5 / 8,3 | 2,4 / 4,9 |
| Chi phí theo giá paid tier (USD) | 0,00188 | 0,00199 | 0,00307 |

Tổng 600 request tương đương 1,39 USD ở paid tier; run chạy trên free tier nên không mất phí. `few_shot` chạy khác ngày và ít phải thử lại hơn, nên không so trực tiếp p95 độ trễ với hai kiểu kia.

## Đọc kết quả

- Không kiểu prompt nào báo nhầm gói lành tính trong 100 gói. Với cỡ mẫu này FPR thật vẫn có thể tới khoảng 3,6% (cận trên 95%). GuardDog báo nhầm 9 gói.
- LLM và GuardDog bắt được số gói độc gần như nhau (81–84 và 84 trên 100).
- Chưa đủ bằng chứng thống kê để nói phương pháp nào tốt hơn: `zero_shot` so với `static_evidence` p = 0,69; `zero_shot` so với `few_shot` p = 1,00; `static_evidence` so với `few_shot` p = 0,63; `zero_shot` và `few_shot` so với GuardDog đều p = 0,12 (McNemar, gói chưa kết luận tính là sai).
- Hybrid chỉ gọi LLM cho 112/200 gói (giảm 44%) và mất thêm 2 gói độc so với LLM-only. Lợi ích của hybrid ở đây là chi phí, không phải độ chính xác.
- LLM không chắc ở 6 gói (`zero_shot`), 7 gói (`static_evidence`) và 6 gói (`few_shot`). Tất cả là gói độc và tính là bỏ sót, trừ `alibaba-cost` ở `few_shot`.
- 15 gói độc bị bỏ sót ở cả `zero_shot` và `static_evidence`, 14 gói trong đó cũng bị `few_shot` bỏ sót; xem mục dưới.

## 15 gói độc bị `zero_shot` và `static_evidence` bỏ sót

`few_shot` chỉ bắt thêm được `speech-dtw`; 14 gói còn lại bị cả ba kiểu prompt bỏ sót.

Đối chiếu ngày 24/12/2026 với đặc trưng tĩnh, GuardDog và T54 (PR #30, `results/tables/error_analysis_val.csv`). Gói "chưa kết luận" cũng tính là bỏ sót.

| Tình huống | Số gói | Gói |
| --- | --- | --- |
| Không có dấu hiệu tĩnh đáng kể, GuardDog cũng bỏ sót | 8 | `basic-pump-sdk`, `react-icon-updater`, `ts-utils-dev`, `elf-stats-bright-cocoa-293`, `sarrdril712`, `synthetixio-deps-security-notice`, `wdk-pricing-provider`, `http3-client` |
| Có dấu hiệu, nhưng prompt chỉ chứa dưới 15% mã | 4 | `utilioep` (0,3%), `pycord-self` (1,1%), `solana-spl-sdk` (7,7%), `xnetgpt-lite` (14,6%) |
| Có dấu hiệu và prompt chứa trọn mã | 3 | `speech-dtw`, `cryptograohy`, `@isv-occ-payment/occ-payment-service` |

"Không có dấu hiệu tĩnh đáng kể" nghĩa là các đặc trưng cài đặt, hành vi và làm rối đều bằng 0, không kể `has_setup_py`, `n_urls`, `max_line_len` và `max_string_entropy`.

- **Liên hệ với T54:** nhóm đầu gần với nhóm B của T54 (không có tín hiệu tĩnh, GuardDog cũng bỏ sót). Ba gói đầu của nhóm này cũng bị bước sàng lọc ML bỏ sót. Nhu cần xác nhận cách xếp nhóm, và có gói nào thuộc nhóm A (giả tên thư viện thật) không.
- **Chỗ LLM bù được cho ML:** `grid-settings-align` và `ucap` bị bước sàng lọc ML bỏ sót nhưng cả ba kiểu prompt đều bắt được. Đây là hai gói mà hybrid mất thêm so với LLM-only.
- **Chỗ GuardDog bù được cho LLM:** GuardDog bắt được 5/15 gói: `utilioep`, `pycord-self`, `solana-spl-sdk`, `speech-dtw` và `@isv-occ-payment/occ-payment-service`.
- **Archive gần như trống:** `sarrdril712`, `wdk-pricing-provider`, `http3-client` và `@isv-occ-payment/occ-payment-service` đều dưới 500 byte. Gói cuối có `preinstall` gọi `index.js`, nhưng archive chỉ có một file, không có `index.js`. Với các gói này, khó kết luận là độc chỉ từ nội dung archive.
- **Cần đọc tay:** `speech-dtw` mở socket và có địa chỉ IP ghi cứng, prompt chứa trọn mã nhưng `zero_shot` và `static_evidence` trả lời lành tính; `few_shot` trả lời độc. `cryptograohy` ghi đè lệnh cài đặt và cả ba kiểu đều bỏ sót. Hai gói này có thể là lỗi thật của LLM.

## Tiêu chí chọn kiểu prompt

Ghi ngày 24/12/2026 theo góp ý của Nhu ở PR #32, trước khi chạy `few_shot`. Lúc này đã có kết quả của `zero_shot` và `static_evidence`, nên tiêu chí chỉ được chốt trước đối với `few_shot`.

1. So sánh ba kiểu prompt trên cùng 200 gói validation trong `llm_val_200.csv`. Lấy kiểu có F1 chung (npm và PyPI) cao nhất làm mốc.
2. So sánh mốc với từng kiểu còn lại bằng McNemar, gói chưa kết luận tính là sai. Kiểu có p ≥ 0,05 coi như chưa khác mốc.
3. Trong mốc và các kiểu chưa khác mốc, chọn kiểu có chi phí trung bình mỗi gói thấp nhất. Nếu chi phí bằng nhau thì chọn prompt đơn giản hơn: `zero_shot`, rồi `static_evidence`, rồi `few_shot`.

Không đổi tiêu chí sau khi xem kết quả `few_shot`. Kiểu được chọn mới dùng cho tập test.

### Kết quả áp dụng (24/12/2026): chọn `zero_shot`

Hiếu và Nhu đã đồng ý; giá trị này được ghi vào `prompt` trong `configs/experiments/llm.toml`. File cấu hình đổi hash, nên lần chạy sau phải dùng `--out-dir` mới.

1. Mốc là `few_shot`, F1 cao nhất: 0,913.
2. Cả hai kiểu còn lại chưa khác mốc: `zero_shot` p = 1,00 (mỗi bên đúng riêng 3 gói), `static_evidence` p = 0,63.
3. `zero_shot` rẻ nhất: 0,00188 USD mỗi gói, so với 0,00199 và 0,00307 USD.

Kết quả này không chứng minh ba kiểu prompt tốt ngang nhau: với 200 gói, chênh lệch nhỏ có thể không phát hiện được. `few_shot` đắt hơn `zero_shot` khoảng 63% nhưng chỉ bắt thêm 1 gói độc.

## Chưa chốt

- Chưa chạy tập test. Số liệu ở đây là validation, không báo cáo như kết quả cuối.
- Phân tích lỗi: Nhu xác nhận cách xếp 15 gói bị bỏ sót theo nhóm A/B của T54, rồi viết chung với T54.

## Chuẩn bị chạy tập test

Hiếu chốt ngày 24/12/2026: chạy `zero_shot` một lần trên cả tập test của `split_v1`, 1.230 gói (npm 299 độc, 301 lành tính; PyPI 328 độc, 302 lành tính). Danh sách: `data/manifests/llm_test_1230.csv`, gồm cả gói gần trùng để so được với ML và GuardDog trên toàn tập.

Script từ chối chạy khi thiếu `--final`, khi prompt khác với `prompt` trong `llm.toml`, hoặc khi danh sách không khớp `split_v1.csv`. Trước khi chạy, hai người xác nhận không đổi mô hình ML, ngưỡng và các quy tắc nữa.

```bash
python scripts/run_llm.py run --samples data/manifests/llm_test_1230.csv \
  --jobs ~/kltn-runs/guarddog-batch-6000-20261207/jobs.json \
  --strategies zero_shot --final --out-dir ~/kltn-runs/<run test mới> --operator <tên>
```

Free tier cho 500 request mỗi ngày, nên cần khoảng 3 ngày; chạy lại đúng lệnh trên để tiếp tục. Không tính chỉ số khi run chưa đủ 1.230 gói.

Hai gói có prompt giống hệt chỉ gọi LLM một lần; gói thứ hai dùng lại câu trả lời và được ghi với `reused_from`. Trước ngày 28/12/2026 script không ghi gói thứ hai, nên `llm_results.jsonl` có thể thiếu gói dù `run` đã in `Xong.`, và `report` bỏ qua cả run. Để bù, chạy lại lệnh `run` với script mới và đúng `llm.toml` cũ (hash phải khớp `run_config.json`): gói thiếu lấy câu trả lời đã có, không gọi API. Gói lỗi, nếu có, vẫn được hỏi lại.

Run `llm-test-20261226` in `Xong.` ngày 28/12/2026 với 1.229/1.230 gói được ghi: 1.224 gói có câu trả lời, 5 gói `no_content`, thiếu 1 gói dùng lại câu trả lời là `pypi:rich-figlet@0.0.1`. Đã bù gói này lúc 17:53 cùng ngày bằng commit `76ea2ab`, không gọi API: gói dùng lại câu trả lời của `pypi:myownpyfiglet@0.0.1`. Run hiện đủ 1.230/1.230 gói: 1.225 gói có câu trả lời, 5 gói `no_content`. Các lần chạy trước dùng commit `2bf3bf5`; cả hai commit được ghi trong `run_config.json`.

Report ghi hai số chi phí (T47), tính từ cùng một tổng `cost_usd_total`:

- `cost_usd_mean`: chi phí trung bình một request thật. Độ trễ và token cũng chỉ tính trên request thật.
- `cost_usd_per_package`: tổng chi phí chia cho mọi gói trong danh sách, gồm cả gói dùng lại câu trả lời và gói không có câu trả lời. Dùng số này để ước tính chi phí pipeline.

## Cách chạy

```bash
export PYTHONPATH=src
python scripts/run_llm.py run --samples data/manifests/llm_val_200.csv \
  --jobs ~/kltn-runs/guarddog-batch-6000-20261207/jobs.json \
  --strategies zero_shot,static_evidence --out-dir ~/kltn-runs/<run> --operator <tên>
python scripts/run_llm.py report --samples data/manifests/llm_val_200.csv \
  --out-dir ~/kltn-runs/<run> --scores <ml_scores_val.jsonl> --guarddog <thư mục run GuardDog>
```

`few_shot` cần thêm `--examples <file.json>`; script chỉ nhận gói thuộc train và có đáp án trùng nhãn. Hết quota ngày thì chạy lại cùng lệnh để tiếp tục.
