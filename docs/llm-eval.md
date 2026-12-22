# Đánh giá riêng LLM (T46, T47)

`scripts/run_llm.py` gọi LLM cho mọi gói trong một danh sách cố định, không qua bước sàng lọc ML. Đây cũng là baseline LLM-only cho T50.

## Danh sách gói

`data/manifests/llm_val_200.csv`: 50 gói validation cho mỗi cặp (hệ sinh thái, nhãn), mỗi cụm gần trùng tối đa một gói, theo thứ tự hash. Danh sách được chốt trước khi gọi LLM và không dùng kết quả của phương pháp nào.

Danh sách bỏ gói gần trùng và cân bằng nhãn, nên không so trực tiếp chỉ số ở đây với bảng tính trên cả 1.205 gói validation. `report` tính lại GuardDog và hybrid trên đúng danh sách này.

## Kết quả trên validation, run `llm-val-20261222` (22/12/2026)

Model `gemini-3.5-flash-lite`, `selector-v2`, 400 request, tất cả có câu trả lời hợp lệ, 27 lần thử lại.

| Phương pháp | TP | FN | FP | TN | Precision | Recall | F1 (KTC 95%) | FPR |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| LLM, `zero_shot` | 83 | 17 | 0 | 100 | 1,000 | 0,830 | 0,907 (0,857–0,947) | 0,000 |
| LLM, `static_evidence` | 81 | 19 | 0 | 100 | 1,000 | 0,810 | 0,895 (0,844–0,936) | 0,000 |
| Hybrid, `zero_shot` | 81 | 19 | 0 | 100 | 1,000 | 0,810 | 0,895 (0,844–0,936) | 0,000 |
| Hybrid, `static_evidence` | 79 | 21 | 0 | 100 | 1,000 | 0,790 | 0,883 (0,830–0,925) | 0,000 |
| GuardDog | 84 | 16 | 9 | 91 | 0,903 | 0,840 | 0,870 (0,817–0,917) | 0,090 |

F1 theo hệ sinh thái:

| Phương pháp | npm | PyPI |
| --- | --- | --- |
| LLM, `zero_shot` | 0,876 | 0,936 |
| LLM, `static_evidence` | 0,837 | 0,947 |
| Hybrid, `zero_shot` | 0,864 | 0,925 |
| Hybrid, `static_evidence` | 0,824 | 0,936 |
| GuardDog | 0,842 | 0,898 |

Thời gian và chi phí mỗi gói (T47):

| Mỗi gói | `zero_shot` | `static_evidence` |
| --- | --- | --- |
| Token đầu vào / đầu ra, trung bình | 5.535 / 87 | 5.899 / 89 |
| Độ trễ trung vị / p95 (giây, gồm thử lại) | 1,7 / 9,6 | 1,5 / 8,3 |
| Chi phí theo giá paid tier (USD) | 0,00188 | 0,00199 |

Tổng 400 request tương đương 0,77 USD ở paid tier; run chạy trên free tier nên không mất phí.

## Đọc kết quả

- LLM không báo nhầm gói lành tính nào trong 100 gói. Với cỡ mẫu này FPR thật vẫn có thể tới khoảng 3,6% (cận trên 95%). GuardDog báo nhầm 9 gói.
- LLM và GuardDog bắt được số gói độc gần như nhau (83 và 84 trên 100).
- Chưa đủ bằng chứng thống kê để nói phương pháp nào tốt hơn: `zero_shot` so với `static_evidence` p = 0,69; `zero_shot` so với GuardDog p = 0,12 (McNemar, gói chưa kết luận tính là sai).
- Hybrid chỉ gọi LLM cho 112/200 gói (giảm 44%) và mất thêm 2 gói độc so với LLM-only. Lợi ích của hybrid ở đây là chi phí, không phải độ chính xác.
- LLM không chắc ở 6 gói (`zero_shot`) và 7 gói (`static_evidence`), đều là gói độc, tính là bỏ sót.
- 15 gói độc bị bỏ sót ở cả hai kiểu prompt. Một số gói lớn chỉ đưa được một phần nhỏ mã vào prompt (`utilioep` 0,3%, `pycord-self` 1,1%). Một số khác được đưa vào trọn vẹn; cần đọc tay để biết LLM sai hay mã độc không nằm trong archive.

## Chưa chốt

- Kiểu prompt: chờ `few_shot` chạy trên cùng 200 gói, sau khi hai người duyệt 4 ví dụ. Đây là số liệu validation, không báo cáo như kết quả cuối.
- Bảng này chưa có ML đứng riêng; T50 cần thêm trên cùng danh sách.

## Cách chạy

```bash
export PYTHONPATH=src
python scripts/run_llm.py run --samples data/manifests/llm_val_200.csv \
  --jobs ~/kltn-runs/guarddog-batch-6000-20261207/jobs.json \
  --strategies zero_shot,static_evidence --out-dir ~/kltn-runs/<run> --operator <tên>
python scripts/run_llm.py report --samples data/manifests/llm_val_200.csv \
  --out-dir ~/kltn-runs/<run> --scores <ml_scores_val.jsonl> --guarddog <thư mục run GuardDog>
```

`few_shot` cần thêm `--examples <file.json>`; script chỉ nhận gói thuộc train và có đáp án trùng nhãn. Tập test bị khóa khi chưa có `--final`. Hết quota ngày thì chạy lại cùng lệnh để tiếp tục.
