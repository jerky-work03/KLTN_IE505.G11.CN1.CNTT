# Chạy GuardDog hàng loạt

GuardDog 3.2.0 quét tĩnh từng archive trong một container Docker cô lập trên VM. Kết quả lưu ngoài Git; repo chỉ chứa script, cấu hình và bản ghi run nhỏ.

## Thành phần

| File | Vai trò |
| --- | --- |
| `docker/guarddog/Dockerfile` | Image `guarddog==3.2.0`, user không có quyền root |
| `scripts/guarddog/scan_worker.py` | Chạy trong container: kiểm tra hash, giải nén có giới hạn, gọi `guarddog <eco> scan --sandbox`, in JSON |
| `scripts/guarddog/batch_driver.py` | Trên host: chốt danh sách job, chạy từng container, ghi `predictions.jsonl` theo batch 500, tiếp tục được sau khi VM tắt |
| `scripts/guarddog/setup_run.sh` | Tạo thư mục run, ghi fingerprint luật, prepare, pilot, cài service systemd |
| `scripts/guarddog/kltn-guarddog.service.template` | Service tự chạy tiếp khi VM khởi động lại |
| `scripts/fetch_manifest_pypi.py` | Tải đúng các archive PyPI trong manifest đã commit và kiểm tra SHA-256; không chọn lại mẫu |
| `scripts/guarddog/export_predictions.py` | Xuất predictions theo contract với decision rule được truyền vào |
| `scripts/guarddog/exploratory_thresholds.py` | Bảng thăm dò sau khi run xong: độ phủ, loại lỗi, số lượng risk label, TP/FP theo từng ngưỡng. Không dùng để chọn rule |
| `scripts/guarddog/select_threshold.py` | Chọn decision rule trên tập validation (chỉ đọc dòng `val` của file split, bỏ dòng test). Tiêu chí: F1 gộp npm+PyPI cao nhất; hòa thì lấy FPR thấp hơn, rồi rule chặt hơn |
| `scripts/guarddog/compare_runs.py` | So sánh hai run đã xong: số mẫu chung, trạng thái quét, `risk_label` và `score` của từng mẫu |
| `src/kltn/baselines/guarddog.py` | Đọc kết quả run và áp decision rule |

## Quy trình

1. Build image (một lần): `sudo docker build -t kltn-guarddog:3.2.0 docker/guarddog`.
2. Nếu cần gói lành tính PyPI, tải theo manifest vào một thư mục run riêng:
   ```bash
   python3 -I scripts/fetch_manifest_pypi.py --manifest data/manifests/benign_pypi_manifest.csv \
     --out-dir ~/kltn-runs/<fetch-run> --workers 4
   ```
   Chỉ tiếp tục khi `fetch_summary.json` báo `errors: 0`.
3. Tạo run và bắt đầu quét (từ thư mục gốc repo trên VM):
   ```bash
   KLTN_COLLECTION_DIR=~/kltn-runs/<collection-run> KLTN_PYPI_FETCH_DIR=~/kltn-runs/<fetch-run> \
   KLTN_SOURCE_SNAPSHOT=<datadog-commit> KLTN_OPERATOR=<tên> KLTN_JOB_COUNT=6000 \
   bash scripts/guarddog/setup_run.sh <run-id>
   ```
4. Theo dõi: `tail -f ~/kltn-runs/<run-id>/logs/queue.log` hoặc `KLTN_GD_RUN_DIR=~/kltn-runs/<run-id> python3 ~/kltn-runs/<run-id>/bootstrap/batch_driver.py status`.
5. Xuất predictions:
   ```bash
   python scripts/guarddog/export_predictions.py ~/kltn-runs/<run-id> <out>.jsonl [--min-risk-label high_risk]
   ```

Ghi người chạy, run ID, thời gian dự kiến và thư mục output vào issue/PR trước khi chạy (TEAM_RULES mục 4).

## Quy tắc kết quả

- Run chỉ lưu `risk_label`, `score`, số finding và evidence của GuardDog; `status` để `inconclusive` vì GuardDog không có quyết định nhị phân.
- Decision rule (`risk_label>=…`) chỉ chọn trên train/validation, rồi ghi vào `configs/experiments/guarddog.toml`. Không chọn bằng test.
- Mẫu quét lỗi luôn là `error`, không thành `benign`. `source_label` không được dùng khi ra quyết định.
- Rule metadata tắt (`metadata_rules_enabled = false`): quét offline mã nguồn, không truy vấn registry.
- Gói lành tính npm/PyPI có `source_label = unknown` trong run; nhãn đánh giá lấy từ manifest và `data/manifests/exclusions.csv`, không lấy từ GuardDog.

## Các run

| Run ID | Ngày | Mẫu | Ghi chú |
| --- | --- | --- | --- |
| `guarddog-batch-20261120` | 20/11/2026 | 4.500 (3.000 độc + 1.500 npm lành tính) | Chưa có gói lành tính PyPI; driver bản đầu với đường dẫn cố định |
| `guarddog-batch-6000-20261207` | 07/12/2026 | 6.000 (thêm 1.500 PyPI lành tính) | Cùng image, worker (`525e017…`) và giới hạn với run trước |

Run `guarddog-batch-6000-20261207` dùng bản driver có đường dẫn VM cố định trong `bootstrap/` của run; logic quét giống `scripts/guarddog/batch_driver.py`, bản trong repo chỉ đổi đường dẫn sang biến môi trường.

## Kết quả run `guarddog-batch-6000-20261207`

Chạy xong 07/12/2026: 6.000 mẫu, 5.947 quét thành công, 53 lỗi (0,9%). Output nằm trên VM (`~/kltn-runs/guarddog-batch-6000-20261207`), không đưa vào Git. Bảng dưới được tạo bằng `scripts/guarddog/exploratory_thresholds.py` và chỉ để hiểu dữ liệu, không dùng để chọn decision rule.

Độ phủ theo nhóm:

| Hệ sinh thái | Nhóm | Mẫu | Quét được | Lỗi | Độ phủ |
| --- | --- | --- | --- | --- | --- |
| npm | datadog_malicious | 1.500 | 1.497 | 3 | 0,998 |
| npm | npm_candidate_unknown | 1.500 | 1.485 | 15 | 0,990 |
| PyPI | datadog_malicious | 1.500 | 1.488 | 12 | 0,992 |
| PyPI | pypi_candidate_unknown | 1.500 | 1.477 | 23 | 0,985 |

Loại lỗi (đều là giới hạn an toàn của worker, không phải lỗi của GuardDog):

| Lỗi | Số mẫu |
| --- | --- |
| `LimitError`: archive vượt 128 MiB hoặc 5000 file | 17 |
| `LimitError`: tar có link, sparse file hoặc member đặc biệt | 11 |
| `LimitError`: một member vượt 32 MiB | 10 |
| `ValueError`: không có file mã nguồn nào được giải nén | 8 |
| `LimitError`: member trùng tên trong archive | 7 |

Số mẫu theo `risk_label` (chỉ mẫu quét được):

| Hệ sinh thái | Nhóm | no_risks_detected | low | suspicious | high_risk |
| --- | --- | --- | --- | --- | --- |
| npm | datadog_malicious | 212 | 99 | 113 | 1.073 |
| npm | npm_candidate_unknown | 1.349 | 80 | 19 | 37 |
| PyPI | datadog_malicious | 153 | 13 | 31 | 1.291 |
| PyPI | pypi_candidate_unknown | 1.173 | 184 | 43 | 77 |

Tái lập: `compare_runs.py` so sánh với run `guarddog-batch-20261120` (fingerprint luật quét giống nhau, `c99d052e1093`). Cả 4.500 mẫu chung đều trùng SHA-256. 4.470 mẫu quét thành công ở cả hai run đều cho cùng `risk_label` và cùng `score` (chênh lệch tối đa 0); 30 mẫu lỗi ở cả hai run. Không có mẫu nào đổi từ quét được sang lỗi hay ngược lại. 1.500 mẫu PyPI lành tính chỉ có ở run mới.

Lưu ý khi đọc kết quả:

- Mẫu lỗi là `error` và tính là bỏ sót khi tính Recall; báo cáo kèm độ phủ. Không nới giới hạn để quét lại, vì sẽ làm lệch so sánh với các phương pháp khác.
- Gói `*_candidate_unknown` chưa được xác minh nhãn nên chưa phải ground truth lành tính. Số mẫu `high_risk` trong nhóm này cần kiểm tra thêm trước khi tính FPR chính thức.
- Ở PyPI, nhóm `low` có tỉ lệ gói độc thấp hơn nhóm `no_risks_detected` (13/197 so với 153/1.326), nên thứ tự `low` > `no_risks_detected` trong `RISK_ORDER` chưa được dữ liệu PyPI ủng hộ. Cần kiểm tra lại trên tập validation.
- Bảng này gộp mọi mẫu, chưa chia train/validation/test. Decision rule được chọn trên validation ở mục dưới.

## Chọn decision rule trên validation (#30)

Chạy ngày 14/12/2026 trên VM, run `guarddog-batch-6000-20261207`, split `data/manifests/split_v0_provisional.csv` (60/20/20, PR #21, SHA-256 `9e934b33…a23e34`):

```bash
python3 scripts/guarddog/select_threshold.py <run_dir> data/manifests/split_v0_provisional.csv --json-out val_selection.json
```

Tập validation có 1.205 mẫu (607 độc, 598 lành tính), 8 mẫu quét lỗi, không có mẫu nào thiếu prediction. Nhãn lấy từ file split, không lấy `source_label`. Mẫu độc quét lỗi tính là bỏ sót; mẫu lành tính quét lỗi không tính vào FP/TN.

| Rule | TP | FN (gồm lỗi) | FP | TN | Precision | Recall | F1 | FPR |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `risk_label>=low` | 535 | 72 | 104 | 487 | 0,837 | 0,881 | 0,859 | 0,176 |
| **`risk_label>=suspicious`** | 496 | 111 | 43 | 548 | 0,920 | 0,817 | **0,866** | 0,073 |
| `risk_label>=high_risk` | 460 | 147 | 30 | 561 | 0,939 | 0,758 | 0,839 | 0,051 |

Rule được chọn: `risk_label>=suspicious`, đã ghi vào `configs/experiments/guarddog.toml`. Precision/Recall chính thức của GuardDog chỉ tính một lần trên tập test bằng rule này.

Theo từng hệ sinh thái (chỉ để tham khảo, không dùng để chọn): npm F1 0,850 / 0,794 / 0,731 và PyPI F1 0,867 / 0,927 / 0,927 cho `low` / `suspicious` / `high_risk`. Ở npm, `>=low` tốt hơn, nên nếu nhóm muốn dùng ngưỡng riêng cho từng hệ sinh thái thì phải quyết định trước khi mở tập test.

Lưu ý:

- `sample_id` trong file split khác cách viết của run ở hai chỗ: npm scoped ghi `@scope@name` thay vì `@scope/name`, và tên PyPI bị viết thường. Script nối hai bên bằng khóa chuẩn hóa (`match_key`: trả lại dấu `/` cho npm, chuẩn hóa PEP 503 cho PyPI). Các script khác nối theo `sample_id` cần sửa file split hoặc dùng cùng khóa này.
- Gói lành tính vẫn là ứng viên chưa xác minh, nên FPR ở đây là ước lượng.
- F1 của `>=low` và `>=suspicious` chỉ chênh 0,007. Rule đã chọn theo tiêu chí định trước, không đổi sau khi xem test.
