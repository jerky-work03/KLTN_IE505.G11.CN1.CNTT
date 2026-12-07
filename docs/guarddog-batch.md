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
