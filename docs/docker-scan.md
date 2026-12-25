# Chạy `kltn scan` trong Docker (T64)

Image `kltn-scan` đóng gói lệnh `kltn scan` (T62) để chạy cô lập và giống nhau trên mọi máy. Image chỉ chứa mã nguồn `src/` và cấu hình `configs/experiments/`; **không chứa dữ liệu, mẫu độc, mô hình hay khóa API**. Mô hình và thư mục cần quét được gắn vào lúc chạy, ở chế độ chỉ đọc.

## Build

```bash
python scripts/export_model.py --features data/processed/features.csv   # tạo artifacts/models/random_forest.npz (một lần)
docker build -f docker/scan/Dockerfile -t kltn-scan:0.1 .
```

`.dockerignore` loại mọi thứ trừ `src/` và `configs/experiments/`, nên `data/`, `artifacts/`, `.env` không bao giờ vào image. Image chỉ cài `numpy`; danh sách gói đã cài ghi ở `/opt/kltn-scan-requirements.freeze.txt` trong image.

## Chạy

Dùng `scripts/scan_docker.sh <thư mục đầu vào> [tham số của kltn scan]`. Thư mục đầu vào được gắn vào `/work`, báo cáo ghi ra `scan-out/` (đổi bằng `OUT_DIR`).

```bash
# Quét dependency của một dự án, không gọi LLM
scripts/scan_docker.sh demo/project package-lock.json --no-llm

# Có LLM: khóa lấy từ biến môi trường của shell, không ghi vào image hay lệnh
export GEMINI_API_KEY=...        # hoặc: set -a; source .env; set +a
scripts/scan_docker.sh demo/project requirements.txt --format json --output /out/bao-cao.json

# Quét archive có sẵn (ví dụ gói độc trong demo T66), tắt hẳn mạng
OFFLINE=1 scripts/scan_docker.sh demo/archives --archive npm:ten-goi@1.0.0=goi.zip --no-llm
```

Mã thoát giữ nguyên như `kltn scan`: 0 tất cả `benign`, 1 có gói `malicious`, 2 có mục chưa kiểm tra được hoặc sai cấu hình.

## Cô lập khi chạy

`scripts/scan_docker.sh` luôn dùng: hệ thống file chỉ đọc (`--read-only`, `/tmp` là tmpfs `noexec`), bỏ mọi quyền (`--cap-drop ALL`, `no-new-privileges`), chạy bằng uid của người dùng (không phải root), giới hạn 128 tiến trình, 2 GB RAM, 1 CPU. Mô hình và đầu vào gắn chỉ đọc; chỉ `/out` ghi được.

Khi cần tải gói từ registry hoặc gọi LLM, container vẫn có mạng; lệnh `kltn scan` tự giới hạn chỉ tải qua HTTPS từ `registry.npmjs.org`, `pypi.org`, `files.pythonhosted.org` (xem [cli-scan.md](cli-scan.md)). Với `OFFLINE=1`, container chạy `--network none`.

## Kiểm tra

```bash
docker run --rm kltn-scan:0.1                                  # in hướng dẫn của kltn scan
docker run --rm --entrypoint python kltn-scan:0.1 -c "import sklearn" # phải lỗi: image không có scikit-learn
docker run --rm --entrypoint ls kltn-scan:0.1 /app              # chỉ có configs và src
```

## Hạn chế

- Image dùng `python:3.12-slim` theo tag, chưa ghim digest; để tái lập tuyệt đối, ghi digest của lần build vào báo cáo (`docker image inspect --format '{{.Id}}' kltn-scan:0.1`).
- Khi bật LLM, một phần mã của gói được gửi tới Gemini (xem [cli-scan.md](cli-scan.md)).
