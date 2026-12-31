# Phát hiện gói thư viện độc hại trên npm và PyPI

Mã nguồn khóa luận tốt nghiệp: so sánh GuardDog, học máy, LLM và pipeline kết hợp (học máy sàng lọc, LLM kết luận) trên cùng một bộ dữ liệu npm và PyPI, kèm công cụ dòng lệnh `kltn scan`.

- **Sinh viên:** Ngô Thị Đức Nhu, Nguyễn Trung Hiếu. **Giảng viên hướng dẫn:** ThS. Nghi Hoàng Khoa.
- **Kế hoạch và câu hỏi nghiên cứu:** [Ke_hoach_KLTN.md](Ke_hoach_KLTN.md).

> **An toàn:** đề tài làm việc với mã độc thật. Repo không chứa mẫu độc. Chỉ đọc tĩnh mẫu trong môi trường cô lập; không cài, build, import hoặc chạy gói nghiên cứu.

## Trạng thái (30/12/2026)

| Phần | Trạng thái |
| --- | --- |
| Dữ liệu | 5.991 gói, chia tập đã khóa trong `data/manifests/split_v1.csv` |
| Cấu hình | Mô hình, ngưỡng, prompt và luật GuardDog đã chọn trên validation (`status = "selected"`) |
| Kết quả validation | Đã có, xem [results/README.md](results/README.md) và [docs/llm-eval.md](docs/llm-eval.md) |
| Kết quả test | Đã có, tính một lần ngày 30/12/2026, xem [results/README.md](results/README.md) và [docs/llm-eval.md](docs/llm-eval.md) |
| Làm rối mã, prompt injection | Prompt injection đã có số test cho LLM và pipeline; làm rối mã đã có số validation và test cho GuardDog và ML, còn LLM và pipeline |
| Công cụ `kltn scan`, Docker, demo | Dùng được |

Mọi lựa chọn đều dựa trên validation nên số validation có thể lạc quan. Kết luận cuối dùng tập test.

## Dùng thử

Cần Python 3.11 trở lên. Đọc file khai báo dependency không cần cài thêm gì:

```bash
export PYTHONPATH=src        # PowerShell: $env:PYTHONPATH = "$PWD/src"
python -m kltn --help
python -m kltn parse-dependencies demo/project/package-lock.json
```

Quét gói bằng `kltn scan` cần thêm `numpy` và file mô hình `artifacts/models/random_forest.npz`. Mô hình không nằm trong Git; tạo từ `features.csv` theo [docs/cli-scan.md](docs/cli-scan.md).

```bash
python -m kltn scan package-lock.json --no-llm      # chỉ học máy, không gửi mã ra ngoài
python -m kltn scan package-lock.json               # có LLM, cần biến môi trường GEMINI_API_KEY
```

| Mã thoát | Ý nghĩa |
| --- | --- |
| 0 | Mọi gói đều được kiểm tra và là `benign` |
| 1 | Có gói `malicious` |
| 2 | Còn mục chưa kiểm tra được, hoặc cấu hình sai |

`benign` không chứng minh gói an toàn. Khi bật LLM, một phần mã của gói được gửi tới Gemini, nên không dùng cho gói nội bộ.

- Chạy trong container: [docs/docker-scan.md](docs/docker-scan.md).
- Demo có gói độc (chỉ chạy trên VM cô lập) và demo ngoại tuyến: [demo/README.md](demo/README.md).

## Phát triển

```bash
python -m venv .venv
.venv/bin/python -m pip install -e ".[dev,ml]"      # Windows: .venv\Scripts\python.exe
.venv/bin/python -m pytest -q
.venv/bin/python -m ruff check src tests
```

Đọc [TEAM_RULES.md](TEAM_RULES.md) trước khi sửa code (agent đọc thêm [AGENTS.md](AGENTS.md)). Nhánh công việc tách từ `dev`, xem [docs/branching.md](docs/branching.md). Phiên bản dependency chưa được khóa.

## Tái lập thực nghiệm

Cần archive của bộ dữ liệu, nên chạy trên VM cô lập ([azure/README.md](azure/README.md)). Các bước theo thứ tự:

| Bước | Script | Hướng dẫn |
| --- | --- | --- |
| 1. Tải archive theo danh sách đã chọn, kiểm tra hash | `collect_vm_samples.py`, `verify_vm_samples.py`, `fetch_manifest_pypi.py` | [vm-sample-collection.md](docs/vm-sample-collection.md), [guarddog-batch.md](docs/guarddog-batch.md) |
| 2. Trích đặc trưng tĩnh | `extract_features.py` | Đầu script |
| 3. Tìm gói gần trùng, loại mẫu, chia tập | `deduplicate.py`, `build_exclusions.py`, `make_split.py --per-group` | Đầu script |
| 4. Quét GuardDog, chọn luật | `guarddog/setup_run.sh`, `guarddog/select_threshold.py` | [guarddog-batch.md](docs/guarddog-batch.md) |
| 5. Tinh chỉnh ML, chọn ngưỡng sàng lọc | `tune_ml.py`, `select_screening_threshold.py` | Đầu script |
| 6. Đánh giá LLM, chọn prompt | `run_llm.py` | [llm-eval.md](docs/llm-eval.md) |
| 7. Pipeline kết hợp | `run_hybrid.py` | [hybrid-pipeline.md](docs/hybrid-pipeline.md) |
| 8. Bảng so sánh, hình trên test | `group_tables.py`, `plot_test_results.py` | [results/README.md](results/README.md) |
| 9. Làm rối mã, prompt injection | `run_robustness.py`, `run_injection.py` | [robustness-obfuscation.md](docs/robustness-obfuscation.md), [robustness-prompt-injection.md](docs/robustness-prompt-injection.md) |

- Không ghi đè `split_v1.csv`. Khi chạy lại bước 3, ghi ra file khác rồi so sánh. `split_v0_provisional.csv` có nội dung giống hệt và được giữ vì các run cũ tham chiếu tới nó.
- Các script đánh giá khóa tập test: phải thêm `--final`, và chỉ chạy một lần sau khi đã chốt cấu hình.

## Cấu trúc

```text
├── src/kltn/
│   ├── cli.py, scan.py     # Lệnh kltn và luồng quét một dự án
│   ├── contracts.py        # Hệ sinh thái, nhãn, trạng thái kết quả
│   ├── data/               # Đọc archive an toàn, loại trùng, chia tập
│   ├── features/           # Đặc trưng tĩnh npm/PyPI
│   ├── baselines/          # GuardDog và các mô hình học máy
│   ├── llm/                # Client Gemini, chọn file, prompt, kiểm tra câu trả lời
│   ├── hybrid/             # Quy tắc chuyển gói từ ML sang LLM
│   ├── evaluation/         # Chỉ số, kiểm định, bảng so sánh
│   ├── robustness/         # Làm rối mã, prompt injection
│   └── dependencies/       # Đọc file khai báo, tải gói, lập báo cáo
├── scripts/                # Script chạy từng bước thực nghiệm
├── configs/experiments/    # Cấu hình đã chọn của từng phương pháp
├── data/manifests/         # Danh sách gói và cách chia tập (không có mã)
├── results/                # Bảng và hình đã tổng hợp
├── docs/                   # Hướng dẫn, thiết kế và kết quả từng phần
├── demo/                   # Dự án mẫu và kịch bản demo
├── docker/                 # Image GuardDog và image kltn scan
├── azure/                  # Hạ tầng VM
└── tests/                  # Kiểm thử, chỉ dùng fixture lành tính
```

Kiến trúc và phân công module: [docs/architecture.md](docs/architecture.md). Quy ước dữ liệu: [docs/data-contracts.md](docs/data-contracts.md).

## Quy ước

- Trạng thái kết quả gồm `malicious`, `benign`, `inconclusive`, `error`, `unsupported`. Lỗi không bao giờ được đổi thành `benign`.
- Archive, đặc trưng, mô hình, prediction, log và `.env` nằm ngoài Git.
- Mỗi run lưu commit, hash cấu hình, hash danh sách mẫu, phiên bản phương pháp và kết quả từng gói.
