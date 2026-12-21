# Bộ chọn file cho prompt LLM

`src/kltn/llm/selector.py` quyết định file nào của một gói được đưa vào prompt và cắt bớt thế nào. Cả ba chiến lược prompt (zero-shot, few-shot, có bằng chứng tĩnh) dùng **cùng một selector và cùng giới hạn token**, để khác biệt giữa chúng chỉ nằm ở nội dung prompt.

Selector chỉ đọc `ArchiveContent` đã được `kltn.data.archive` đọc trong bộ nhớ: không chạy mã, không dùng nhãn, cảnh báo nguồn, kết quả detector hay tên file archive.

## Thứ tự ưu tiên

| Bậc | File | Ghi chú |
| --- | --- | --- |
| 0 | Manifest ở thư mục gốc | npm: `package.json`; PyPI: `setup.py`, `setup.cfg`, `pyproject.toml` |
| 1 | Điểm vào | npm: file được script `preinstall`/`install`/`postinstall`, `main` và `bin` trỏ tới; PyPI: `__init__.py` cấp trên cùng |
| 2 | Mã còn lại | Theo độ sâu thư mục rồi theo đường dẫn, nên kết quả không phụ thuộc thứ tự thành viên trong archive |
| 3 | Mã trong `test`, `docs`, `example`, `node_modules`, `vendor` | Vẫn được đưa vào nếu còn chỗ, vì mã độc có thể giấu ở đó |

Loại hẳn (có ghi lý do): lockfile, file không phải mã, file nhị phân hoặc quá lớn không đọc được, file rỗng.

## Giới hạn và ghi nhận

- Mặc định (giữ nguyên sau pilot #41): 12.000 token cho cả gói, 4.000 token mỗi file, mỗi dòng tối đa 2.000 ký tự.
- Ước lượng token: 1 token cho 3 byte UTF-8, thiên về đếm dư. Khi đã chọn model, truyền tokenizer thật qua `count_tokens`.
- File quá dài giữ phần đầu và phần cuối, có dòng ghi số ký tự bị bỏ. Dòng quá dài bị cắt kèm số ký tự thừa.
- `Selection` ghi file đã chọn, file bị bỏ kèm lý do (`budget`, `lockfile`, `not_code`, `binary_or_unread`, `empty`), tỉ lệ byte được đưa vào (`coverage`), cờ archive bị cắt hoặc lỗi, và `digest` (hash nội dung model sẽ thấy) dùng làm khóa cache và ghi log.

Mã độc nằm ở file bị bỏ hoặc phần bị cắt sẽ không được LLM thấy; đây là rủi ro đã nêu ở bảng rủi ro của kế hoạch nên `coverage` và danh sách bị bỏ phải được báo cáo cùng kết quả.
