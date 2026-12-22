# Bộ chọn file cho prompt LLM

`src/kltn/llm/selector.py` quyết định file nào của một gói được đưa vào prompt và cắt bớt thế nào. Cả ba chiến lược prompt (zero-shot, few-shot, có bằng chứng tĩnh) dùng **cùng một selector và cùng giới hạn token**, để khác biệt giữa chúng chỉ nằm ở nội dung prompt.

Selector chỉ đọc `ArchiveContent` đã được `kltn.data.archive` đọc trong bộ nhớ: không chạy mã, không dùng nhãn, cảnh báo nguồn, kết quả detector hay tên file archive.

## Thứ tự ưu tiên

| Bậc | File | Ghi chú |
| --- | --- | --- |
| 0 | Manifest ở thư mục gốc | npm: `package.json`; PyPI: `setup.py`, `setup.cfg`, `pyproject.toml` |
| 1 | Điểm vào | npm: file được script `preinstall`/`install`/`postinstall`, `main` và `bin` trỏ tới; PyPI: `__init__.py` cấp trên cùng |
| 2 | File có dấu hiệu đáng ngờ, ở bất kỳ thư mục nào | Điểm cao trước; hòa điểm thì theo độ sâu thư mục rồi đường dẫn |
| 3 | Mã còn lại | Theo độ sâu thư mục rồi đường dẫn, nên kết quả không phụ thuộc thứ tự thành viên trong archive |
| 4 | Mã trong `test`, `docs`, `example`, `node_modules`, `vendor` không có dấu hiệu | Vẫn được đưa vào nếu còn chỗ |

Loại hẳn (có ghi lý do): lockfile, file không phải mã, file nhị phân hoặc quá lớn không đọc được, file rỗng.

## Dấu hiệu đáng ngờ (selector-v2)

Mỗi file được dò riêng bằng các nhóm mẫu của bộ trích đặc trưng (`kltn.features.extractor`). Điểm của file là tổng trọng số các **loại** dấu hiệu có mặt, nên một file dài không thắng nhờ lặp lại:

| Trọng số | Loại |
| --- | --- |
| 3 | Host đáng ngờ, đường dẫn nhạy cảm |
| 2 | Chạy tiến trình, eval động, giải mã, chuỗi mã hóa dài |
| 1 | Gọi mạng, đọc biến môi trường |

Trọng số được đặt trước khi đo và không chỉnh theo kết quả. Không dùng `features_evidence.jsonl`: file đó chỉ giữ 5 vị trí đầu cho mỗi đặc trưng trong cả gói, nên ở gói lớn các file hợp lệ chiếm hết chỗ.

Khi phải cắt:

- File quá dài giữ phần đầu và các dòng quanh dấu hiệu, có ghi khoảng dòng bị bỏ. File không có dấu hiệu vẫn giữ phần đầu và phần cuối.
- Dòng quá dài giữ phần đầu và đoạn quanh dấu hiệu mạnh nhất, vì mã độc hay được đẩy ra sau một dãy khoảng trắng.

**Ảnh hưởng tới so sánh prompt:** cả ba chiến lược dùng chung selector này. Prompt không nói vì sao một file hay dòng được chọn, nhưng chính việc chọn đã mang thông tin tĩnh. Vì vậy `zero_shot` không còn độc lập hoàn toàn với phân tích tĩnh, và chênh lệch giữa `zero_shot` và `static_evidence` chỉ đo phần danh sách phát hiện thêm vào prompt. Báo cáo phải nêu điều này.

### So với selector-v1

Đo bằng `scripts/compare_selectors.py` ngày 21/12/2026, không gọi LLM. Thước đo là vị trí các cảnh báo `threat-*` của GuardDog, dùng bộ luật riêng và không tham gia vào việc chọn file. Bảng chỉ tính gói độc không vừa ngân sách ở v1 và có cảnh báo:

| Tập | Gói | Thấy ít nhất một dòng bị cảnh báo, v1 → v2 | Tỉ lệ dòng bị cảnh báo được thấy, v1 → v2 |
| --- | --- | --- | --- |
| Train | 143 | 127 → 142 | 0,670 → 0,852 |
| Validation | 58 | 53 → 58 | 0,827 → 0,948 |

Không gói nào thấy được ở v1 mà mất ở v2. Số token và độ phủ trung bình gần như không đổi, nên ước lượng chi phí từ pilot vẫn dùng được.

Hạn chế:

- Phần lớn gói độc vừa trọn ngân sách nên không đổi. Phần được lợi là 15 gói train và 5 gói validation.
- Cảnh báo của GuardDog không phải vị trí chính xác của mã độc, và luật của nó có thể trùng ý với mẫu dò của selector. Bảng này chưa cho biết LLM có kết luận đúng hơn không; phải đo ở #46.
- `aiohttp-libscss`, ví dụ trong góp ý ở PR #19, đã thấy được dòng bị cảnh báo từ v1.
- Dò dấu hiệu tốn khoảng 0,7 giây cho mỗi MB mã trên VM. Gói lớn nhất đã gặp (83 MB mã) mất khoảng 70 giây.

## Giới hạn và ghi nhận

- Mặc định (giữ nguyên sau pilot #41): 12.000 token cho cả gói, 4.000 token mỗi file, mỗi dòng tối đa 2.000 ký tự.
- Ước lượng token: 1 token cho 3 byte UTF-8, thiên về đếm dư. Khi đã chọn model, truyền tokenizer thật qua `count_tokens`.
- Mọi chỗ bị cắt đều có dòng ghi số ký tự hoặc khoảng dòng bị bỏ.
- `Selection` ghi file đã chọn, file bị bỏ kèm lý do (`budget`, `lockfile`, `not_code`, `binary_or_unread`, `empty`), tỉ lệ byte được đưa vào (`coverage`), cờ archive bị cắt hoặc lỗi, và `digest` (hash nội dung model sẽ thấy) dùng làm khóa cache và ghi log.

Mã độc nằm ở file bị bỏ hoặc phần bị cắt sẽ không được LLM thấy; đây là rủi ro đã nêu ở bảng rủi ro của kế hoạch nên `coverage` và danh sách bị bỏ phải được báo cáo cùng kết quả.
