# Kịch bản demo `kltn scan` (T66)

**Mục tiêu:** cho thấy công cụ tìm ra một gói độc thật trong một dự án npm, giải thích lý do và chặn được bằng mã thoát, mà không cài hay chạy gói nào.

**Thời lượng:** khoảng 4 phút. Máy chỉ cần khoảng 11 giây để quét cả ba lượt, phần còn lại là nói.

## Dự án mẫu

`demo/project/` là một dự án npm giả định có bốn dependency:

| Gói | Vai trò trong demo | Điểm ML |
| --- | --- | --- |
| `advanced-korean-search@1.0.1` | Gói độc thật, lấy từ dataset Datadog (`malicious_intent`, phát hiện 13/08/2025) | 0,978 |
| `sax@1.4.2` | Gói lành nhưng ML nghi nhầm, LLM gỡ nghi ngờ | 0,116 |
| `is-safe-filename@0.1.1` | Gói lành, dừng ở bước ML | 0,006 |
| `node-version@4.0.2` | Gói lành, dừng ở bước ML | 0,004 |

Ngưỡng ML là 0,094. Cả bốn gói thuộc tập validation, không dùng gói nào của tập test. Chúng được chọn để minh họa từng nhánh của pipeline, nên **không dùng demo này làm số liệu đánh giá**.

## An toàn

- **Không chạy `npm install` hoặc `npm ci` trong `demo/project/`.** npm đã gỡ bản 1.0.1 và thay bằng gói giữ chỗ, nên lệnh cài sẽ lỗi. File `.npmrc` có thêm `ignore-scripts=true` để dự phòng.
- Archive gói độc chỉ nằm trên VM, không đưa lên Git và không chép về máy thật.
- `kltn scan` chỉ đọc archive trong bộ nhớ, không cài và không chạy gói.

## Chuẩn bị trước buổi demo

1. Bật VM trước ít nhất 30 phút. VM từng không bật được do vùng hết máy, khi đó dùng bản lưu.
2. Trên VM cần có Python 3.11 trở lên với `numpy`, repo này và `artifacts/models/random_forest.npz` (cách tạo ở `docs/cli-scan.md`).
3. Đặt key mà không để lại trong lịch sử lệnh:

   ```bash
   read -rs GEMINI_API_KEY && export GEMINI_API_KEY
   ```

4. Chạy thử một lần. Script tự kiểm tra SHA-256 của archive và mã thoát của từng bước.

```bash
PYTHON=.venv/bin/python bash demo/run_demo.sh <đường-dẫn>/2025-08-13-advanced-korean-search-v1.0.1.zip
```

Script dừng ở đầu mỗi bước, bấm Enter để đi tiếp.

## Các bước và lời dẫn

| Bước | Trên màn hình | Ý cần nói |
| --- | --- | --- |
| 1. Dự án | `package.json` với bốn dependency | Nhìn tên gói thì không biết gói nào độc. Tên `advanced-korean-search` trông như một thư viện tìm kiếm bình thường. |
| 2. Chỉ dùng registry, mã thoát 2 | Gói độc báo `not_on_registry` | npm đã gỡ gói này. Công cụ không kiểm tra được thì báo lỗi, không coi là an toàn. |
| 3. Thêm archive đã lưu, chỉ chạy ML, mã thoát 2 | Gói độc 0,978 và `sax` 0,116 đều là `INCONCLUSIVE` | ML nhanh và không tốn phí, lọc được hai gói lành. Hai gói vượt ngưỡng chỉ là nghi ngờ, chưa phải kết luận. Dòng `! local_archive_not_verified` báo rằng lockfile không có mã băm để đối chiếu archive này. |
| 4. Pipeline đầy đủ, mã thoát 1 | Gói độc `MALICIOUS` kèm file và dòng, `sax` thành `BENIGN` | LLM chỉ đọc 2 trong 4 gói. Nó chỉ vào `index.js`: gửi địa chỉ IP công khai của máy cài đặt ra ngoài. Câu chữ và số dòng có thể khác giữa các lần chạy (đã gặp dòng 4, 52 và 54), nên đọc theo màn hình. Chi phí khoảng 0,002 USD. Mã thoát 1 giúp CI chặn bản build. |

**Câu kết:** ML lọc nhanh, LLM giải thích phần còn nghi ngờ, còn gói không kiểm tra được thì không bao giờ được coi là an toàn.

## Khi có sự cố

| Sự cố | Cách xử lý |
| --- | --- |
| VM không bật được, mất mạng hoặc hết quota Gemini | Mở `demo/saved/scan.txt` (hoặc chạy `bash demo/run_demo.sh --saved`) để chiếu kết quả đã lưu, và **nói rõ đây là kết quả lưu từ trước** |
| Bước 4 ra mã thoát 2 | LLM lỗi hoặc không chắc nên công cụ trả `inconclusive`. Nói đây là hành vi đúng, rồi chuyển sang bản lưu |
| Registry chậm | Chờ hoặc chuyển sang bản lưu |

Bản lưu `demo/saved/scan.txt` là lần chạy thật trên VM ngày 29/12/2026, sau khi công cụ đối chiếu mã băm của archive cục bộ (PR #48). URL nhận dữ liệu của gói độc đã được làm mất hiệu lực (`hxxps`, bỏ mã định danh).

## Câu hỏi có thể gặp

- **Có phải chọn gói dễ không?** Có chủ ý chọn gói minh họa rõ. Bước sàng lọc ML bỏ sót 12/607 gói độc trên validation và 51/627 trên test; hiệu quả thật nằm ở chương thực nghiệm.
- **LLM có luôn trả lời giống nhau không?** `temperature = 0` nhưng câu trả lời vẫn có thể khác: ba lần chạy thử cùng kết luận `malicious` nhưng chỉ ra dòng khác nhau. Vì vậy có bản lưu.
- **Mã nguồn có bị gửi ra ngoài không?** Có, một phần mã của gói vượt ngưỡng được gửi tới Gemini. Dùng `--no-llm` cho gói nội bộ.
