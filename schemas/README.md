# Schema dữ liệu

Dự án không dùng file JSON Schema riêng. Hợp đồng dữ liệu nằm ở:

- [`src/kltn/contracts.py`](../src/kltn/contracts.py): hệ sinh thái, nhãn, trạng thái kết quả.
- [`src/kltn/features/schema.py`](../src/kltn/features/schema.py): tên đặc trưng và phiên bản schema.
- [docs/data-contracts.md](../docs/data-contracts.md): các trường bắt buộc của manifest và prediction.
