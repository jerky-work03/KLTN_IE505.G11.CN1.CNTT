# Môi trường phân tích cô lập

`docker/guarddog/Dockerfile` dựng image GuardDog 3.2.0 dùng cho quét hàng loạt. Image chạy bằng user không có quyền root; mỗi archive được quét trong một container riêng với `--network none`, `--read-only`, `--cap-drop ALL`, giới hạn CPU/RAM/số tiến trình và tmpfs `noexec`. Worker kiểm tra SHA-256, chặn path traversal, symlink và file đặc biệt, giới hạn kích thước giải nén, và không cài, build hay thực thi package nghiên cứu.

```bash
sudo docker build -t kltn-guarddog:3.2.0 docker/guarddog
sudo docker image inspect --format '{{.Id}}' kltn-guarddog:3.2.0
```

Hướng dẫn chạy: [docs/guarddog-batch.md](../docs/guarddog-batch.md).

Image `kltn-scan` cho lệnh `kltn scan` (T64): xem [docs/docker-scan.md](../docs/docker-scan.md).

```bash
docker build -f docker/scan/Dockerfile -t kltn-scan:0.1 .
```
