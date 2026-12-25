# Image cho lenh `kltn scan` (T64). Chi chua ma nguon va cau hinh; KHONG chua du lieu,
# mo hinh hay khoa API. Mo hinh (.npz) va file can quet duoc gan vao luc chay, chi doc.
# Build tu goc repo:  docker build -f docker/scan/Dockerfile -t kltn-scan:0.1 .
FROM python:3.12-slim

# kltn scan chi can numpy (mo hinh luu dang mang so, khong pickle, khong can scikit-learn).
RUN python -m pip install --no-cache-dir "numpy>=1.26,<3" \
    && python -m pip freeze > /opt/kltn-scan-requirements.freeze.txt

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/app/src HOME=/tmp
WORKDIR /app
COPY src/ /app/src/
COPY configs/experiments/ /app/configs/experiments/

# Mo hinh duoc gan vao /app/artifacts/models (mac dinh cua --model).
WORKDIR /work
USER 65534:65534
ENTRYPOINT ["python", "-m", "kltn", "scan"]
CMD ["--help"]
