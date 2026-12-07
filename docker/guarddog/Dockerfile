FROM python:3.12-slim
RUN python -m pip install --no-cache-dir guarddog==3.2.0 \
    && python -m pip freeze > /opt/guarddog-requirements.freeze.txt
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 HOME=/tmp \
    AWS_EC2_METADATA_DISABLED=true
WORKDIR /work
USER 65534:65534
