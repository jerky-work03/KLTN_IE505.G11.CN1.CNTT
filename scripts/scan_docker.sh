#!/usr/bin/env bash
# Chay `kltn scan` trong container co lap (T64). Chay tu goc repo.
#
#   scripts/scan_docker.sh <thu_muc_dau_vao> [tham so cua kltn scan...]
#
# Vi du:
#   scripts/scan_docker.sh demo/project package-lock.json --no-llm
#   scripts/scan_docker.sh demo/project requirements.txt --format json --output /out/bao-cao.json
#   OFFLINE=1 scripts/scan_docker.sh demo/archives --archive npm:ten@1.0.0=goi.zip --no-llm
#
# - Thu muc dau vao gan vao /work (chi doc); mo hinh gan vao /app/artifacts/models (chi doc);
#   bao cao ghi vao /out = $OUT_DIR (mac dinh ./scan-out). Container chay bang uid cua ban
#   (khong phai root) de ghi duoc vao $OUT_DIR.
# - Khoa API chi lay tu bien moi truong GEMINI_API_KEY cua shell, khong ghi vao image.
# - OFFLINE=1: tat mang (--network none), dung khi chi quet archive co san voi --no-llm,
#   vi du goi doc trong demo T66.
set -euo pipefail

IMAGE="${IMAGE:-kltn-scan:0.1}"
MODEL_DIR="${MODEL_DIR:-$PWD/artifacts/models}"
OUT_DIR="${OUT_DIR:-$PWD/scan-out}"

if [[ $# -lt 1 || ! -d "$1" ]]; then
  echo "Dung: $0 <thu_muc_dau_vao> [tham so kltn scan]" >&2
  exit 2
fi
INPUT_DIR="$(cd "$1" && pwd)"
shift
if [[ ! -f "$MODEL_DIR/random_forest.npz" ]]; then
  echo "Chua co $MODEL_DIR/random_forest.npz: chay scripts/export_model.py truoc." >&2
  exit 2
fi
mkdir -p "$OUT_DIR"

NETWORK=()
ENV_ARGS=()
if [[ "${OFFLINE:-0}" == "1" ]]; then
  NETWORK=(--network none)
elif [[ -n "${GEMINI_API_KEY:-}" ]]; then
  ENV_ARGS=(-e GEMINI_API_KEY)  # chuyen gia tri tu shell, khong in ra
fi

exec docker run --rm \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --cap-drop ALL --security-opt no-new-privileges \
  --pids-limit 128 --memory 2g --cpus 1 \
  --user "$(id -u):$(id -g)" \
  "${NETWORK[@]}" "${ENV_ARGS[@]}" \
  -v "$MODEL_DIR:/app/artifacts/models:ro" \
  -v "$INPUT_DIR:/work:ro" \
  -v "$OUT_DIR:/out" \
  "$IMAGE" "$@"
