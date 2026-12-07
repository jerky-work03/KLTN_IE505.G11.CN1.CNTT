#!/usr/bin/env bash
# Prepare, pilot and start a resumable GuardDog batch run on the analysis VM.
#
# Usage (from the repository root on the VM):
#   KLTN_COLLECTION_DIR=~/kltn-runs/<collection-run> \
#   KLTN_PYPI_FETCH_DIR=~/kltn-runs/<pypi-fetch-run> \
#   KLTN_SOURCE_SNAPSHOT=<datadog-commit> KLTN_OPERATOR=<name> \
#   bash scripts/guarddog/setup_run.sh <run-id> [<runs-root>] [<previous-service-to-disable>]
#
# The image must already exist: sudo docker build -t kltn-guarddog:3.2.0 docker/guarddog
# Nothing here installs, builds or executes a research package.
set -euo pipefail
RUN_ID=${1:?run id required, e.g. guarddog-batch-6000-20261207}
RUNS_ROOT=${2:-$HOME/kltn-runs}
PREVIOUS_SERVICE=${3:-}
REPO=$(git rev-parse --show-toplevel)
RUN_DIR="$RUNS_ROOT/$RUN_ID"
SERVICE="kltn-guarddog-$RUN_ID.service"

[ -e "$RUN_DIR" ] && { echo "$RUN_DIR already exists; not overwriting"; exit 1; }
: "${KLTN_COLLECTION_DIR:?set KLTN_COLLECTION_DIR}"
export KLTN_GD_RUN_DIR="$RUN_DIR"
export KLTN_PROJECT_COMMIT=${KLTN_PROJECT_COMMIT:-$(git -C "$REPO" rev-parse HEAD)}
git -C "$REPO" diff --quiet || echo "WARNING: repository has uncommitted changes"

echo "== Create $RUN_DIR"
mkdir -p "$RUN_DIR/bootstrap" "$RUN_DIR/logs"
chmod 700 "$RUN_DIR"
cp "$REPO"/scripts/guarddog/{batch_driver.py,scan_worker.py,scanner_fingerprint.py} \
   "$REPO"/docker/guarddog/Dockerfile "$RUN_DIR/bootstrap/"

echo "== Record scanner fingerprint"
IMAGE=${KLTN_GD_IMAGE:-$(sudo docker image inspect --format '{{.Id}}' kltn-guarddog:3.2.0)}
export KLTN_GD_IMAGE="$IMAGE"
sudo docker run --rm --network none --read-only --tmpfs /tmp:rw,noexec,nosuid,size=16m \
  --mount "type=bind,src=$RUN_DIR/bootstrap/scanner_fingerprint.py,dst=/opt/fp.py,readonly" \
  "$IMAGE" python /opt/fp.py > "$RUN_DIR/scanner_fingerprint.json"

echo "== Freeze job list"
cd "$RUN_DIR"
python3 bootstrap/batch_driver.py prepare
python3 -c "import json,collections; j=json.load(open('jobs.json')); print(len(j), dict(collections.Counter((x['group'], x['ecosystem']) for x in j)))"

echo "== Pilot (first job of each group/ecosystem)"
python3 bootstrap/batch_driver.py pilot

echo "== Install and start $SERVICE"
if [ -n "$PREVIOUS_SERVICE" ]; then sudo systemctl disable --now "$PREVIOUS_SERVICE" || true; fi
sed -e "s#@RUN_DIR@#$RUN_DIR#g" -e "s#@RUN_USER@#$(id -un)#g" -e "s#@RUN_ID@#$RUN_ID#g" \
  "$REPO/scripts/guarddog/kltn-guarddog.service.template" > "bootstrap/$SERVICE"
sudo cp "bootstrap/$SERVICE" "/etc/systemd/system/$SERVICE"
sudo systemctl daemon-reload
sudo systemctl enable --now --no-block "$SERVICE"
sleep 20; tail -5 logs/queue.log || true
echo "Started. Status: KLTN_GD_RUN_DIR=$RUN_DIR python3 $RUN_DIR/bootstrap/batch_driver.py status"
