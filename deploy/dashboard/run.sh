#!/usr/bin/env bash
# Foreground launcher: Ctrl-C closes owned workers and HITL rules; VMs stay up.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
source "$here/../physical-camera/common.sh"
PYTHON=${PYTHON:-$HOME/nids-lab/model-study/venv/bin/python}
[[ -x "$PYTHON" ]] || die 'PYTHON에 av/Pillow가 설치된 Python을 지정하세요.'
mkdir -p "$STATE_DIR/console"
binary_dir=${MEDSEC_BINARY_DIR:-$STATE_DIR/build}
exec 9>"$STATE_DIR/console/run.lock"
flock -n 9 || die '이 실험 환경의 관제 서버가 이미 실행 중입니다.'
if [[ ${MEDSEC_AUTH_MODE:-0} == 1 ]]; then
  python3 "$here/../physical-camera/ensure_viewers.py" --camera "$CAMERA_IP" --state "$STATE_DIR" --run "$RUN" --repair || echo "Viewer recovery needs attention; use the connection recovery panel." >&2
fi
for binary in nids_detector_openwrt flow_extractor_openwrt; do
  [[ -x "$binary_dir/$binary" ]] || die '선택한 모델의 네이티브 빌드를 먼저 실행하세요.'
done
bash "$here/../physical-camera/build_gro.sh"
work=$("${SSH[@]}" mktemp -d /tmp/medsec-console-XXXXXXXX)
[[ "$work" =~ ^/tmp/medsec-console-[A-Za-z0-9]+$ ]] || die '잘못된 원격 작업 경로입니다.'
"${SCP[@]}" "$binary_dir/nids_detector_openwrt" "$binary_dir/flow_extractor_openwrt" "$STATE_DIR/build/gro_ctl_openwrt" "$STATE_DIR/build/offload_ctl_openwrt" "$here/../physical-camera/gro_guard.sh" "root@127.0.0.1:$work/"
python3 "$here/command.py" "$STATE_DIR" "$work" "$CAMERA_IP"
exec "$PYTHON" -u "$here/server.py" --state "$STATE_DIR" --camera "$CAMERA_IP" --command-file "$STATE_DIR/console/live_command.json" "$@"
