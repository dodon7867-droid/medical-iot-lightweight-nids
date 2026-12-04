#!/usr/bin/env bash
# This profile owns its own disks, network, keys and management ports.
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
LAB_DIR=${LAB_DIR:-$HOME/nids-lab/lab-v1}
STATE_DIR=${STATE_DIR:-$HOME/nids-lab/physical-camera}
RUN=${RUN:-/tmp/nidslab-physical-camera}
if [[ -z ${CAMERA_IP:-} && -f "$STATE_DIR/camera_ip" ]]; then
  IFS= read -r CAMERA_IP < "$STATE_DIR/camera_ip" || true
fi
CAMERA_IP=${CAMERA_IP:-192.168.219.184}
MGMT_SSH=${MGMT_SSH:-2223}
MGMT_HTTP=${MGMT_HTTP:-8081}
MC=230.0.0.2
die() { echo "오류: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null || die "$1 명령이 필요합니다."; }
[[ "$(readlink -m -- "$RUN")" != /tmp/nidslab && "$(readlink -m -- "$STATE_DIR")" != "$(readlink -m -- "$LAB_DIR")" ]] || die '기존 실습망 경로를 사용할 수 없습니다.'
for port in "$MGMT_SSH" "$MGMT_HTTP"; do
  [[ "$port" =~ ^[0-9]+$ ]] && (( port > 1024 && port < 65536 )) || die '잘못된 관리 포트입니다.'
  [[ "$port" != 2222 && "$port" != 8080 ]] || die '기존 실습망 관리 포트는 사용할 수 없습니다.'
done
[[ "$MGMT_SSH" != "$MGMT_HTTP" ]] || die '관리 포트가 중복됩니다.'
SSH=(ssh -i "$STATE_DIR/id_ed25519" -o IdentitiesOnly=yes -o BatchMode=yes
  -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$STATE_DIR/known_hosts"
  -o ConnectTimeout=4 -p "$MGMT_SSH" root@127.0.0.1)
SCP=(scp -O -i "$STATE_DIR/id_ed25519" -o IdentitiesOnly=yes -o BatchMode=yes
  -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$STATE_DIR/known_hosts"
  -o ConnectTimeout=4 -P "$MGMT_SSH")
alive() {
  local name=$1 pid args
  pid=$(cat "$RUN/$name.pid" 2>/dev/null) || return 1
  [[ "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null || return 1
  args=$(tr '\0' ' ' < "/proc/$pid/cmdline")
  [[ "$args" == *"medsec-physical-$name "* && "$args" == *"$RUN/$name.pid"* ]]
}
