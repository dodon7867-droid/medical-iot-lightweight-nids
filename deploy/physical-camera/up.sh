#!/usr/bin/env bash
set -euo pipefail
export TZ=UTC
source "$(dirname "$0")/common.sh"
dry=0
if [[ ${1:-} == --dry-run ]]; then dry=1; shift; fi
names=("$@"); ((${#names[@]})) || names=(router admin remote)
for name in "${names[@]}"; do
  case "$name" in router|admin|remote) ;; *) die "알 수 없는 VM: $name";; esac
done
for tool in qemu-system-x86_64 qemu-img python3 debugfs ssh-keygen; do need "$tool"; done
if (( !dry )); then
  umask 077
  mkdir -p "$RUN" "$STATE_DIR/disks" "$STATE_DIR/logs"
  [[ -O "$RUN" && -O "$STATE_DIR" ]] || die '실험 폴더 소유자가 다릅니다.'
  if [[ ! -f "$STATE_DIR/id_ed25519" ]]; then
    ssh-keygen -q -t ed25519 -N '' -C medsec-physical-camera -f "$STATE_DIR/id_ed25519"
  fi
fi
accel=(-accel tcg)
[[ ! -w /dev/kvm ]] || accel=(-enable-kvm)
for name in "${names[@]}"; do
  if alive "$name"; then echo "$name: 이미 실행 중"; continue; fi
  mem=192; source_disk="$LAB_DIR/$name.qcow2"
  net=()
  if [[ "$name" == router ]]; then
    mem=128; source_disk="$LAB_DIR/openwrt.img"
    zones=(admin wan cctv clinic monitor)
    for i in "${!zones[@]}"; do
      zone=${zones[$i]}; port=$((10001+i)); mac=$(printf '52:54:00:aa:00:%02d' "$((i+1))")
      net+=(-netdev "socket,id=$zone,mcast=$MC:$port,localaddr=127.0.0.1" -device "e1000,netdev=$zone,mac=$mac")
    done
    net+=(-netdev "user,id=mgmt,restrict=on,ipv6=off,hostfwd=tcp:127.0.0.1:$MGMT_HTTP-:80,hostfwd=tcp:127.0.0.1:$MGMT_SSH-:22"
      -device e1000,netdev=mgmt,mac=52:54:00:aa:00:06
      -netdev user,id=physcam,net=10.0.60.0/24,ipv6=off
      -device e1000,netdev=physcam,mac=52:54:00:aa:00:07)
  else
    port=10001; mac=52:54:00:00:40:10
    [[ "$name" != remote ]] || { port=10002; mac=52:54:00:00:71:50; }
    net+=(-netdev "socket,id=n0,mcast=$MC:$port,localaddr=127.0.0.1" -device "e1000,netdev=n0,mac=$mac")
    if [[ ${VIEWER_RELAY:-0} == 1 ]]; then
      viewer_port=18554; viewer_network=70
      [[ "$name" != remote ]] || { viewer_port=18555; viewer_network=80; }
      net+=(-netdev "user,id=view,net=10.0.$viewer_network.0/24,restrict=on,ipv6=off,hostfwd=tcp:127.0.0.1:$viewer_port-10.0.$viewer_network.15:8554"
        -device "e1000,netdev=view,mac=52:54:00:fe:$viewer_network:15")
    fi
  fi
  [[ -f "$source_disk" ]] || die "키트 디스크가 없습니다: $source_disk"
  disk="${DISK_DIR:-$STATE_DIR/disks}/$name.raw"
  [[ -z ${DISK_DIR:-} || -f "$disk" ]] || die 'DISK_DIR에는 미리 준비한 실험 디스크가 있어야 합니다.'
  if (( !dry )) && [[ ! -f "$disk" ]]; then
    payload="$STATE_DIR/id_ed25519.pub"
    if [[ "$name" != router ]]; then
      payload="$STATE_DIR/$name.start"
      python3 "$HERE/client_start.py" "$name" "$CAMERA_IP" > "$payload"
    fi
    python3 "$HERE/prepare_disk.py" "$name" "$source_disk" "$disk" "$payload"
  fi
  cmd=(qemu-system-x86_64 -name "medsec-physical-$name" "${accel[@]}" -m "$mem" -smp 1
    -display none -daemonize -pidfile "$RUN/$name.pid"
    -chardev "socket,id=serial,path=$RUN/$name.sock,server=on,wait=off,logfile=$STATE_DIR/logs/$name.serial.log,logappend=on"
    -serial chardev:serial -monitor "unix:$RUN/$name.mon,server=on,wait=off"
    -drive "file=$disk,format=raw" "${net[@]}")
  if (( dry )); then printf '%q ' "${cmd[@]}"; printf '\n'; else
    "${cmd[@]}"
    echo "$name: 시작 (실험 전용 디스크; SSH $MGMT_SSH / HTTP $MGMT_HTTP)"
  fi
done
