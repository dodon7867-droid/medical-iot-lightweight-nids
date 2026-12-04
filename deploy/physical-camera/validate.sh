#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/common.sh"
PYTHONPATH="$HERE" python3 -c 'from render_config import camera_address; import sys; camera_address(sys.argv[1])' "$CAMERA_IP"
"${SSH[@]}" sh -s -- "$CAMERA_IP" <<'REMOTE'
set -eu
camera=$1
[ "$(cat /sys/class/net/eth6/address)" = '52:54:00:aa:00:07' ]
fw4 check
ip route get "$camera"
if ip route | grep -q '^default '; then echo 'Unexpected default route' >&2; exit 1; fi
echo '=== Router RTSP OPTIONS ==='
probe=$(mktemp -d /tmp/rtsp-probe.XXXXXX)
trap 'rm -rf "$probe"' EXIT
printf 'OPTIONS rtsp://%s:554/ch0_0.h264 RTSP/1.0\r\nCSeq: 1\r\n\r\n' "$camera" > "$probe/request"
nc "$camera" 554 < "$probe/request" > "$probe/response" &
pid=$!
sleep 3
kill "$pid" 2>/dev/null || true
wait "$pid" 2>/dev/null || true
head -n 6 "$probe/response"
grep -q '^RTSP/1.0 ' "$probe/response"
echo 'Router-to-camera RTSP connectivity: PASS (video not tested)'
REMOTE
echo '=== Independent client serial evidence ==='
for name in admin remote; do
  log="$STATE_DIR/logs/$name.serial.log"
  if [[ -f "$log" ]]; then
    grep -a -A 7 'MEDSEC_PROBE_BEGIN' "$log" | tail -n 48 || true
  else echo "$name: 아직 실행하지 않았습니다."; fi
done
