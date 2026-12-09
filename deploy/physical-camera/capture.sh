#!/usr/bin/env bash
# Finite capture; raw Flow records stay outside the Git repository.
set -euo pipefail
source "$(dirname "$0")/common.sh"
bash "$HERE/configure_gro.sh" --apply eth0 eth1
seconds=${1:-60}
[[ "$seconds" =~ ^[0-9]+$ ]] && (( seconds >= 5 && seconds <= 300 )) || die '수집 시간은 5~300초입니다.'
SDK_DIR=${SDK_DIR:-$HOME/medsec-lab/tools/openwrt-sdk/openwrt-sdk-25.12.6-x86-64_gcc-14.3.0_musl.Linux-x86_64}
compilers=("$SDK_DIR"/staging_dir/toolchain-*/bin/*-openwrt-linux-musl-gcc)
[[ ${#compilers[@]} == 1 && -x ${compilers[0]} ]] || die 'SDK_DIR을 OpenWrt SDK 경로로 지정하세요.'
export STAGING_DIR="$SDK_DIR/staging_dir/target-x86_64_musl"
root=$(cd "$HERE/../.." && pwd)
mkdir -p "$STATE_DIR/build"
"${compilers[0]}" -Os -Wall -Wextra -I"$STAGING_DIR/usr/include" \
  "$root/deploy/extractor/flow_extractor.c" -L"$STAGING_DIR/usr/lib" -lpcap -lm \
  -o "$STATE_DIR/build/flow_extractor_openwrt"
"${SCP[@]}" "$STATE_DIR/build/flow_extractor_openwrt" root@127.0.0.1:/tmp/medsec-physical-flow
remote=$("${SSH[@]}" mktemp -d /tmp/physical-flow.XXXXXX)
[[ "$remote" =~ ^/tmp/physical-flow\.[A-Za-z0-9]+$ ]] || die '잘못된 수집 경로 응답입니다.'
output="$STATE_DIR/results/$(date -u +%Y%m%dT%H%M%SZ)-$(basename "$remote")"
mkdir -p "$output"
printf 'Collecting %s seconds on eth0/eth1; output: %s\n' "$seconds" "$output"
"${SSH[@]}" sh -s -- "$seconds" "$remote" <<'REMOTE'
set -eu
seconds=$1
work=$2
chmod +x /tmp/medsec-physical-flow
/tmp/medsec-physical-flow --live-multi eth0 eth1 > "$work/flows.csv" 2> "$work/flows.log" &
pid=$!
trap 'kill -INT "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true' EXIT HUP INT TERM
sleep "$seconds"
kill -INT "$pid"
wait "$pid"
trap - EXIT HUP INT TERM
REMOTE
"${SCP[@]}" "root@127.0.0.1:$remote/flows.csv" "root@127.0.0.1:$remote/flows.log" "$output/"
python3 "$HERE/summarize.py" "$output/flows.csv" "$CAMERA_IP" > "$output/summary.json"
cat "$output/summary.json"
cat "$output/flows.log"
echo "$output" > "$STATE_DIR/latest_capture"
