#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
source "$here/../physical-camera/common.sh"
root=$(cd "$here/../.." && pwd)
SDK_DIR=${SDK_DIR:-$HOME/medsec-lab/tools/openwrt-sdk/openwrt-sdk-25.12.6-x86-64_gcc-14.3.0_musl.Linux-x86_64}
compilers=("$SDK_DIR"/staging_dir/toolchain-*/bin/*-openwrt-linux-musl-gcc)
[[ ${#compilers[@]} == 1 && -x ${compilers[0]} ]] || die 'SDK_DIR에 OpenWrt SDK 경로를 지정하세요.'
export STAGING_DIR="$SDK_DIR/staging_dir/target-x86_64_musl"
CAPTURE_BUFFER_MIB=${CAPTURE_BUFFER_MIB:-8}
[[ "$CAPTURE_BUFFER_MIB" =~ ^[0-9]+$ ]] && (( CAPTURE_BUFFER_MIB >= 1 && CAPTURE_BUFFER_MIB <= 16 )) || die 'CAPTURE_BUFFER_MIB는 1~16입니다.'
mkdir -p "$STATE_DIR/build"
python3 "$here/make_config.py" "$root/deploy/runtime/alert_config.json" "$STATE_DIR/build/runtime_config.h" "$here/models/model_bundle.c"
gcc -O2 -Wall -Wextra -Werror -I"$here/models" -I"$STATE_DIR/build" \
  "$here/detector.c" "$here/models/model_bundle.c" -lm -o "$STATE_DIR/build/nids_detector_host"
"${compilers[0]}" -Os -Wall -Wextra -Werror -I"$here/models" -I"$STATE_DIR/build" \
  "$here/detector.c" "$here/models/model_bundle.c" -lm -o "$STATE_DIR/build/nids_detector_openwrt"
"${compilers[0]}" -Os -Wall -Wextra -DMULTI_CAPTURE_BUFFER=$((CAPTURE_BUFFER_MIB*1024*1024)) -I"$STAGING_DIR/usr/include" \
  "$root/deploy/extractor/flow_extractor.c" -L"$STAGING_DIR/usr/lib" -lpcap -lm \
  -o "$STATE_DIR/build/flow_extractor_openwrt"
echo "Built native extractor + detector: $STATE_DIR/build"
