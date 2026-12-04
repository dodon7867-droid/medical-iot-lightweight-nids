#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
source "$root/deploy/physical-camera/common.sh"
export MEDSEC_MODEL_DIR="$here/models"
export MEDSEC_ALERT_CONFIG="$root/configs/alert_config.json"
export MEDSEC_BINARY_DIR="$STATE_DIR/team-main-build"
export MEDSEC_AUTH_MODE=1
[[ -x "$MEDSEC_BINARY_DIR/detector" ]] || die '먼저 validate_headers.sh에 7열 float32 개인 입력을 지정해 빌드하세요.'
cp "$MEDSEC_BINARY_DIR/detector" "$MEDSEC_BINARY_DIR/nids_detector_openwrt"
cp "$STATE_DIR/build/flow_extractor_openwrt" "$MEDSEC_BINARY_DIR/flow_extractor_openwrt"
exec bash "$root/deploy/dashboard/run.sh" "$@"
