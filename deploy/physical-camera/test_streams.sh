#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/common.sh"
[[ -f "$STATE_DIR/rtsp_credentials.json" ]] || die 'configure_credentials.py를 먼저 실행하세요.'
mkdir -p "$STATE_DIR/build"
gcc -O2 -Wall -Wextra -Werror -static "$HERE/rtsp_receiver.c" -lcrypto -ldl -pthread -o "$STATE_DIR/build/rtsp_receiver"
# Only the experiment clients are shut down, never the original lab.
bash "$HERE/down.sh" admin remote
output="$STATE_DIR/results/media-$(date -u +%Y%m%dT%H%M%SZ)"
python3 "$HERE/prepare_media.py" "$output"
python3 - "$STATE_DIR" "$output" <<'PY'
import json, sys
from pathlib import Path
state, output = map(Path, sys.argv[1:])
offsets = {role: (state / f'logs/{role}.serial.log').stat().st_size for role in ('admin', 'remote')}
(output / 'offsets.json').write_text(json.dumps(offsets))
PY
DISK_DIR="$output" bash "$HERE/up.sh" admin remote
python3 "$HERE/media_test.py" "$output"
printf '%s\n' "$output" > "$STATE_DIR/latest_media_test"
