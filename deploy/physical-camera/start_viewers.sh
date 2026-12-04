#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/common.sh"
mkdir -p "$STATE_DIR/build"
gcc -static -O2 -Wall -Wextra -Werror "$HERE/tcp_relay.c" -o "$STATE_DIR/build/tcp_relay"
bash "$HERE/down.sh" admin remote
python3 "$HERE/prepare_viewers.py" "$STATE_DIR/viewer-disks"
DISK_DIR="$STATE_DIR/viewer-disks" VIEWER_RELAY=1 bash "$HERE/up.sh" admin remote
