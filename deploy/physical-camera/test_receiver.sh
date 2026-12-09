#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/common.sh"
mkdir -p "$STATE_DIR/build"
gcc -O2 -Wall -Wextra -Werror -static "$HERE/rtsp_receiver.c" -lcrypto -ldl -pthread -o "$STATE_DIR/build/rtsp_receiver"
RECEIVER_BINARY="$STATE_DIR/build/rtsp_receiver" python3 "$HERE/test_receiver.py"
