#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
source "$here/common.sh"
root=$(cd "$here/../.." && pwd)
state=$STATE_DIR
export STATE_DIR CAMERA_IP
cd "$root"
mkdir -p "$state/build"
gcc -static -O2 -Wall -Wextra -Werror deploy/physical-camera/tcp_relay.c -o "$state/build/tcp_relay"
bash deploy/physical-camera/down.sh admin remote
profile="$state/viewer-disks/$CAMERA_IP"
python3 deploy/physical-camera/prepare_viewers.py "$profile"
DISK_DIR="$profile" VIEWER_RELAY=1 bash deploy/physical-camera/up.sh admin remote
