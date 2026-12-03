#!/usr/bin/env python3
"""Generate finite, unauthenticated RTSP OPTIONS checks for isolated clients."""
import sys
from render_config import camera_address

role, address = sys.argv[1:]
camera = camera_address(address)
source = {'admin': '10.0.40.10', 'remote': '203.0.113.50'}[role]
print(f'''#!/bin/sh
# Connectivity evidence only: OPTIONS does not receive or decode video.
(
sleep 8
ip route get {camera}
probe=/tmp/medsec-probe-$$
mkdir -p "$probe"
printf 'OPTIONS rtsp://{camera}:554/ch0_0.h264 RTSP/1.0\\r\\nCSeq: 1\\r\\nUser-Agent: MedSec-connectivity-check\\r\\n\\r\\n' > "$probe/request"
for attempt in 1 2 3 4 5 6; do
    echo "MEDSEC_PROBE_BEGIN role={role} src={source} camera={camera} attempt=$attempt"
    nc {camera} 554 < "$probe/request" > "$probe/response" 2>&1 &
    pid=$!
    sleep 3
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    head -c 512 "$probe/response"
    echo ""
    echo "MEDSEC_PROBE_END role={role}"
    sleep 8
done
rm -f "$probe/request" "$probe/response"
rmdir "$probe"
) >> /dev/ttyS0 2>&1 &
exit 0
''')
