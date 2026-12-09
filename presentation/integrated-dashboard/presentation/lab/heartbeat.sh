#!/bin/sh
# Only this VM's successful HTTP response advances its receive counter.
seq=0
seen=0
printf '{"seen":0,"checked":0,"ok":false,"seq":0}\n' >/tmp/nids-viewer.new
mv /tmp/nids-viewer.new /tmp/nids-viewer.json
while :; do
    ok=false
    # The kit's HTTP server serves a 1 MiB fixture. Read a small prefix on each viewer.
    { printf 'GET /stream.bin HTTP/1.0\r\nHost: 10.0.30.21\r\n\r\n'; sleep 2; } |
        (ulimit -f 8; exec nc 10.0.30.21 80) >/tmp/dashboard-response 2>/dev/null &
    peer=$!
    sleep 1
    kill "$peer" 2>/dev/null
    wait "$peer" 2>/dev/null
    checked=$(date +%s)
    if head -n 1 /tmp/dashboard-response | grep -q '^HTTP/1\.[01] 200 ' &&
            [ "$(wc -c </tmp/dashboard-response)" -ge 1024 ]; then
        seq=$((seq + 1))
        seen=$checked
        ok=true
    fi
    printf '{"seen":%s,"checked":%s,"ok":%s,"seq":%s}\n' "$seen" "$checked" "$ok" "$seq" >/tmp/nids-viewer.new
    mv /tmp/nids-viewer.new /tmp/nids-viewer.json
    sleep 1
done
