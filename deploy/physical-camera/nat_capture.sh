#!/usr/bin/env bash
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
source "$root/deploy/physical-camera/common.sh"
bash "$HERE/configure_gro.sh" --apply eth0 eth1
work=$("${SSH[@]}" mktemp -d /tmp/medsec-nat-audit.XXXXXXXX)
[[ "$work" =~ ^/tmp/medsec-nat-audit\.[A-Za-z0-9]+$ ]] || die 'Bad audit workspace'
output="$STATE_DIR/results/nat-audit-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$output"
sdk=${SDK_DIR:-$HOME/medsec-lab/tools/openwrt-sdk/openwrt-sdk-25.12.6-x86-64_gcc-14.3.0_musl.Linux-x86_64}
export STAGING_DIR="$sdk/staging_dir/target-x86_64_musl"
cc=("$sdk"/staging_dir/toolchain-*/bin/*-openwrt-linux-musl-gcc)
"${cc[0]}" -Os -Wall -Wextra -Werror -DMULTI_CAPTURE_BUFFER=3145728 -I"$STAGING_DIR/usr/include" \
 "$root/deploy/extractor/flow_extractor.c" -L"$STAGING_DIR/usr/lib" -lpcap -lm -o "$STATE_DIR/build/flow_extractor_audit"
"${SCP[@]}" "$STATE_DIR/build/flow_extractor_audit" "root@127.0.0.1:$work/"
"${SSH[@]}" sh -s -- "$work" "$CAMERA_IP" <<'REMOTE'
set -eu
umask 077
work=$1; camera=$2
cd "$work"
chmod +x "$work/flow_extractor_audit"
cleanup() {
 for name in extractor admin remote; do
  pid=$(cat "$work/$name.pid" 2>/dev/null) || continue
  case "$pid" in ''|*[!0-9]*) continue;; esac
  if [ "$name" = extractor ]; then
   [ "$(readlink /proc/$pid/exe)" = "$work/flow_extractor_audit" ] || continue
  else
   args=$(tr '\000' ' ' < /proc/$pid/cmdline 2>/dev/null) || continue
   case "$args" in *"$work/$name.pcap"*) ;; *) continue;; esac
  fi
  kill -INT "$pid" 2>/dev/null || true
 done
}
trap cleanup EXIT HUP INT TERM
tcpdump -p -i eth0 -nn -s 256 -B 512 -U -w "$work/admin.pcap" "ip and tcp and host $camera" 2> admin.log &
echo $! > admin.pid
tcpdump -p -i eth1 -nn -s 256 -B 512 -U -w "$work/remote.pcap" "ip and tcp and host $camera" 2> remote.log &
echo $! > remote.pid
"$work/flow_extractor_audit" --live-nat "$camera" eth0 eth1 --audit-pcap "$work/extractor.pcap" > flows.csv 2> extractor.log &
echo $! > extractor.pid
ready=0
for i in 1 2 3 4 5 6 7 8 9 10; do
 if grep -q 'listening on' admin.log && grep -q 'listening on' remote.log && grep -q 'Multi-interface batch capture' extractor.log; then ready=1;break;fi
 sleep 1
done
[ "$ready" = 1 ] || { cat admin.log remote.log extractor.log >&2;exit 1; }
echo "NAT_AUDIT_READY $work"
sleep 40
pid=$(cat "$work/extractor.pid")
kill -INT "$pid"
bad=0
wait "$pid" || bad=1
# Let the independent captures retire their last kernel block before stopping.
sleep 2
for name in admin remote; do
 pid=$(cat "$work/$name.pid")
 kill -INT "$pid" 2>/dev/null || true
 wait "$pid" || bad=1
done
cat extractor.log
trap - EXIT HUP INT TERM
exit "$bad"
REMOTE
for name in admin.pcap remote.pcap extractor.pcap flows.csv admin.log remote.log extractor.log; do
 "${SCP[@]}" "root@127.0.0.1:$work/$name" "$output/$name"
done
chmod 600 "$output/"*
"${SSH[@]}" sh -s -- "$work" <<'CLEAN'
work=$1
case "$work" in /tmp/medsec-nat-audit.*) ;; *) exit 1;; esac
rm -f "$work/admin.pcap" "$work/remote.pcap" "$work/extractor.pcap" "$work/flows.csv"
CLEAN
printf '%s\n' "$output" > "$STATE_DIR/latest_nat_audit"
echo "NAT audit evidence: $output"
