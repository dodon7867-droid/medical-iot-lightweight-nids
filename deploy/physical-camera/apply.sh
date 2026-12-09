#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/common.sh"
alive router || die '먼저 up.sh router를 실행하세요.'
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
python3 "$HERE/render_config.py" --camera-ip "$CAMERA_IP" --output "$stage"
ready=0
for _ in {1..30}; do
  if "${SSH[@]}" true 2>/dev/null; then ready=1; break; fi
  sleep 1
done
(( ready )) || die "새 공유기의 SSH가 준비되지 않았습니다. $STATE_DIR/logs/router.serial.log 를 확인하세요."
{
  cat <<'REMOTE'
set -eu
[ "$(cat /sys/class/net/eth6/address)" = '52:54:00:aa:00:07' ]
backup=/root/physical-camera-backup
mkdir -p "$backup"
[ -f "$backup/network" ] || cp /etc/config/network "$backup/network"
[ -f "$backup/firewall" ] || cp /etc/config/firewall "$backup/firewall"
stage=$(mktemp -d /tmp/physical-camera.XXXXXX)
trap 'rm -rf "$stage"' EXIT
cat > "$stage/network" <<'NETWORK'
REMOTE
  cat "$stage/network"
  cat <<'REMOTE'
NETWORK
cat > "$stage/firewall" <<'FIREWALL'
REMOTE
  cat "$stage/firewall"
  cat <<'REMOTE'
FIREWALL
uci -c "$stage" show network >/dev/null
uci -c "$stage" show firewall >/dev/null
cp /etc/config/network "$stage/previous-network"
cp /etc/config/firewall "$stage/previous-firewall"
restore() {
  cp "$stage/previous-network" /etc/config/network
  cp "$stage/previous-firewall" /etc/config/firewall
  /etc/init.d/network reload || true
  /etc/init.d/firewall reload || true
}
cp "$stage/network" /etc/config/network
cp "$stage/firewall" /etc/config/firewall
if ! fw4 check; then restore; exit 1; fi
if ! /etc/init.d/network reload || ! /etc/init.d/firewall reload; then restore; exit 1; fi
sleep 2
ip -o addr show eth6
ip route
echo 'Physical camera network applied.'
REMOTE
} | "${SSH[@]}" sh -s
