#!/bin/sh
set -eu
home=/opt/medsec-auth
camera=$(cat "$home/camera_ip")
case "$camera" in ''|*[!0-9.]*) exit 2;; esac
mkdir -p /tmp/medsec-auth
chmod 700 /tmp/medsec-auth
touch /tmp/medsec-auth/events.jsonl
chmod 600 /tmp/medsec-auth/events.jsonl
for section in medsec_auth_wan medsec_auth_admin; do
    old=$(uci -q get "firewall.$section.name" || true)
    case "$old" in ''|'MedSec auth gateway'*) ;; *) echo 'Conflicting managed input rule' >&2;exit 1;; esac
done
uci -q delete firewall.medsec_auth_wan || true
uci set firewall.medsec_auth_wan=rule
uci set firewall.medsec_auth_wan.name='MedSec auth gateway WAN'
uci set firewall.medsec_auth_wan.src=wan
uci add_list firewall.medsec_auth_wan.src_ip=203.0.113.7
uci add_list firewall.medsec_auth_wan.src_ip=203.0.113.50
uci add_list firewall.medsec_auth_wan.src_ip=203.0.113.80
uci set firewall.medsec_auth_wan.proto=tcp
uci set firewall.medsec_auth_wan.dest_port=8554
uci set firewall.medsec_auth_wan.target=ACCEPT
uci -q delete firewall.medsec_auth_admin || true
uci set firewall.medsec_auth_admin=rule
uci set firewall.medsec_auth_admin.name='MedSec auth gateway ADMIN'
uci set firewall.medsec_auth_admin.src=inside
uci set firewall.medsec_auth_admin.src_ip=10.0.40.10
uci set firewall.medsec_auth_admin.proto=tcp
uci set firewall.medsec_auth_admin.dest_port=8554
uci set firewall.medsec_auth_admin.target=ACCEPT
uci commit firewall
/etc/init.d/firewall reload >/dev/null
if nft list table inet medsec_auth_gate >/tmp/medsec-auth/table-check 2>/dev/null; then
    grep -Fq 'MedSec RTSP auth gate v1' /tmp/medsec-auth/table-check || { echo 'Conflicting auth table' >&2;exit 1; }
    nft delete table inet medsec_auth_gate
fi
nft -f - <<NFT
add table inet medsec_auth_gate { comment "MedSec RTSP auth gate v1"; }
add chain inet medsec_auth_gate prerouting { type nat hook prerouting priority -100; policy accept; }
add rule inet medsec_auth_gate prerouting iifname { "eth0", "eth1" } ip saddr { 10.0.40.10, 203.0.113.7, 203.0.113.50, 203.0.113.80 } ip daddr $camera tcp dport 554 counter redirect to :8554
NFT
