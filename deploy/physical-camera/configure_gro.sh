#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/common.sh"
[[ ${1:-} == --apply ]] || die 'Use --apply for the dedicated capture VM only.'
shift
(( $# )) || die 'Capture interfaces are required.'
for iface in "$@"; do [[ "$iface" =~ ^[a-zA-Z0-9_.:-]+$ ]] || die 'Invalid capture interface'; done
bash "$HERE/build_gro.sh"
"${SSH[@]}" mkdir -p /opt/medsec-gro
"${SCP[@]}" "$STATE_DIR/build/gro_ctl_openwrt" "$HERE/gro_guard.sh" "$STATE_DIR/build/offload_ctl_openwrt" root@127.0.0.1:/opt/medsec-gro/
"${SSH[@]}" chmod 700 /opt/medsec-gro/gro_ctl_openwrt /opt/medsec-gro/gro_guard.sh /opt/medsec-gro/offload_ctl_openwrt
"${SSH[@]}" /opt/medsec-gro/gro_guard.sh "$@"
