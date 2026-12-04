#!/usr/bin/env bash
set -euo pipefail
[[ ${1:-} == --install-lab ]] || { echo 'Usage: install_gateway.sh --install-lab';exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
source "$root/deploy/physical-camera/common.sh"
SDK_DIR=${SDK_DIR:-$HOME/medsec-lab/tools/openwrt-sdk/openwrt-sdk-25.12.6-x86-64_gcc-14.3.0_musl.Linux-x86_64}
compilers=("$SDK_DIR"/staging_dir/toolchain-*/bin/*-openwrt-linux-musl-gcc)
export STAGING_DIR="$SDK_DIR/staging_dir/target-x86_64_musl"
mkdir -p "$STATE_DIR/build"
"${compilers[0]}" -Os -Wall -Wextra -Werror "$here/auth_gateway.c" -o "$STATE_DIR/build/auth_gateway_openwrt"
"${SSH[@]}" 'mkdir -p /opt/medsec-auth /tmp/medsec-auth; chmod 700 /tmp/medsec-auth'
"${SCP[@]}" "$STATE_DIR/build/auth_gateway_openwrt" root@127.0.0.1:/opt/medsec-auth/auth_gateway.new
"${SCP[@]}" "$here/setup_rules.sh" root@127.0.0.1:/opt/medsec-auth/setup_rules.sh
"${SCP[@]}" "$here/medsec-auth.init" root@127.0.0.1:/etc/init.d/medsec-auth
"${SSH[@]}" "printf '%s\n' '$CAMERA_IP' > /opt/medsec-auth/camera_ip; chmod 755 /opt/medsec-auth/auth_gateway.new /opt/medsec-auth/setup_rules.sh /etc/init.d/medsec-auth; /etc/init.d/medsec-auth stop; mv /opt/medsec-auth/auth_gateway.new /opt/medsec-auth/auth_gateway; /etc/init.d/medsec-auth enable; /etc/init.d/medsec-auth start"
"${SSH[@]}" '/etc/init.d/medsec-auth status; nft list table inet medsec_auth_gate'
