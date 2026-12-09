#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/common.sh"
sdk=${SDK_DIR:-$HOME/medsec-lab/tools/openwrt-sdk/openwrt-sdk-25.12.6-x86-64_gcc-14.3.0_musl.Linux-x86_64}
export STAGING_DIR="$sdk/staging_dir/target-x86_64_musl"
cc=("$sdk"/staging_dir/toolchain-*/bin/*-openwrt-linux-musl-gcc)
[[ ${#cc[@]} == 1 && -x ${cc[0]} ]] || die 'OpenWrt SDK compiler is required for gro_ctl.'
mkdir -p "$STATE_DIR/build"
"${cc[0]}" -Os -Wall -Wextra -Werror "$HERE/../integration/gro_ctl.c" -o "$STATE_DIR/build/gro_ctl_openwrt"
"${cc[0]}" -Os -Wall -Wextra -Werror "$HERE/offload_ctl.c" -o "$STATE_DIR/build/offload_ctl_openwrt"
