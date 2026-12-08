#!/bin/sh
# Run beside the reviewed native helper. Refuse capture on missing/bad readback.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
[ "$#" -gt 0 ] || { echo 'Capture interfaces are required' >&2; exit 2; }
for iface in "$@"; do
 case "$iface" in ''|*[!a-zA-Z0-9_.:-]*) echo 'Invalid capture interface' >&2; exit 2;; esac
done
result=$("$here/gro_ctl_openwrt" off "$@") || { echo 'GRO disable failed; capture refused' >&2; exit 1; }
printf '%s\n' "$result" >&2
for iface in "$@"; do
 printf '%s\n' "$result" | grep -Fx "$iface: generic-receive-offload off" >/dev/null || { echo 'GRO readback is not off; capture refused' >&2; exit 1; }
done

segment=$("$here/offload_ctl_openwrt" off "$@") || { echo 'Segmentation disable failed; capture refused' >&2; exit 1; }
printf '%s\n' "$segment" >&2
for iface in "$@"; do
 for feature in tso gso gro; do
  printf '%s\n' "$segment" | grep -Fx "$iface: $feature off" >/dev/null || { echo 'Segmentation readback is not off; capture refused' >&2; exit 1; }
 done
done
