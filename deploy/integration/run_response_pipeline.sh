#!/bin/sh
# Execute inside the KIT OpenWrt VM, after explicit WBS8 installation.
# Observe by default after the normal KIT probe session triggered an unexpected quarantine.
# Explicit respond mode is for isolated policy tests, not the physical-camera HITL console.
set -eu
set -o pipefail
bin=${NIDS_BINARY_DIR:-/opt/nids-detector}
mode=${NIDS_RESPONSE_MODE:-observe}
case "$mode" in
  observe) ;;
  respond) [ "${NIDS_ALLOW_AUTOMATIC_RESPONSE:-0}" = 1 ] || { echo 'Automatic response requires explicit isolated-test opt-in; normal KIT traffic triggered quarantine in validation.' >&2; exit 2; };;
  *) echo 'NIDS_RESPONSE_MODE must be observe or respond' >&2; exit 2;;
esac
[ "$#" -gt 0 ] || { echo 'Usage: run_response_pipeline.sh eth0 eth1 eth2 eth3 eth4' >&2; exit 2; }
if [ "$mode" = respond ]; then
  [ -r /var/run/nids-response.pid ] && kill -0 "$(cat /var/run/nids-response.pid)" || { echo 'nids-response is not running' >&2; exit 1; }
fi
[ -x "$bin/flow_extractor" ] && [ -x "$bin/detector" ] || { echo 'Build and copy native binaries first' >&2; exit 1; }
for iface in "$@"; do
  case "$iface" in ''|*[!a-zA-Z0-9_.:-]*) echo 'Invalid interface' >&2; exit 2;; esac
  [ -e "/sys/class/net/$iface" ] || { echo "Missing interface: $iface" >&2; exit 2; }
done
# WBS 15: with GRO on, live capture sees merged packets (Pkt Len Max up to ~37 KB; training pcaps max 1,448)
# and normal remote viewing was blocked as Exfiltration. Turn GRO off on every captured interface first.
[ -x "$bin/gro_ctl" ] || { echo 'Copy gro_ctl too: live capture needs GRO off (WBS 15)' >&2; exit 1; }
"$bin/gro_ctl" off "$@" >&2 || { echo 'Could not turn GRO off; refusing to start' >&2; exit 1; }
if [ "$mode" = observe ]; then
  "$bin/flow_extractor" --live-multi "$@" | "$bin/detector" --response-jsonl
else
  "$bin/flow_extractor" --live-multi "$@" | "$bin/detector" --response-jsonl | /opt/nids-response/responder
fi
