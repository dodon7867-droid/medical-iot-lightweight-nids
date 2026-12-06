#!/bin/sh
set -eu
case "${1:-}" in
 all) ip=all ;;
 ''|*[!0-9.]*) echo 'usage: release.sh IPv4|all' >&2; exit 1 ;;
 *) ip=$1 ;;
esac
printf '{"op":"release","ip":"%s"}\n' "$ip" | /opt/nids-response/responder
