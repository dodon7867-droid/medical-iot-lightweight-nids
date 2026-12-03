#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/common.sh"
need socat
names=("$@"); ((${#names[@]})) || names=(admin remote router)
for name in "${names[@]}"; do
  case "$name" in router|admin|remote) ;; *) die "알 수 없는 VM: $name";; esac
done
failed=0
for name in "${names[@]}"; do
  alive "$name" || { echo "$name: 실행 중 아님"; continue; }
  if [[ "$name" == router ]]; then
    "${SSH[@]}" poweroff >/dev/null 2>&1 || true
  else
    printf 'system_powerdown\n' | socat - "UNIX-CONNECT:$RUN/$name.mon" >/dev/null
  fi
  for _ in {1..15}; do alive "$name" || break; sleep 1; done
  if alive "$name"; then
    echo "$name: 아직 실행 중입니다. 콘솔에서 정상 종료하세요: $RUN/$name.sock" >&2
    failed=1
  else echo "$name: 정상 종료"; fi
done
exit "$failed"
