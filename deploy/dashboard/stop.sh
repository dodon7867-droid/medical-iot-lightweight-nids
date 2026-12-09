#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
source "$here/../physical-camera/common.sh"
if [[ ${1:-} == --help || ${1:-} == -h ]]; then
  echo 'Usage: bash deploy/dashboard/stop.sh (gracefully stops this local console only)'
  exit 0
fi
(( $# == 0 )) || die '지원하지 않는 인자입니다. --help를 확인하세요.'
python3 - "$STATE_DIR" "$here/server.py" <<'PY'
import os
from pathlib import Path
import signal
import sys
import time
state,server=map(Path,sys.argv[1:])
pidfile=state/'console/server.pid'
if not pidfile.exists():
    print('Console already stopped.');raise SystemExit(0)
pid=int(pidfile.read_text())
def owned():
    try:
        parts=(Path('/proc')/str(pid)/'cmdline').read_bytes().decode().split('\0')
        configured=Path(parts[parts.index('--state')+1]) if '--state' in parts else Path.home()/'nids-lab/physical-camera'
        return str(server) in parts and configured.resolve()==state.resolve()
    except (OSError,ValueError,IndexError):return False
if not (Path('/proc')/str(pid)).exists():
    print('Console process already exited.');raise SystemExit(0)
if not owned():raise SystemExit('PID does not match this console; refusing to stop it.')
os.kill(pid,signal.SIGTERM)
for _ in range(300):
    if not owned():print('Stopped this local console.');break
    time.sleep(0.1)
else:raise SystemExit('Graceful shutdown still pending; no forced kill was issued.')
PY
