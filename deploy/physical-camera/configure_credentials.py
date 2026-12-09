#!/usr/bin/env python3
"""Run interactively in the local terminal; credentials stay outside the repo."""
import getpass
import json
import os
from pathlib import Path
import tempfile


def main():
    state = Path(os.environ.get('STATE_DIR', str(Path.home() / 'nids-lab/physical-camera')))
    user = input('RTSP username [medsec-25]: ').strip() or 'medsec-25'
    password = getpass.getpass('RTSP password: ')
    if not password:
        raise SystemExit('비밀번호를 입력해야 합니다.')
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor, name = tempfile.mkstemp(prefix='.rtsp-credentials-', dir=state)
    try:
        with os.fdopen(descriptor, 'w') as handle:
            json.dump({'username': user, 'password': password}, handle)
            handle.write('\n')
        os.replace(name, state / 'rtsp_credentials.json')
    finally:
        if os.path.exists(name):
            os.unlink(name)
    print(f'저장 완료: {state / "rtsp_credentials.json"}')


if __name__ == '__main__':
    main()
