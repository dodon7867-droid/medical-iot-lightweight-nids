#!/usr/bin/env python3
"""Prepare fresh receiver-test disks, with secrets only in private local files."""
import json
import os
from pathlib import Path
import sys
from prepare_disk import prepare
from render_config import camera_address


def main():
    state = Path(os.environ.get('STATE_DIR', str(Path.home() / 'nids-lab/physical-camera')))
    kit = Path(os.environ.get('LAB_DIR', str(Path.home() / 'nids-lab/lab-v1')))
    camera = camera_address(os.environ.get('CAMERA_IP', '192.168.219.184'))
    destination = Path(sys.argv[1])
    if destination.exists():
        raise SystemExit('Choose a new media test directory')
    credentials = json.loads((state / 'rtsp_credentials.json').read_text())
    user, password = credentials['username'], credentials['password']
    if not user or not password or any(c in user + password for c in '\r\n\0') or len(user.encode()) > 240 or len(password.encode()) > 1000:
        raise SystemExit('Unsupported credential format')
    destination.mkdir(mode=0o700, parents=True)
    plain = destination / 'receiver.credentials'
    descriptor = os.open(plain, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, 'w') as handle:
        handle.write(user + '\n' + password + '\n')
    binary = state / 'build/rtsp_receiver'
    for role, source in [('admin', '10.0.40.10'), ('remote', '203.0.113.50')]:
        startup = destination / f'{role}.start'
        startup.write_text(f'''#!/bin/sh
(
sleep 5
/usr/local/bin/medsec-rtsp-receiver {camera} {source} {role} 150 /root/medsec-rtsp.credentials
) >> /dev/ttyS0 2>&1 &
exit 0
''')
        prepare(kit / f'{role}.qcow2', destination / f'{role}.raw', role, startup,
                [(binary, '/usr/local/bin/medsec-rtsp-receiver', 0o755),
                 (plain, '/root/medsec-rtsp.credentials', 0o600)])
    # Guest disks now contain their private copy; the transfer file is no longer needed.
    plain.unlink()


if __name__ == '__main__':
    main()
