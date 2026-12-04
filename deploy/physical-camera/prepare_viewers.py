#!/usr/bin/env python3
"""Prepare receiver proxies; camera credentials are not copied to these disks."""
import os
import json
from pathlib import Path
import sys
from prepare_disk import prepare
from render_config import camera_address

state=Path(os.environ.get('STATE_DIR',str(Path.home()/'nids-lab/physical-camera')))
kit=Path(os.environ.get('LAB_DIR',str(Path.home()/'nids-lab/lab-v1')))
camera=camera_address(os.environ.get('CAMERA_IP','192.168.219.184'))
output=Path(sys.argv[1])
output.mkdir(mode=0o700,parents=True,exist_ok=True)
manifest=output/'profile.json'
if manifest.exists() and json.loads(manifest.read_text()).get('camera')!=camera:
    raise SystemExit('Camera address differs from this viewer profile; use a separate IP-specific profile directory.')
if not manifest.exists() and any((output/f'{role}.raw').exists() for role in ('admin','remote')):
    raise SystemExit('Legacy viewer disks have no target manifest; use a new IP-specific profile directory.')
manifest.write_text(json.dumps({'version':1,'camera':camera})+'\n');manifest.chmod(0o600)
for role,source,management in [('admin','10.0.40.10','10.0.70.15'),('remote','203.0.113.50','10.0.80.15')]:
    target=output/f'{role}.raw'
    if target.exists():
        continue
    startup=output/f'{role}.start'
    startup.write_text(f'''#!/bin/sh
ip link set eth1 up
ip addr add {management}/24 dev eth1
/usr/local/bin/medsec-camera-relay {camera} {source} {management} {role} 21600 >> /dev/ttyS0 2>&1 &
exit 0
''')
    prepare(kit/f'{role}.qcow2',target,role,startup,
            [(state/'build/tcp_relay','/usr/local/bin/medsec-camera-relay',0o755)])
