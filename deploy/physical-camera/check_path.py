#!/usr/bin/env python3
"""Read-only four-step check for this isolated profile, never port 2222."""
import argparse
import json
from pathlib import Path
import socket
import sys
import time

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'deploy/dashboard'))
sys.path.insert(0,str(ROOT/'deploy/physical-camera'))
from firewall import Firewall
from render_config import camera_address


def check(state,camera):
    fw=Firewall(state,camera)
    text=fw.remote(f'ip -4 addr show dev eth6\nip route get {camera}\nnft list chain inet fw4 forward_wan\n')
    checks={'eth6_address':'inet 10.0.60.15/' in text,
            'camera_host_route':f'{camera} via 10.0.60.2 dev eth6' in text,
            'remote_camera_firewall':any(camera in line and '554' in line and 'accept' in line for line in text.splitlines())}
    first=''
    try:
        with socket.create_connection(('127.0.0.1',18555),timeout=5) as sock:
            sock.settimeout(5)
            sock.sendall(f'OPTIONS rtsp://{camera}/ch0_0.h264 RTSP/1.0\r\nCSeq: 1\r\n\r\n'.encode())
            first=sock.recv(1024).split(b'\r\n')[0].decode('ascii','replace')
    except OSError:pass
    checks['rtsp_via_remote_vm']=first.startswith('RTSP/1.0 ')
    report={'at':time.time(),'passed':all(checks.values()),'checks':checks,'rtsp_status':first,
            'scope':'isolated physical-camera-nids, SSH 2223; no setup, login guessing or firewall mutation',
            'meaning':'network/RTSP reachability only; does not establish attack detection or final Plan A decision',
            'official_kit_reference':'kit-v2-realcam a2d764d; adapted to isolated eth6 10.0.60.15 rather than kit 10.0.3.15'}
    output=state/'results/realcam_path_check.json';output.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))
    return report['passed']


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--state',type=Path,default=Path.home()/'nids-lab/physical-camera')
    p.add_argument('--camera',default='192.168.219.184')
    args=p.parse_args();raise SystemExit(0 if check(args.state,camera_address(args.camera)) else 1)
