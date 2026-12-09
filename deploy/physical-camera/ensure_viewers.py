#!/usr/bin/env python3
"""Restore expired bounded viewer relays at console startup, never bypass camera auth."""
import argparse, ipaddress, json, os
from pathlib import Path
import socket, subprocess, time
ROOT=Path(__file__).resolve().parents[2]

def probe(address,port):
    try:
        with socket.create_connection((address,port),timeout=3) as s:
            s.settimeout(3)
            s.sendall(b'DESCRIBE rtsp://camera/ch0_0.h264 RTSP/1.0\r\nCSeq: 1\r\nAccept: application/sdp\r\n\r\n')
            data=s.recv(1024).split(b'\r\n',1)[0]
            return data.startswith(b'RTSP/1.0 401 ')
    except OSError:return False

def owned(run,role):
    try:
        p=(run/(role+'.pid')).read_text().strip()
        if not p.isdecimal():return False
        args=(Path('/proc')/p/'cmdline').read_bytes().replace(b'\0',b' ').decode()
        return 'qemu-system-' in args and 'medsec-physical-'+role+' ' in args and str(run/(role+'.pid')) in args
    except (OSError,UnicodeError):return False

def ensure(camera,state,run,repair=False):
    camera=str(ipaddress.IPv4Address(camera))
    ports=(18554,18555)
    if all(probe('127.0.0.1',p) for p in ports):
        return {'ok':True,'viewer_relays':'ready','restarted':False}
    if not repair:return {'ok':False,'viewer_relays':'unresponsive','restarted':False}
    branch=subprocess.check_output(['git','branch','--show-current'],cwd=ROOT,text=True).strip()
    if branch!='physical-camera-nids':raise RuntimeError('Physical branch required; nothing restarted')
    if not all(owned(run,r) for r in ('router','admin','remote')):
        raise RuntimeError('Existing dedicated VM ownership not confirmed; nothing restarted')
    if not probe(camera,554):
        raise RuntimeError('Camera authentication challenge unavailable; check network/IP; nothing restarted')
    env=dict(os.environ,STATE_DIR=str(state),RUN=str(run),CAMERA_IP=camera)
    subprocess.run(['bash',str(ROOT/'deploy/physical-camera/start_viewers.sh')],env=env,check=True,timeout=120)
    deadline=time.monotonic()+45
    while time.monotonic()<deadline:
        if all(probe('127.0.0.1',p) for p in ports):
            return {'ok':True,'viewer_relays':'ready','restarted':True}
        time.sleep(1)
    raise RuntimeError('Viewer restart completed but authentication relay not ready')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--camera',required=True)
    p.add_argument('--state',type=Path,default=Path.home()/'nids-lab/physical-camera')
    p.add_argument('--run',type=Path,default=Path(os.environ.get('RUN','/tmp/nidslab-physical-camera')))
    p.add_argument('--repair',action='store_true')
    a=p.parse_args()
    try:print(json.dumps(ensure(a.camera,a.state,a.run,a.repair)))
    except (ValueError,RuntimeError,subprocess.SubprocessError) as e:
        print(json.dumps({'ok':False,'error':str(e)}));raise SystemExit(1)
