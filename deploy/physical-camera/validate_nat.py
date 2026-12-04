#!/usr/bin/env python3
"""Finite real-camera capture comparison. Stops no VMs and applies no firewall rule."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'deploy/dashboard'))
from video import VideoStream
from nat_check import check
from render_config import camera_address


def run(state,camera):
    pidfile=state/'console/server.pid'
    if pidfile.exists():
        try:os.kill(int(pidfile.read_text()),0)
        except ProcessLookupError:pass
        else:raise SystemExit('Stop this profile console before the capture comparison.')
    (state/'console').mkdir(mode=0o700,parents=True,exist_ok=True)
    lock=(state/'console/run.lock').open('a')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    env=os.environ|{'STATE_DIR':str(state),'CAMERA_IP':camera}
    credentials=json.loads((state/'rtsp_credentials.json').read_text())
    streams={role:VideoStream(role,port,state,credentials=credentials) for role,port in [('admin',18554),('remote',18555)]}
    process=None;folder=None
    try:
        process=subprocess.Popen(['bash',str(Path(__file__).with_name('nat_capture.sh'))],
            env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,start_new_session=True)
        selector=selectors.DefaultSelector();selector.register(process.stdout,selectors.EVENT_READ)
        deadline=time.monotonic()+25;ready=False
        while time.monotonic()<deadline:
            if selector.select(1):
                line=process.stdout.readline()
                if line.startswith('NAT_AUDIT_READY '):ready=True;break
                if not line and process.poll() is not None:break
        selector.close()
        if not ready:raise RuntimeError('Independent captures did not become ready')
        for stream in streams.values():stream.start()
        stdout,stderr=process.communicate(timeout=65)
        if process.returncode:raise RuntimeError('Capture task failed: '+stderr[-1000:])
        folder=Path((state/'latest_nat_audit').read_text().strip())
        videos={role:stream.snapshot() for role,stream in streams.items()}
        (folder/'video_summary.json').write_text(json.dumps(videos,indent=2)+'\n')
        assert all(v['decoded_frames']>=100 and v['reconnects']==0 for v in videos.values()),'Video continuity/handshake capture failed'
        check(folder,camera)
        print('Evidence:',folder,flush=True)
    finally:
        if process and process.poll() is None:
            try:os.killpg(process.pid,signal.SIGTERM);process.wait(timeout=10)
            except (ProcessLookupError,subprocess.TimeoutExpired):pass
        for stream in streams.values():stream.close()
        lock.close()


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state',type=Path,default=Path.home()/'nids-lab/physical-camera')
    parser.add_argument('--camera',default='192.168.219.184')
    parser.add_argument('--use-lab-camera',action='store_true',required=True)
    args=parser.parse_args();run(args.state,camera_address(args.camera))
