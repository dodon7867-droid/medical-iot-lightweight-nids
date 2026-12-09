#!/usr/bin/env python3
"""Check or explicitly apply a new physical-camera IP on the dedicated lab only."""
import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
from render_config import camera_address

ROOT=Path(__file__).resolve().parents[2]
def probe(camera,timeout=4):
    camera=camera_address(camera)
    try:
        with socket.create_connection((camera,554),timeout=timeout) as connection:
            connection.settimeout(timeout)
            connection.sendall(f'DESCRIBE rtsp://{camera}/ch0_0.h264 RTSP/1.0\r\nCSeq: 1\r\nAccept: application/sdp\r\n\r\n'.encode())
            data=b''
            while b'\r\n' not in data and len(data)<4096:
                part=connection.recv(4096-len(data))
                if not part:break
                data+=part
            status=int(data.split(b'\r\n',1)[0].split()[1]) if data.startswith(b'RTSP/1.0 ') else None
        return {'reachable':True,'rtsp_status':status,'auth_required':status==401}
    except (OSError,ValueError,IndexError):return {'reachable':False,'rtsp_status':None,'auth_required':False}

def run_step(script,environment):
    result=subprocess.run(['bash',str(ROOT/script)],env=environment,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=240)
    if result.returncode:raise RuntimeError('실습 준비 실패: '+script)

def verify_camera_via_vm(camera,state):
    import sys
    sys.path.insert(0,str(ROOT/'deploy/auth'))
    from rtsp_auth import describe
    credentials=json.loads((state/'rtsp_credentials.json').read_text())
    # Cold QEMU/TCG viewer boots can exceed twenty seconds.
    deadline=time.monotonic()+180
    while time.monotonic()<deadline:
        try:
            result=describe(18554,camera,credentials['username'],credentials['password'])
            if result['authorized']:return True
            if result['status'] in (401,403):return False
        except (OSError,ValueError,KeyError):pass
        time.sleep(1)
    return False

def configure(camera,state,apply=False):
    camera=camera_address(camera);state=Path(state)
    old=(state/'camera_ip').read_text().strip() if (state/'camera_ip').exists() else '192.168.219.184'
    result={'current_camera':old,'requested_camera':camera,'mode':'apply' if apply else 'check_only',**probe(camera)}
    if not apply:return result
    branch=subprocess.check_output(['git','branch','--show-current'],cwd=ROOT,text=True).strip()
    if branch!='physical-camera-nids':raise RuntimeError('물리 카메라 전용 브랜치에서만 변경할 수 있습니다.')
    if not result['auth_required']:raise RuntimeError('새 주소의 RTSP 인증 응답(401)을 확인하지 못했습니다. IP·카메라 전원·핫스팟 기기 간 통신·RTSP 설정을 확인하세요.')
    if not (state/'rtsp_credentials.json').exists():raise RuntimeError('저장된 정상 카메라 계정이 필요합니다.')
    environment=dict(os.environ,STATE_DIR=str(state),CAMERA_IP=camera)
    # Explicit --apply restarts this profile. Existing viewer profiles are retained
    # under IP-specific directories; the original kit disks are never edited.
    run_step('deploy/dashboard/stop.sh',environment)
    steps=['deploy/physical-camera/apply.sh','deploy/physical-camera/start_viewers.sh','deploy/auth/install_gateway.sh']
    try:
        for step in steps:
            if step.endswith('install_gateway.sh'):
                process=subprocess.run(['bash',str(ROOT/step),'--install-lab'],env=environment,capture_output=True,timeout=240)
                if process.returncode:raise RuntimeError('인증 중계 설치 실패')
            else:run_step(step,environment)
        if not verify_camera_via_vm(camera,state):raise RuntimeError('정상 VM 경유 카메라 인증 검증 실패')
        state.mkdir(mode=0o700,parents=True,exist_ok=True)
        descriptor,name=tempfile.mkstemp(prefix='.camera-ip-',dir=state)
        try:
            with os.fdopen(descriptor,'w') as target:target.write(camera+'\n')
            os.replace(name,state/'camera_ip')
        finally:
            if os.path.exists(name):os.unlink(name)
        result.update(applied=True,viewer_profile=str(state/'viewer-disks'/camera),server_start='deploy/integration/run_console.sh')
        return result
    except (RuntimeError,subprocess.SubprocessError):
        # Restore the prior known network profile; never silently keep a half migration.
        restore=dict(environment,CAMERA_IP=old)
        rollback=True
        for step in steps:
            try:
                if step.endswith('install_gateway.sh'):
                    process=subprocess.run(['bash',str(ROOT/step),'--install-lab'],env=restore,capture_output=True,timeout=240)
                    if process.returncode:rollback=False
                else:run_step(step,restore)
            except (RuntimeError,subprocess.SubprocessError):rollback=False
        raise RuntimeError('네트워크 변경을 완료하지 못했습니다. '+('이전 경로를 복구했습니다.' if rollback else '이전 경로의 일부 복구를 확인하지 못했습니다.')+' 관제 서버를 다시 시작하고 연결 상태를 확인하세요.') from None

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--camera-ip',required=True);parser.add_argument('--state',type=Path,default=Path(os.environ.get('STATE_DIR',str(Path.home()/'nids-lab/physical-camera'))))
    parser.add_argument('--apply',action='store_true',help='Explicitly restart dedicated viewers and update route/firewall/gateway; otherwise read-only')
    args=parser.parse_args()
    try:print(json.dumps(configure(args.camera_ip,args.state,args.apply),ensure_ascii=False,indent=2))
    except (ValueError,RuntimeError,subprocess.SubprocessError) as error:raise SystemExit(str(error))
