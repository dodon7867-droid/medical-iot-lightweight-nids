"""Operator-only normal receiver recovery; never resets alerts or firewall policy."""
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'deploy/auth'))
from rtsp_auth import describe
from firewall import PolicyError
from video import VideoStream


def private_json(path,value):
    fd,name=tempfile.mkstemp(prefix='.credentials-',dir=path.parent)
    try:
        with os.fdopen(fd,'w') as target:json.dump(value,target);target.write('\n')
        os.replace(name,path)
    finally:
        if os.path.exists(name):os.unlink(name)


class Recovery:
    def __init__(self,app):
        self.app=app;self.lock=threading.RLock();self.stop_event=threading.Event();self.thread=None
        self.busy=False;self.status='idle';self.message='정상 영상에 문제가 있으면 저장된 계정으로 다시 연결하세요.'
        self.updated_at=0;self.last_attempt=0
    def update(self,status,message):
        with self.lock:self.status=status;self.message=message;self.updated_at=time.time()
    def submit(self,body):
        if 'admin' not in self.app.videos:raise PolicyError('정상 영상 수신기가 활성화되지 않았습니다.')
        credentials=None
        if 'username' in body or 'password' in body:
            username,password=body.get('username'),body.get('password')
            if not isinstance(username,str) or not 1<=len(username)<=64 or any(ord(c)<32 or c in '\\"' for c in username):raise PolicyError('정상 카메라 ID를 확인하세요.')
            if not isinstance(password,str) or not 1<=len(password)<=256:raise PolicyError('정상 카메라 비밀번호를 입력하세요.')
            credentials={'username':username,'password':password}
        with self.lock:
            if self.busy:raise PolicyError('정상 영상 복구가 진행 중입니다.')
            if time.monotonic()-self.last_attempt<3:raise PolicyError('잠시 후 다시 시도하세요.')
            self.last_attempt=time.monotonic();self.busy=True
            self.update('checking','정상 VM을 통해 카메라 인증을 확인하고 있습니다.')
            self.thread=threading.Thread(target=self.run,args=(credentials,),name='normal-video-recovery',daemon=True)
            self.thread.start()
        return {'ok':True,'status':'checking'}
    def run(self,provided):
        try:
            credentials=provided
            if credentials is None:
                try:credentials=json.loads((self.app.state/'rtsp_credentials.json').read_text())
                except (OSError,ValueError):
                    self.update('credentials_required','저장된 정상 계정을 읽을 수 없습니다. 정상 카메라 계정을 수정해 주세요.');return
            try:result=describe(18554,self.app.camera,credentials['username'],credentials['password'])
            except (OSError,ValueError,KeyError,TypeError):
                self.update('connection_error','정상 VM 또는 카메라에 연결할 수 없습니다. 카메라 전원·네트워크와 전용 실습 VM을 확인하세요.');return
            if not result['authorized']:
                self.update('credentials_rejected','카메라가 정상 계정 인증을 거부했습니다. ID/PW를 확인해 수정하세요.');return
            if self.stop_event.is_set() or self.app.stop_event.is_set():return
            if provided is not None:private_json(self.app.state/'rtsp_credentials.json',credentials)
            self.update('reconnecting','인증 성공 · 정상 영상 수신기만 다시 연결하고 있습니다.')
            old=self.app.videos['admin'];old.close(clear=True)
            if old.thread.is_alive():
                self.update('close_timeout','이전 수신기 종료가 지연되고 있습니다. 잠시 후 다시 연결을 눌러 주세요.');return
            with self.app.lock:
                if self.stop_event.is_set() or self.app.stop_event.is_set():return
                stream=VideoStream('admin',18554,self.app.state)
                self.app.videos['admin']=stream;stream.start()
            deadline=time.monotonic()+20
            while not self.stop_event.is_set() and not self.app.stop_event.is_set() and time.monotonic()<deadline:
                if stream.snapshot()['live'] and stream.image():
                    self.update('complete','정상 영상 수신이 복구됐습니다.');return
                self.stop_event.wait(.25)
            if not self.stop_event.is_set():self.update('waiting_video','인증은 성공했지만 영상 응답이 지연되고 있습니다. 자동 재접속 중이며, 지속되면 카메라와 실습 VM을 확인하세요.')
        except Exception:
            # Transport and FFmpeg exceptions may include credentials: never expose them.
            self.update('error','정상 영상 복구를 완료하지 못했습니다. 계정과 실습 환경을 확인하고 다시 시도하세요.')
        finally:
            provided=None
            with self.lock:self.busy=False
    def snapshot(self):
        with self.lock:return {'busy':self.busy,'status':self.status,'message':self.message,'updated_at':self.updated_at}
    def close(self):
        self.stop_event.set()
        if self.thread:self.thread.join(timeout=6)
