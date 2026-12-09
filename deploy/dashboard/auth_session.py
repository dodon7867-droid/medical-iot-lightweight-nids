"""Real OpenWrt log ingestion and an explicitly authenticated trial receiver."""
from collections import deque
import ipaddress
import json
from pathlib import Path
import secrets
import shlex
import subprocess
import sys
import threading
import time
import uuid

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'deploy/auth'))
from rtsp_auth import describe
from auth_model import AuthBaseline,AuthWindow
from rtsp_specialist import RtspSpecialist
from video import VideoStream
from firewall import PolicyError


class AuthSession:
    def __init__(self,app,start_workers=True):
        self.app=app;self.state=app.state;self.camera=app.camera
        self.lock=threading.RLock();self.stop_event=threading.Event();self.ready=threading.Event()
        self.reader=None;self.reader_status='connecting';self.rows=deque(maxlen=250);self.terminal=deque(maxlen=100)
        self.seen=deque(maxlen=1000);self.seen_set=set();self.windows={};self.calibration=[[0,0,0,0,0,0]]
        self.model=AuthBaseline(self.state);self.model_error=None;self.failures=0;self.successes=0;self.alerts=0
        self.latest_score=None;self.active_job=None;self.attempt_times=deque();self.current_cookie=None
        self.authorized=False;self.blocked=False;self.job_status='awaiting_credentials';self.username=None
        self.specialist=RtspSpecialist(app,start_worker=start_workers)
        if start_workers:
            threading.Thread(target=self.watch,name='auth-router-log',daemon=True).start()
            # The historical 13-row baseline is a shadow diagnostic, not an
            # operationally qualified authentication detector.
            if __import__('os').environ.get('MEDSEC_ENABLE_AUTH_BASELINE_TRAINING')=='1':
                threading.Thread(target=self.calibrate,name='auth-normal-calibration',daemon=True).start()
    def line(self,message,kind='info'):
        with self.lock:self.terminal.append({'id':uuid.uuid4().hex,'at':time.time(),'message':message,'kind':kind})
    def watch(self):
        script='''set -eu
test -f /tmp/medsec-auth/events.jsonl
tail -n 0 -F /tmp/medsec-auth/events.jsonl &
p=$!
trap 'kill "$p" 2>/dev/null || true' EXIT HUP INT TERM
sleep 1
echo __AUTH_WATCH_READY__
wait "$p"
'''
        while not self.stop_event.is_set():
            try:
                self.reader=subprocess.Popen(self.app.firewall.ssh+['sh -s'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,bufsize=1)
                self.reader.stdin.write(script);self.reader.stdin.close()
                for line in self.reader.stdout:
                    if self.stop_event.is_set():break
                    if line.strip()=='__AUTH_WATCH_READY__':
                        self.reader_status='watching';self.ready.set();continue
                    if len(line)>4096:continue
                    try:self.ingest(json.loads(line))
                    except (ValueError,KeyError,TypeError):continue
            except OSError:pass
            self.reader_status='reconnecting'
            self.stop_event.wait(1)
    def ingest(self,row):
        src=str(ipaddress.IPv4Address(row['src']))
        if src not in ('10.0.40.10','203.0.113.7','203.0.113.50','203.0.113.80') or row['dst']!=self.camera or row.get('dport')!=554 or 'password' in row:
            raise ValueError('Invalid auth source')
        if not isinstance(row.get('id'),str) or not isinstance(row.get('result'),str):raise ValueError('Invalid auth record')
        self.specialist.ingest(row)
        with self.lock:
            if row['id'] in self.seen_set:return
            if len(self.seen)==self.seen.maxlen:self.seen_set.discard(self.seen[0])
            self.seen.append(row['id']);self.seen_set.add(row['id'])
            row=dict(row,received_at=time.time(),source='OpenWrt');self.rows.appendleft(row)
            kind=row['result']
            if kind not in ('auth_success','auth_failure','unauthorized_request','challenge','challenge_refresh'):return
            window=self.windows.setdefault(src,AuthWindow());vector=window.add(row)
            if kind=='auth_success':
                self.successes+=1
                if src=='10.0.40.10' and not self.model.snapshot()['ready']:
                    self.calibration.append(vector)
                    if len(self.calibration)>=13:
                        try:self.model.fit(list(self.calibration));self.line('ML 정상 인증 기준 학습 완료 · OpenWrt 실제 로그','success')
                        except Exception:self.model_error='정상 기준 모델 학습 실패'
            if kind not in ('auth_failure','unauthorized_request'):return
            self.failures+=1
            score=self.model.score(vector);self.latest_score=score
            if score:row['ml_score']=score['decision_score']
        if src in ('203.0.113.7','203.0.113.50') and vector[0]>=3:self.raise_alert(src,vector,score)
    def raise_alert(self,src,vector,score):
        with self.app.lock:
            prior=[e for e in self.app.events.values() if e.get('origin')=='auth_rule' and e['src']==src and e['status'] in ('pending','blocked','unconfirmed')]
            if prior:return
            event={'type':'alert','id':uuid.uuid4().hex[:24],'src':src,'dst':self.camera,'sport':0,'dport':554,'proto':6,
                   'behavior':'Repeated authentication failures','origin':'auth_rule','received_at':time.time(),'demo':False,
                   'failure_count':int(vector[0]),'failure_window_s':60,'shadow_model':score,'models':[],
                   'rule_id':'auth_failures_3_in_60','evidence_type':'rule','model_qualified':False}
            self.app.alert_count+=1;self.app.add_event(event)
        with self.lock:self.alerts+=1
        self.line(f'RULE 경고 · 인증 실패 {int(vector[0])}회/60초 · 학습 모델 경보와 별도','error')
    def calibrate(self):
        if self.model.snapshot()['ready']:return
        if not self.ready.wait(30):self.model_error='OpenWrt 인증 로그 수집 준비 실패';return
        if not self.app.ready_event.wait(30):return
        try:
            credentials=json.loads((self.state/'rtsp_credentials.json').read_text())
            collected=0
            for _ in range(36):
                if self.stop_event.is_set() or self.model.snapshot()['ready']:break
                try:result=describe(18554,self.camera,credentials['username'],credentials['password'])
                except (OSError,ValueError):
                    self.stop_event.wait(2);continue
                if not result['authorized']:raise ValueError('Normal calibration rejected')
                collected+=1
                self.stop_event.wait(.8)
                if collected>=12:break
            if not self.model.snapshot()['ready']:self.model_error='정상 기준 수집 미완료 · 연결 상태를 확인하세요.'
        except Exception:self.model_error='저장된 정상 계정으로 기준 수집 실패'
    def submit(self,body):
        username,password=body.get('username'),body.get('password')
        repeat=body.get('repeat',1)
        if not isinstance(username,str) or not 1<=len(username)<=64 or any(ord(c)<32 or c in '\\"' for c in username):raise PolicyError('ID를 확인하세요.')
        if not isinstance(password,str) or not 1<=len(password)<=256:raise PolicyError('비밀번호를 입력하세요.')
        if type(repeat) is not int or repeat not in (1,3):raise PolicyError('한 번 또는 세 번 시험만 가능합니다.')
        with self.lock:
            now=time.monotonic()
            while self.attempt_times and now-self.attempt_times[0]>30:self.attempt_times.popleft()
            if self.active_job:raise PolicyError('앞선 인증 시험이 진행 중입니다.')
            if len(self.attempt_times)+repeat>6:raise PolicyError('30초에 최대 6회만 시험할 수 있습니다.')
            self.attempt_times.extend([now]*repeat)
            job=uuid.uuid4().hex;cookie=secrets.token_urlsafe(32);self.active_job=job;self.job_status='authenticating'
        threading.Thread(target=self.attempt,args=(job,cookie,username,password,repeat),daemon=True).start()
        return {'ok':True,'job_id':job},cookie
    def attempt(self,job,cookie,username,password,repeat):
        try:
            for index in range(repeat):
                if self.stop_event.is_set():break
                self.line(f'$ rtsp-login --id {username} --password ********  [{index+1}/{repeat}]')
                try:
                    before=self.app.firewall.drop_counters()
                    result=describe(18555,self.camera,username,password)
                except Exception:
                    result={'authorized':False,'status':None,'reason':'transport_error'}
                    try:
                        blocks=self.app.firewall.blocks();after=self.app.firewall.drop_counters()
                        if any(b['src']=='203.0.113.50' for b in blocks):
                            result['reason']='blocked';result['drop_packets_delta']=max(0,after-locals().get('before',after))
                            self.router_audit('access_blocked',username,drop_packets_delta=result['drop_packets_delta'])
                    except Exception:pass
                if result['authorized']:
                    self.line('RTSP 200 OK · 카메라가 인증을 허용했습니다.','success')
                    stream=VideoStream('remote',18555,self.state,credentials={'username':username,'password':password})
                    # Serialize the grant with operator blocks: a successful probe
                    # cannot restore the display after a concurrent IP block.
                    with self.app.action_lock:
                        if any(b['src']=='203.0.113.50' for b in self.app.firewall.blocks()):
                            with self.lock:self.job_status='blocked'
                            self.line('인증 후 IP 차단 확인 · 영상 접근 거부','error');break
                        with self.app.lock:old=self.app.videos['remote'];self.app.videos['remote']=stream
                        old.stop_event.set();old.clear()
                        threading.Thread(target=old.close,daemon=True).start()
                        with self.lock:self.current_cookie=cookie;self.authorized=True;self.blocked=False;self.username=username;self.job_status='authenticated'
                        stream.start()
                    break
                self.line('OpenWrt IP 차단으로 연결 거부' if result['reason']=='blocked' else 'RTSP 401 · ID/PW 인증 실패' if result['status']==401 else 'RTSP 연결 실패', 'error')
                with self.lock:self.job_status='blocked' if result['reason']=='blocked' else 'authentication_failed'
                if index+1<repeat:self.stop_event.wait(1)
        finally:
            password=None
            with self.lock:
                if self.active_job==job:self.active_job=None
    def router_audit(self,result,username='',**extra):
        row={'version':1,'id':'op-'+uuid.uuid4().hex,'boot':'operator','src':'203.0.113.50','dst':self.camera,'dport':554,'proto':6,
             'result':result,'username':username,'method':'CONTROL','status':None,'authorization_present':False,'mono_ms':0,**extra}
        head=json.dumps(row,ensure_ascii=True)[:-1]+',"ts_us":'
        script="umask 077; printf '%s%s%s\\n' "+shlex.quote(head)+" \"$(date +%s)000000\" '}' >> /tmp/medsec-auth/events.jsonl"
        self.app.firewall.remote(script)
    def on_action(self,action,event):
        if event['src']!='203.0.113.50':return
        if action=='block':
            with self.lock:self.authorized=False;self.current_cookie=None;self.blocked=True;self.job_status='blocked'
            self.app.videos['remote'].stop_event.set();self.app.videos['remote'].clear('blocked')
            threading.Thread(target=self.app.videos['remote'].close,daemon=True).start()
            self.line('OpenWrt nftables IP 차단 적용 · 시험 사용자 영상 수신 중단','error')
            self.router_audit('ip_block')
        elif action=='unblock':
            with self.lock:self.blocked=False;self.windows.pop('203.0.113.50',None);self.job_status='awaiting_credentials'
            self.line('OpenWrt IP 차단 해제 · ID/PW로 다시 접속하세요.','success');self.router_audit('ip_unblock')
    def end_session(self):
        """Revoke only the trial receiver; preserve blocks, logs and normal video."""
        with self.app.action_lock:
            with self.lock:
                if self.active_job:raise PolicyError('Wait for the active authentication attempt before ending the trial session.')
                self.authorized=False;self.current_cookie=None;self.username=None
                self.job_status='blocked' if self.blocked else 'awaiting_credentials'
            stream=self.app.videos['remote']
            stream.stop_event.set();stream.clear('session_ended')
            threading.Thread(target=stream.close,daemon=True).start()
            self.router_audit('session_end')
            self.line('Operator ended trial viewing session; correct authentication is required again.','info')
        return {'ok':True,'session_authorized':False}

    def cookie_valid(self,value):
        with self.lock:return self.authorized and isinstance(value,str) and value.isascii() and self.current_cookie is not None and secrets.compare_digest(value,self.current_cookie)
    def snapshot(self):
        with self.lock:return {'enabled':True,'reader_status':self.reader_status,'logs':list(self.rows),'terminal':list(self.terminal),
                               'failures':self.failures,'successes':self.successes,'alerts':self.alerts,'model':self.model.snapshot(),'model_error':self.model_error,
                               'latest_score':self.latest_score,'status':self.job_status,'busy':bool(self.active_job),'session_authorized':self.authorized,
                               'source_ip':'203.0.113.50','normal_source_ip':'10.0.40.10','failure_threshold':3,'window_seconds':60,
                               'alert_mode':'auth_model_and_rule' if self.specialist.qualified else 'rule_only',
                               'rtsp_model':self.specialist.snapshot(),'shadow_model_qualified':False}
    def close(self):
        self.specialist.close()
        self.stop_event.set()
        if self.reader and self.reader.poll() is None:
            self.reader.terminate()
            try:self.reader.wait(timeout=3)
            except subprocess.TimeoutExpired:self.reader.kill()
