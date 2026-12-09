#!/usr/bin/env python3
"""Loopback operator console. Predictions never trigger a firewall action."""
import argparse
from collections import deque
import hashlib
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import signal
import subprocess
import threading
import time
import uuid
from urllib.parse import urlsplit

from firewall import Firewall,PolicyError
from video import VideoStream
from recovery import Recovery

ROOT=Path(__file__).resolve().parents[2]
STATIC=Path(__file__).resolve().parent/'static'


def token_matches(value,expected):
    return isinstance(value,str) and value.isascii() and secrets.compare_digest(value,expected)


class Console:
    def __init__(self,state,camera,firewall=None,demo=False,video=True,command=None):
        self.capture={'mode':'not_started'}
        if command:
            capture=command.get('capture') if isinstance(command,dict) else None
            if (not isinstance(capture,dict) or capture.get('mode')!='nat-client-edges' or
                    capture.get('peer')!=camera or capture.get('interfaces')!=['eth0','eth1']):
                raise ValueError('A matching NAT client-edge capture contract is required')
            self.capture=dict(capture)
        self.state=Path(state)
        self.output=self.state/'console'
        self.output.mkdir(mode=0o700,parents=True,exist_ok=True)
        self.lock=threading.RLock()
        self.action_lock=threading.Lock()
        self.firewall_generation=0
        self.token=secrets.token_urlsafe(32)
        self.csrf=secrets.token_urlsafe(32)
        self.session=secrets.token_urlsafe(32)
        self.ticket=secrets.token_urlsafe(32)
        self.ticket_used=False
        self.test_csrf=secrets.token_urlsafe(32)
        self.recovery_code=secrets.token_urlsafe(32)
        self.recovery_attempts=deque()
        self.write_secret('recovery_code',self.recovery_code)
        fd=os.open(self.output/'session_token',os.O_CREAT|os.O_TRUNC|os.O_WRONLY,0o600)
        os.fchmod(fd,0o600)
        with os.fdopen(fd,'w') as target:target.write(self.token)
        self.firewall=firewall or Firewall(self.state,camera,persistent=True)
        self.camera=camera
        self.demo=demo
        self.run_id=uuid.uuid4().hex
        self.events={}
        self.order=deque(maxlen=500)
        self.verdicts=deque(maxlen=80)
        self.audit=deque(maxlen=100)
        history=self.output/'actions.jsonl'
        if history.exists():
            with history.open(encoding='utf-8') as source:
                for line in deque(source,maxlen=100):
                    try:self.audit.appendleft(json.loads(line))
                    except ValueError:pass
        self.flow_count=0
        self.context_flows=0
        self.context_alerts=0
        self.raw_flags=0
        self.invalid_messages=0
        self.alert_count=0
        self.last_flow=0
        self.worker_status='not_started'
        self.worker=None
        self.ready_event=threading.Event()
        self.cleanup_command=command.get('stop') if isinstance(command,dict) else None
        self.stop_event=threading.Event()
        self.blocks_cache=[]
        self.block_error=None
        self.last_firewall_refresh=0
        self.videos={role:VideoStream(role,port,self.state) for role,port in [('admin',18554),('remote',18555)]} if video else {}
        self.recovery=Recovery(self)
        model_directory=Path(os.environ.get('MEDSEC_MODEL_DIR',ROOT/'deploy/runtime/models'))
        self.manifest=json.loads((model_directory/'meta.json').read_text())
        self.model_id=hashlib.sha256((model_directory/'model_bundle.c').read_bytes()).hexdigest()
        self.manifest['bundle_sha256']=self.model_id
        self.config_id=hashlib.sha256(Path(os.environ.get('MEDSEC_ALERT_CONFIG',ROOT/'deploy/runtime/alert_config.json')).read_bytes()).hexdigest()[:16]
        self.auth=None
        if video and os.environ.get('MEDSEC_AUTH_MODE')=='1':
            from auth_session import AuthSession
            self.auth=AuthSession(self)
        if command:
            self.worker_status='starting'
            start_command=command['start'] if isinstance(command,dict) else command
            self.worker=subprocess.Popen(start_command,stdout=subprocess.PIPE,stderr=(self.output/'detector.log').open('a'),text=True,bufsize=1)
            threading.Thread(target=self.ingest_worker,daemon=True).start()
            threading.Thread(target=self.start_videos_after_capture,daemon=True).start()
        else:
            for role,stream in self.videos.items():
                if role=='admin':stream.start()
        threading.Thread(target=self.refresh_worker,daemon=True).start()

    def write_secret(self,name,value):
        import tempfile
        descriptor,path=tempfile.mkstemp(prefix='.operator-',dir=self.output)
        try:
            with os.fdopen(descriptor,'w') as target:target.write(value)
            os.replace(path,self.output/name)
        finally:
            if os.path.exists(path):os.unlink(path)

    def recover_operator(self,code):
        with self.lock:
            now=time.monotonic()
            while self.recovery_attempts and now-self.recovery_attempts[0]>60:self.recovery_attempts.popleft()
            if len(self.recovery_attempts)>=5:raise PolicyError('복구 시도가 많습니다. 1분 후 다시 시도하세요.')
            self.recovery_attempts.append(now)
            if not token_matches(code,self.recovery_code):
                self.log_action('operator_recovery',None,'denied','잘못된 운영자 복구 코드','local-recovery')
                raise PolicyError('복구 코드가 맞지 않습니다. 이 PC의 복구 도우미에서 새로 복사해 주세요.')
            new_code=secrets.token_urlsafe(32)
            self.write_secret('recovery_code',new_code)
            self.recovery_code=new_code;self.session=secrets.token_urlsafe(32);self.csrf=secrets.token_urlsafe(32)
            self.ticket=secrets.token_urlsafe(32);self.ticket_used=True
            try:self.write_secret('launch_url',f'http://127.0.0.1:{self.port}/operator/{self.ticket}')
            except OSError:pass
            else:self.ticket_used=False
            self.recovery_attempts.clear()
            self.log_action('operator_recovery',None,'success','로컬 비공개 복구 코드로 운영자 세션 재발급','local-recovery')
            return self.session

    def ingest_worker(self):
        self.worker_status='connecting'
        for line in self.worker.stdout:
            if self.stop_event.is_set():break
            try:
                if len(line)>32768:raise ValueError('Oversize event')
                self.ingest(json.loads(line))
            except (ValueError,KeyError,TypeError):
                with self.lock:self.invalid_messages+=1
        self.worker_status='stopped' if self.stop_event.is_set() else 'exited'

    def start_videos_after_capture(self):
        if self.ready_event.wait(timeout=30) and not self.stop_event.is_set():
            if self.auth and not self.auth.ready.wait(30):return
            if 'admin' in self.videos:self.videos['admin'].start()

    def ingest(self,event):
        import ipaddress
        if event.get('type')=='health':
            if (event.get('status')!='ready' or event.get('features')!=self.manifest['n_features'] or
                    event.get('model_id')!=self.model_id or event.get('config_id')!=self.config_id):
                raise ValueError('Incompatible native model schema')
            self.worker_status='capturing'
            self.ready_event.set()
            return
        if event.get('type') not in ('verdict','alert'):
            raise ValueError('Unknown event type')
        for key in ('src','dst'):event[key]=str(ipaddress.IPv4Address(event[key]))
        for key,maximum in [('sport',65535),('dport',65535),('proto',255)]:
            if type(event[key]) is not int or not 0<=event[key]<=maximum:raise ValueError('Invalid tuple')
        if not isinstance(event.get('behavior'),str) or len(event['behavior'])>100:raise ValueError('Invalid behavior')
        if self.camera not in (event['src'],event['dst']):
            with self.lock:
                if event['type']=='verdict':self.context_flows+=1
                else:self.context_alerts+=1
            return
        copy=dict(event)
        copy['received_at']=time.time()
        copy['demo']=False
        copy['id']=hashlib.sha256((self.run_id+str(event['id'])+event['type']).encode()).hexdigest()[:24]
        with self.lock:
            if event['type']=='verdict':
                self.flow_count+=1
                self.raw_flags+=bool(event.get('raw_flag'))
                self.last_flow=time.time()
                self.verdicts.appendleft(copy)
            else:
                self.alert_count+=1
                self.add_event(copy)

    def add_event(self,event):
        if len(self.order)==self.order.maxlen:
            self.events.pop(self.order[-1],None)
        event['status']='pending'
        self.order.appendleft(event['id'])
        self.events[event['id']]=event
        self.append_file('alerts.jsonl',event)

    def append_file(self,name,row):
        path=self.output/name
        if path.exists() and path.stat().st_size>10*1024*1024:
            # One bounded previous file; all files remain local.
            os.replace(path,path.with_suffix('.previous.jsonl'))
        with path.open('a',encoding='utf-8') as target:
            target.write(json.dumps(row,ensure_ascii=False)+'\n')
        os.chmod(path,0o600)

    def log_action(self,action,event_id,result,reason,actor='local-operator'):
        row={'id':uuid.uuid4().hex,'at':time.time(),'action':action,'event_id':event_id,
             'result':result,'reason':reason,'actor':actor}
        self.audit.appendleft(row)
        self.append_file('actions.jsonl',row)

    def demo_event(self):
        if not self.demo:raise PolicyError('시연 모드가 아닙니다.')
        with self.lock:
            event={'type':'alert','id':uuid.uuid4().hex[:24],'src':'203.0.113.50','dst':self.camera,
                   'sport':0,'dport':554,'proto':6,'behavior':'Demo review event',
                   'origin':'demo','received_at':time.time(),'demo':True,'models':[]}
            self.add_event(event)
            return event

    def action(self,body,actor='local-operator'):
        event_id=body.get('event_id')
        action=body.get('action')
        reason=body.get('reason','')
        ttl=body.get('ttl',300)
        if action not in ('block','unblock','defer') or not isinstance(reason,str) or not 1<=len(reason.strip())<=250:
            raise PolicyError('조치와 1~250자의 검토 사유가 필요합니다.')
        with self.action_lock:
            with self.lock:
                if event_id not in self.events:raise PolicyError('확인할 수 없는 이벤트입니다.')
                event=self.events[event_id]
                if action=='defer' and event['status'] in ('blocked','unconfirmed'):
                    raise PolicyError('차단 중이거나 확인이 필요한 연결은 해제 조치로 먼저 복구하세요.')
                if action!='unblock' and time.time()-event['received_at']>900:
                    raise PolicyError('15분이 지난 이벤트입니다. 최신 근거를 확인하세요.')
                target=dict(event)
                if action!='defer':self.firewall_generation+=1
            try:
                blocks=self.firewall.apply(target,action,ttl) if action!='defer' else None
            except Exception as error:
                with self.lock:
                    if action!='defer':self.firewall_generation+=1
                    if not isinstance(error,PolicyError) and action!='defer':
                        event['status']='unconfirmed'
                        self.block_error='방화벽 조치 결과를 재확인해야 합니다.'
                    self.log_action(action,event_id,'failed',reason.strip(),actor)
                raise
            with self.lock:
                if action=='defer':event['status']='deferred'
                else:
                    self.firewall_generation+=1
                    self.blocks_cache=blocks
                    self.last_firewall_refresh=time.time()
                    self.block_error=None
                    event['status']='blocked' if action=='block' else 'released'
                self.log_action(action,event_id,'success',reason.strip(),actor)
                result={'ok':True,'status':event['status'],'blocks':list(self.blocks_cache)}
            if self.auth and action in ('block','unblock'):
                try:self.auth.on_action(action,target)
                except Exception:self.auth.line('조치는 적용됐으나 OpenWrt 조치 로그 전송을 확인하지 못했습니다.','error')
            return result

    def refresh_firewall(self):
        with self.lock:generation=self.firewall_generation
        try:
            blocks=self.firewall.blocks()
            with self.lock:
                # A slow, older read must not overwrite an operator's newer action.
                if generation!=self.firewall_generation:return
                active={(b['src'],b['dst'],b['dport']) for b in blocks}
                for event in self.events.values():
                    present=(event['src'],event['dst'],event['dport']) in active
                    if event['status']=='unconfirmed':
                        event['status']='blocked' if present else 'released'
                        self.log_action('reconcile',event['id'],'success','공유기 조치 상태 재확인','firewall-observer')
                    elif event['status']=='blocked' and not present:
                        event['status']='expired'
                        self.log_action('expire',event['id'],'success','공유기에서 차단 항목 소멸 확인','firewall-observer')
                self.blocks_cache=blocks
                self.block_error=None
                self.last_firewall_refresh=time.time()
        except Exception:
            with self.lock:
                if generation==self.firewall_generation:self.block_error='방화벽 상태 확인 실패'

    def refresh_worker(self):
        while not self.stop_event.wait(2):self.refresh_firewall()

    def snapshot(self):
        with self.lock:
            now=time.time()
            firewall_error=self.block_error
            if not firewall_error and not self.last_firewall_refresh:
                firewall_error='방화벽 상태 초기 확인 중'
            elif not firewall_error and now-self.last_firewall_refresh>10:
                firewall_error='방화벽 상태 조회 지연 · 마지막 확인 상태입니다.'
            events=[]
            for key in self.order:
                event=dict(self.events[key])
                try:self.firewall.policy.validate(event);event['actionable']=True
                except PolicyError:event['actionable']=False
                events.append(event)
            return {'at':time.time(),'demo_enabled':self.demo,'worker_status':self.worker_status,
                    'flows':self.flow_count,'raw_flags':self.raw_flags,'alerts':self.alert_count,
                    'context_flows':self.context_flows,'context_alerts':self.context_alerts,'capture':self.capture,
                    'invalid_messages':self.invalid_messages,'last_flow_at':self.last_flow,
                    'events':events,'verdicts':list(self.verdicts),'audit':list(self.audit),
                    'blocks':list(self.blocks_cache),'firewall_error':firewall_error,
                    'last_firewall_check_at':self.last_firewall_refresh,
                    'videos':{k:v.snapshot() for k,v in self.videos.items()},'model':self.manifest,
                    'auth':self.auth.snapshot() if self.auth else {'enabled':False},'recovery':self.recovery.snapshot(),
                    'camera':self.camera,'alert_sources':{source:sum(e.get('origin')==source for e in self.events.values())
                                                      for source in ('model','auth_model','auth_rule','connection_rule','demo')},
                    'model_assessment':{'role':'traffic_classifier','rtsp_attack_qualified':False,
                                        'scope':'학습된 Flow 모델 판정; 실제 RTSP 공격 정확도 검증 미완료',
                                        'auth_shadow_qualified':False}}

    def close(self):
        self.stop_event.set()
        self.recovery.close()
        if self.auth:self.auth.close()
        if self.worker and self.worker.poll() is None:
            self.worker.terminate()
            try:self.worker.wait(timeout=7)
            except subprocess.TimeoutExpired:self.worker.kill()
        if self.cleanup_command:
            try:subprocess.run(self.cleanup_command,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=12)
            except Exception:pass
        for stream in self.videos.values():stream.close()
        self.firewall.close()


class Handler(BaseHTTPRequestHandler):
    server_version='MedSecLocal/1'
    def log_message(self,*args):pass

    @property
    def app(self):return self.server.app

    def trusted(self,post=False):
        host=self.headers.get('Host','')
        allowed={f'127.0.0.1:{self.server.server_port}',f'localhost:{self.server.server_port}'}
        if host not in allowed:return False
        origin=self.headers.get('Origin')
        if origin and origin not in {f'http://{value}' for value in allowed}:return False
        if self.headers.get('Sec-Fetch-Site')=='cross-site':return False
        if post:
            api=token_matches(self.headers.get('X-Operator-Token',''),self.app.token)
            browser=self.authenticated() and token_matches(self.headers.get('X-CSRF-Token',''),self.app.csrf)
            if not (api or browser):return False
        return True

    def authenticated(self):
        from http.cookies import SimpleCookie
        try:
            cookie=SimpleCookie(self.headers.get('Cookie',''))
            value=cookie.get('medsec_operator')
            return bool(value and token_matches(value.value,self.app.session))
        except Exception:return False

    def trial_authenticated(self):
        from http.cookies import SimpleCookie
        try:
            cookie=SimpleCookie(self.headers.get('Cookie',''));item=cookie.get('medsec_trial')
            return bool(item and self.app.auth and self.app.auth.cookie_valid(item.value))
        except Exception:return False

    def send(self,status,body,kind='application/json'):
        if not isinstance(body,bytes):body=json.dumps(body,ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header('Content-Type',kind)
        self.send_header('Content-Length',str(len(body)))
        self.send_header('Cache-Control','no-store')
        if getattr(self,'operator_cookie',None):
            self.send_header('Set-Cookie',f'medsec_operator={self.operator_cookie}; Path=/; HttpOnly; SameSite=Strict')
            self.operator_cookie=None
        if getattr(self,'trial_cookie',None):
            self.send_header('Set-Cookie',f'medsec_trial={self.trial_cookie}; Path=/; HttpOnly; SameSite=Strict')
            self.trial_cookie=None
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Content-Security-Policy',"default-src 'self'; img-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
        self.end_headers()
        try:self.wfile.write(body)
        except (BrokenPipeError,ConnectionResetError):pass

    def do_GET(self):
        if not self.trusted():return self.send(403,{'error':'허용되지 않은 요청입니다.'})
        path=urlsplit(self.path).path
        if path.startswith('/operator/'):
            ticket=path.rsplit('/',1)[1]
            with self.app.lock:
                if self.app.ticket_used or not token_matches(ticket,self.app.ticket):
                    body='<!doctype html><html lang="ko"><head><meta charset="utf-8"><title>운영자 연결 복구</title><link rel="stylesheet" href="/styles.css"></head><body><main class="panel"><h1>운영자 링크가 만료되었습니다.</h1><p>관제 화면의 연결·복구에서 새 복구 코드로 운영자 세션을 재발급하세요.</p><a href="/?recover=1">관제 화면으로 이동해 세션 복구</a></main></body></html>'
                    return self.send(403,body.encode(),'text/html; charset=utf-8')
                self.app.ticket_used=True
            self.send_response(303)
            self.send_header('Location','/')
            self.send_header('Set-Cookie',f'medsec_operator={self.app.session}; Path=/; HttpOnly; SameSite=Strict')
            self.send_header('Cache-Control','no-store')
            self.send_header('Referrer-Policy','no-referrer')
            self.end_headers()
            return
        if path=='/api/bootstrap':return self.send(200,{'csrf':self.app.csrf if self.authenticated() else None,'authenticated':self.authenticated(),
                                                     'test_csrf':self.app.test_csrf,'trial_authenticated':self.trial_authenticated()})
        if path=='/api/state':return self.send(200,self.app.snapshot())
        if path=='/api/auth/logs.jsonl':
            if not (self.authenticated() or token_matches(self.headers.get('X-Operator-Token',''),self.app.token)):
                return self.send(403,{'error':'로그 추출은 운영자 인증이 필요합니다.'})
            if not self.app.auth:return self.send(503,{'error':'인증 로그 수집이 활성화되지 않았습니다.'})
            try:
                raw=self.app.firewall.remote('tail -c 2097152 /tmp/medsec-auth/events.jsonl',retry_read=True)
                fields={'version','id','boot','ts_us','mono_ms','src','sport','dst','dport','proto','method','username','authorization_present','status','result','drop_packets_delta'}
                rows=[]
                for line in raw.splitlines():
                    try:row=json.loads(line)
                    except ValueError:continue
                    if isinstance(row,dict) and row.get('version')==1:rows.append({k:v for k,v in row.items() if k in fields})
                data=('\n'.join(json.dumps(row,ensure_ascii=False) for row in rows)+'\n').encode()
                return self.send(200,data,'application/x-ndjson; charset=utf-8')
            except Exception:return self.send(503,{'error':'OpenWrt 원본 로그를 추출할 수 없습니다.'})
        if path.startswith('/api/video/') and path.endswith('.jpg'):
            role=path.rsplit('/',1)[1][:-4]
            if role not in self.app.videos:return self.send(404,{'error':'Unknown receiver'})
            allowed=self.authenticated() if role=='admin' else bool(self.app.auth and self.app.auth.authorized and (self.authenticated() or self.trial_authenticated()))
            image=self.app.videos[role].image() if allowed else None
            if image:return self.send(200,image,'image/jpeg')
            placeholder=b'<svg xmlns="http://www.w3.org/2000/svg" width="640" height="360"><rect width="640" height="360" fill="#000"/></svg>'
            return self.send(200,placeholder,'image/svg+xml')
        files={'/':('index.html','text/html; charset=utf-8'),'/app.js':('app.js','text/javascript; charset=utf-8'),
               '/recovery.js':('recovery.js','text/javascript; charset=utf-8'),'/model.js':('model.js','text/javascript; charset=utf-8'),'/styles.css':('styles.css','text/css; charset=utf-8')}
        if path in files:
            name,kind=files[path]
            return self.send(200,(STATIC/name).read_bytes(),kind)
        return self.send(404,{'error':'Not found'})

    def do_POST(self):
        if not self.trusted():return self.send(403,{'error':'허용되지 않은 요청입니다.'})
        path=urlsplit(self.path).path
        if path in ('/api/test/login','/api/operator/recover'):
            if not (token_matches(self.headers.get('X-Test-Token',''),self.app.test_csrf) or self.trusted(post=True)):
                return self.send(403,{'error':'시험 세션 토큰을 확인할 수 없습니다.'})
        elif not self.trusted(post=True):return self.send(403,{'error':'조치 인증을 확인할 수 없습니다.'})
        if self.headers.get('Content-Type','').split(';')[0]!='application/json' or self.headers.get('Transfer-Encoding'):
            return self.send(415,{'error':'JSON 요청만 허용됩니다.'})
        try:
            length=int(self.headers.get('Content-Length','0'))
            if not 0<length<=4096:raise ValueError('Request size')
            body=json.loads(self.rfile.read(length))
            if not isinstance(body,dict):raise ValueError('Object required')
            path=urlsplit(self.path).path
            if path=='/api/operator/recover':
                self.operator_cookie=self.app.recover_operator(body.get('code'))
                result={'ok':True}
            elif path=='/api/recovery/normal':result=self.app.recovery.submit(body)
            elif path=='/api/operator/end-trial':
                if not self.app.auth:return self.send(503,{'error':'Authentication service unavailable'})
                result=self.app.auth.end_session()
            elif path=='/api/test/login':
                if not self.app.auth:return self.send(503,{'error':'OpenWrt 인증 중계기가 활성화되지 않았습니다.'})
                result,self.trial_cookie=self.app.auth.submit(body)
            elif path=='/api/demo-event':result=self.app.demo_event()
            elif path=='/api/action':
                actor='local-api' if token_matches(self.headers.get('X-Operator-Token',''),self.app.token) else 'local-browser'
                result=self.app.action(body,actor)
            else:return self.send(404,{'error':'Not found'})
            return self.send(200,result)
        except PolicyError as error:return self.send(400,{'error':str(error)})
        except (ValueError,KeyError,TypeError):return self.send(400,{'error':'요청 형식이 올바르지 않습니다.'})
        except Exception:return self.send(503,{'error':'조치를 확인할 수 없습니다. 활동 기록과 공유기 상태를 확인하세요.'})


def serve(app,port):
    server=ThreadingHTTPServer(('127.0.0.1',port),Handler)
    server.daemon_threads=True
    server.app=app
    if app is not None:app.port=server.server_port
    return server


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state',type=Path,default=Path.home()/'nids-lab/physical-camera')
    parser.add_argument('--camera',default='192.168.219.184')
    parser.add_argument('--port',type=int,default=8765)
    parser.add_argument('--demo',action='store_true')
    parser.add_argument('--no-video',action='store_true')
    parser.add_argument('--command-file',type=Path)
    args=parser.parse_args()
    command=json.loads(args.command_file.read_text()) if args.command_file else None
    # Reserve the port before touching operator tokens or starting remote workers.
    server=serve(None,args.port)
    try:app=Console(args.state,args.camera,demo=args.demo,video=not args.no_video,command=command)
    except Exception:
        server.server_close()
        raise
    server.app=app
    app.port=server.server_port
    pidfile=app.output/'server.pid'
    pidfile.write_text(str(os.getpid()))
    os.chmod(pidfile,0o600)
    launch=app.output/'launch_url'
    launch.write_text(f'http://127.0.0.1:{args.port}/operator/{app.ticket}')
    os.chmod(launch,0o600)
    def stop(signum,frame):
        threading.Thread(target=server.shutdown,daemon=True).start()
    signal.signal(signal.SIGTERM,stop);signal.signal(signal.SIGINT,stop)
    print(f'Local: http://127.0.0.1:{args.port}',flush=True)
    try:server.serve_forever()
    finally:
        server.server_close();app.close()
        if pidfile.exists() and pidfile.read_text()==str(os.getpid()):pidfile.unlink()
