"""Opt-in real-camera recovery acceptance; modifies only the dedicated test IP."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import time

STATE=Path(os.environ.get('STATE_DIR',str(Path.home()/'nids-lab/physical-camera')))
token=(STATE/'console/session_token').read_text();checks=[];active=None
def request(path,body=None,headers=None):
    connection=http.client.HTTPConnection('127.0.0.1',8765,timeout=20)
    h={'Content-Type':'application/json',**(headers or {})}
    connection.request('GET' if body is None else 'POST',path,None if body is None else json.dumps(body),h)
    response=connection.getresponse();raw=response.read();kind=response.getheader('Content-Type');cookie=response.getheader('Set-Cookie');status=response.status;connection.close()
    return status,(json.loads(raw) if kind.startswith('application/json') else raw),cookie,kind
def state():
    status,data,_,_=request('/api/state');assert status==200;return data
def post(path,body,headers=None):
    status,data,cookie,_=request(path,body,headers or {'X-Operator-Token':token});assert status==200,(path,status);return data,cookie
def wait(test,label,timeout=50):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        snapshot=state()
        if test(snapshot):return snapshot
        time.sleep(.3)
    raise AssertionError('Timeout: '+label)
def record(label):checks.append({'check':label,'passed':True});print('PASS',label,flush=True)
def recover_operator():
    code=(STATE/'console/recovery_code').read_text()
    csrf=request('/api/bootstrap')[1]['test_csrf']
    _,cookie=post('/api/operator/recover',{'code':code},{'X-Test-Token':csrf})
    assert cookie and 'HttpOnly' in cookie;return cookie.split(';')[0]
def block(action):post('/api/action',{'event_id':active['id'],'action':action,'reason':'격리된 실습 환경 복구 기능 검증','ttl':300})
try:
    s=wait(lambda s:s['videos']['admin']['live'] and s['auth']['reader_status']=='watching','normal video')
    assert not s['blocks'] and not s['auth']['busy']
    cookie=recover_operator()
    assert request('/api/bootstrap',headers={'Cookie':cookie})[1]['authenticated']
    assert request('/api/recovery/normal',{})[0]==403
    record('local private recovery code grants operator cookie; anonymous reconnect denied')
    model=s['auth']['model']['baseline_id'];baseline_failures=s['auth']['failures']
    post('/api/test/login',{'username':'recovery-trial-check','password':secrets.token_urlsafe(20),'repeat':3})
    s=wait(lambda s:not s['auth']['busy'] and s['auth']['failures']>=baseline_failures+3,'three failed trial attempts')
    active=next(e for e in s['events'] if e.get('origin')=='auth_ml' and e['status']=='pending');block('block')
    s=state();failures=s['auth']['failures'];alerts=s['auth']['alerts'];normal_frames=s['videos']['admin']['decoded_frames']
    for _ in range(3):request('/api/bootstrap',headers={'Cookie':cookie});s=state();time.sleep(.3)
    assert s['auth']['failures']==failures and s['auth']['alerts']==alerts and len(s['blocks'])==1
    assert s['videos']['admin']['decoded_frames']>normal_frames
    record('status refresh preserves failed-auth counts, alerts, active IP block and live normal video')
    csrf=request('/api/bootstrap',headers={'Cookie':cookie})[1]['csrf']
    began=time.monotonic();post('/api/recovery/normal',{}, {'Cookie':cookie,'X-CSRF-Token':csrf});assert time.monotonic()-began<2
    s=wait(lambda s:not s['recovery']['busy'] and s['recovery']['status']=='complete','normal receiver reconnect')
    assert s['videos']['admin']['live'] and s['videos']['remote']['decoded_frames']==0
    assert s['auth']['failures']==failures and s['auth']['alerts']==alerts and len(s['blocks'])==1
    assert s['auth']['model']['baseline_id']==model and any(e['id']==active['id'] for e in s['events'])
    record('normal receiver reconnect succeeds while trial block, alerts and frozen ML baseline remain')
    before=hashlib.sha256((STATE/'rtsp_credentials.json').read_bytes()).hexdigest();frames=s['videos']['admin']['decoded_frames']
    time.sleep(3.2)
    post('/api/recovery/normal',{'username':'recovery-invalid-normal','password':secrets.token_urlsafe(20)})
    s=wait(lambda s:not s['recovery']['busy'] and s['recovery']['status']=='credentials_rejected','rejected normal account')
    assert hashlib.sha256((STATE/'rtsp_credentials.json').read_bytes()).hexdigest()==before
    assert s['videos']['admin']['live'] and s['videos']['admin']['decoded_frames']>frames and len(s['blocks'])==1
    record('wrong normal camera credentials rejected without replacing saved account or interrupting live video')
    credentials=json.loads((STATE/'rtsp_credentials.json').read_text());time.sleep(3.2)
    post('/api/recovery/normal',credentials)
    s=wait(lambda s:not s['recovery']['busy'] and s['recovery']['status']=='complete','verified normal account save')
    assert (STATE/'rtsp_credentials.json').stat().st_mode&0o077==0
    assert s['videos']['admin']['live'] and len(s['blocks'])==1 and s['auth']['model']['baseline_id']==model
    record('camera-verified normal account saved privately; video recovers and block remains')
    old_cookie=cookie;cookie=recover_operator()
    assert not request('/api/bootstrap',headers={'Cookie':old_cookie})[1]['authenticated']
    assert request('/api/video/admin.jpg',headers={'Cookie':old_cookie})[3]=='image/svg+xml'
    assert request('/api/video/admin.jpg',headers={'Cookie':cookie})[3]=='image/jpeg'
    s=state();assert len(s['blocks'])==1 and s['auth']['alerts']==alerts
    assert request('/api/video/remote.jpg',headers={'Cookie':cookie})[3]=='image/svg+xml'
    record('operator session reissue revokes old cookie while camera auth, trial blackout and block remain')
    assert 'password' not in json.dumps(s['recovery']) and (STATE/'console/recovery_code').read_text() not in json.dumps(s)
    record('recovery status exposes no credentials or private operator recovery code')
finally:
    if active:
        try:block('unblock')
        except Exception:pass
    report={'scope':'single physical camera / dedicated OpenWrt recovery acceptance','checks':checks,'completed_at':time.time()}
    path=STATE/'results/recovery_acceptance.json';path.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n');path.chmod(0o600)
    print('Checks passed:',len(checks),flush=True)
