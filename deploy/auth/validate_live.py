"""Explicit lab-only acceptance test. Never prints or persists supplied credentials."""
import http.client
import json
import os
from pathlib import Path
import secrets
import sys
import time
import urllib.request
ROOT=Path(__file__).resolve().parents[2]
STATE=Path(os.environ.get('STATE_DIR',str(Path.home()/'nids-lab/physical-camera')))
sys.path[:0]=[str(ROOT/'deploy/dashboard'),str(ROOT/'deploy/auth')]
from rtsp_auth import describe
from video import VideoStream

checks=[];passive=None;active=None
token=(STATE/'console/session_token').read_text()
credentials=json.loads((STATE/'rtsp_credentials.json').read_text())
trial_cookie=None
def request(path,body=None,headers=None):
    conn=http.client.HTTPConnection('127.0.0.1',8765,timeout=20)
    h=headers or {}
    if body is not None:h={'Content-Type':'application/json',**h}
    conn.request('GET' if body is None else 'POST',path,None if body is None else json.dumps(body),h)
    response=conn.getresponse();data=response.read();kind=response.getheader('Content-Type');cookie=response.getheader('Set-Cookie');status=response.status;conn.close()
    if status!=200:raise AssertionError(f'HTTP {status} at {path}')
    return (json.loads(data) if kind.startswith('application/json') else data),kind,cookie
def state():return request('/api/state')[0]
def wait_image():
    end=time.monotonic()+15
    while time.monotonic()<end:
        if request('/api/video/remote.jpg',headers={'Cookie':trial_cookie})[1]=='image/jpeg':return
        time.sleep(.3)
    raise AssertionError('Authenticated video image unavailable')
def wait(predicate,label,timeout=40):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        s=state()
        if predicate(s):return s
        time.sleep(.5)
    raise AssertionError('Timeout: '+label)
def check(label,**evidence):
    checks.append({'check':label,'passed':True,**evidence});print('PASS',label,flush=True)
def login(correct=False,repeat=1):
    global trial_cookie
    body={'username':credentials['username'] if correct else 'trial-invalid',
          'password':credentials['password'] if correct else secrets.token_urlsafe(20),'repeat':repeat}
    bootstrap=request('/api/bootstrap')[0]
    _,_,cookie=request('/api/test/login',body,{'X-Test-Token':bootstrap['test_csrf']})
    trial_cookie=cookie.split(';')[0]
    return wait(lambda s:not s['auth']['busy'],'auth attempt',35)
def action(event,kind):
    return request('/api/action',{'event_id':event['id'],'action':kind,'ttl':300,'reason':'격리된 실습 환경 인증 접근 통제 검증'}, {'X-Operator-Token':token})[0]
def alert(s):return next((e for e in s['events'] if e.get('origin')=='auth_rule' and e['status']=='pending'),None)

try:
    s=wait(lambda s:s['videos']['admin']['live'] and s['auth']['reader_status']=='watching','normal video/log reader',60)
    assert not s['auth']['session_authorized'] and s['videos']['remote']['decoded_frames']==0
    assert request('/api/video/remote.jpg')[1]=='image/svg+xml'
    assert request('/api/video/admin.jpg')[1]=='image/svg+xml'
    check('initial trial black and anonymous HTTP cannot read normal or trial video')
    assert s['worker_status']=='capturing' and len(s['model']['bundle_sha256'])==64 and s['model']['n_features']==7
    assert s['model_assessment']['role']=='traffic_classifier' and s['auth']['alert_mode']=='rule_only'
    check('traffic model identity verified by native health; authentication warnings explicitly labeled as rules')
    assert not s['auth']['failures']
    first=time.monotonic();s=login(False,1)
    s=wait(lambda s:s['auth']['failures']>=1,'first failed auth')
    assert not alert(s) and not s['auth']['session_authorized']
    check('one wrong login logged but no alert; initial challenge excluded')
    s=login(False,1);s=login(False,1)
    s=wait(lambda s:bool(alert(s)),'three failures rule warning');active=alert(s)
    assert active['evidence_type']=='rule' and active['rule_id']=='auth_failures_3_in_60' and not active['model_qualified']
    check('three failed logins generate a rule warning, never misrepresented as traffic-model evidence',failure_count=active['failure_count'])
    admin=s['videos']['admin']['decoded_frames'];action(active,'block')
    s=login(True)
    s=wait(lambda s:any(r['result']=='access_blocked' and r.get('drop_packets_delta',0)>0 for r in s['auth']['logs']),'kernel drop log')
    assert not s['auth']['session_authorized'] and s['videos']['admin']['decoded_frames']>admin
    check('pre-auth IP block denies correct credentials; kernel drops logged; normal video continues')
    action(active,'unblock');active=None
    s=login(True);s=wait(lambda s:s['auth']['session_authorized'] and s['videos']['remote']['live'],'correct auth video')
    wait_image()
    assert request('/api/video/remote.jpg')[1]=='image/svg+xml'
    check('correct credentials open trial video; anonymous HTTP still black')
    # A separate real receiver proves that network enforcement works beyond UI hiding.
    passive=VideoStream('remote',18555,STATE,credentials=credentials.copy());passive.start()
    end=time.monotonic()+45
    while time.monotonic()<end and not passive.snapshot()['live']:time.sleep(.5)
    assert passive.snapshot()['live'];check('independent authenticated RTSP receiver obtains real frames')
    while time.monotonic()-first<32:time.sleep(.5)
    s=login(False,3);s=wait(lambda s:bool(alert(s)),'post-auth rule warning');active=alert(s)
    assert s['videos']['remote']['live']
    admin=s['videos']['admin']['decoded_frames'];action(active,'block')
    time.sleep(8);a=passive.snapshot()['decoded_frames'];time.sleep(3);b=passive.snapshot()['decoded_frames'];s=state()
    assert a==b and not passive.snapshot()['live']
    assert not s['auth']['session_authorized'] and s['videos']['admin']['decoded_frames']>admin
    assert request('/api/video/remote.jpg',headers={'Cookie':trial_cookie})[1]=='image/svg+xml'
    check('post-auth block stops independent receiver and revokes video cookie; normal stream continues',independent_frames_at_stop=b)
    # IDs are deliberately audited. Some lab accounts use an identical ID/PW;
    # exclude the known ID positions instead of misclassifying them as PW fields.
    sanitized=json.loads(json.dumps(s['auth']))
    for row in sanitized['logs']:
        assert 'password' not in row and 'Authorization' not in row
        if row.get('username')==credentials['username']:row['username']='[audited ID]'
    for row in sanitized['terminal']:
        row['message']=row['message'].replace('--id '+credentials['username']+' --password','--id [audited ID] --password')
    exported=json.dumps(sanitized,ensure_ascii=False)
    assert credentials['password'] not in exported and 'Authorization:' not in exported
    raw,kind,_=request('/api/auth/logs.jsonl',headers={'X-Operator-Token':token})
    assert kind.startswith('application/x-ndjson')
    rows=[json.loads(line) for line in raw.splitlines() if line]
    assert rows and any(row['result']=='auth_failure' for row in rows)
    for row in rows:
        assert 'password' not in row and 'Authorization' not in row
        if row.get('username')==credentials['username']:row['username']='[audited ID]'
    assert credentials['password'] not in json.dumps(rows)
    check('OpenWrt JSONL export works; no password field or Digest Authorization header')
finally:
    if passive:passive.close(clear=True)
    if active:
        try:action(active,'unblock')
        except Exception:pass
    report={'scope':'single physical camera isolated OpenWrt acceptance; no attack-accuracy benchmark','checks':checks,'completed_at':time.time()}
    target=STATE/'results/auth_acceptance.json';target.parent.mkdir(exist_ok=True);target.write_text(json.dumps(report,ensure_ascii=False,indent=2));target.chmod(0o600)
    print('Checks passed:',len(checks),flush=True)
