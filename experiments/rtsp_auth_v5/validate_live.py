"""One post-deployment smoke check; never feeds tuning or selection."""
from pathlib import Path
import json,secrets,sys,time,urllib.request
R=Path(__file__).resolve().parents[2];S=Path.home()/'nids-lab/physical-camera'
sys.path.insert(0,str(R/'deploy/auth'));from rtsp_auth import describe
def state():return json.load(urllib.request.urlopen('http://127.0.0.1:8765/api/state',timeout=8))
def health():
    s=state();assert s['videos']['admin']['live'],'Normal video is not live'
    assert not s['blocks'],'Existing operator blocks must be preserved'
    assert s['auth']['rtsp_model']['enabled'],'Qualified authentication model is not active'
    return s
before=health();identity=before['auth']['rtsp_model']['model_id']
c=json.loads((S/'rtsp_credentials.json').read_text());camera=(S/'camera_ip').read_text().strip()
bad='known-invalid-smoke-'+secrets.token_urlsafe(16)
time.sleep(12);checks={}
for name,ops in [('typo_then_success',['bad','good']),('repeated_invalid',['bad']*6)]:
    health();start=time.time()
    for op in ops:
        r=describe(18555,camera,c['username'],c['password']if op=='good'else bad)
        assert r['authorized']==(op=='good');time.sleep(.35)
    final_attempt=time.monotonic();end=time.monotonic()+35
    while True:
        s=health();latest=[x for x in s['auth']['rtsp_model']['latest']if x['src']=='203.0.113.50' and x['received_at']>=start]
        if latest:break
        if time.monotonic()>end:raise TimeoutError('Native episode result did not arrive')
        time.sleep(.5)
    x=latest[0];assert x['model_id']==identity and x['runtime']=='OpenWrt native C'
    assert x['features']['failure_count']==ops.count('bad') and x['features']['success_count']==ops.count('good')
    if name=='typo_then_success':assert x['prediction']!='guessing_pattern','False ML warning in recovery smoke'
    else:
        assert x['prediction']=='guessing_pattern','Repeated invalid smoke was not detected'
        events=[e for e in s['events']if e.get('origin')=='auth_model' and e.get('model_id')==identity and e['received_at']>=start]
        assert any(e['actionable'] for e in events),'No actionable learned-model event'
    checks[name]={'prediction':x['prediction'],'score':x['score'],'threshold':x['threshold'],'features':x['features'],
                  'observed_wait_after_final_attempt_s':time.monotonic()-final_attempt,'normal_video_live':True}
report={'model_id':identity,'actual_vm_gateway_logs':True,'native_openwrt_inference':True,'checks':checks,
        'normal_video_remained_live':health()['videos']['admin']['live'],'automatic_blocking':False,
        'live_smoke_used_for_tuning':False,'firewall_action_not_retested':True}
(R/'experiments/rtsp_auth_v5/results/live_smoke.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,indent=2))
