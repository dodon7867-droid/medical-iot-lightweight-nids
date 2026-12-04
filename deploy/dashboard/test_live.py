#!/usr/bin/env python3
"""Explicit opt-in integration test: modifies only the lab remote→camera:554 rule."""
import argparse
import json
from pathlib import Path
import time
import urllib.error
import urllib.request


def run(state,url):
    token=(state/'console/session_token').read_text().strip()
    def api(path,body=None):
        data=json.dumps(body).encode() if body is not None else None
        request=urllib.request.Request(url+path,data=data,headers={'Content-Type':'application/json','X-Operator-Token':token})
        try:
            with urllib.request.urlopen(request,timeout=20) as response:return json.load(response)
        except urllib.error.HTTPError as error:
            # API errors contain no credentials, unlike RTSP transport errors.
            raise RuntimeError(f'HTTP {error.code}: '+error.read().decode()) from None
    if api('/api/state').get('auth',{}).get('enabled'):
        raise SystemExit('Use deploy/auth/validate_live.py for explicit-auth camera acceptance.')
    result={'started_at':time.time(),'kind':'authorized synthetic-event / real-video integration','samples':{}}
    def sample(name):
        snapshot=api('/api/state')
        result['samples'][name]={k:snapshot[k] for k in ['at','worker_status','flows','raw_flags','alerts','invalid_messages','videos','blocks','firewall_error']}
        return snapshot
    def wait_live(timeout=35):
        deadline=time.monotonic()+timeout
        while time.monotonic()<deadline:
            snapshot=api('/api/state')
            if all(snapshot['videos'][x]['live'] for x in ('admin','remote')):return snapshot
            time.sleep(1)
        raise AssertionError('Both real video streams did not become live')
    event=None
    try:
        wait_live()
        baseline0=sample('baseline_start');time.sleep(8);baseline1=sample('baseline_end')
        for role in ('admin','remote'):
            assert baseline1['videos'][role]['decoded_frames']>baseline0['videos'][role]['decoded_frames'],role+' baseline frames did not grow'
            assert baseline1['videos'][role]['reconnects']==baseline0['videos'][role]['reconnects'],role+' baseline unstable'
        event=api('/api/demo-event',{})
        def act(action,ttl=30):
            return api('/api/action',{'event_id':event['id'],'action':action,'ttl':ttl,'reason':'Authorized selective video integration test'})
        act('block')
        time.sleep(5);blocked0=sample('blocked_after_grace');time.sleep(8);blocked1=sample('blocked_end')
        assert len(blocked1['blocks'])==1,'Kernel block readback missing'
        assert blocked1['videos']['admin']['decoded_frames']>blocked0['videos']['admin']['decoded_frames'],'Admin frames stopped'
        assert blocked1['videos']['admin']['reconnects']==baseline0['videos']['admin']['reconnects'],'Admin reconnected during selective block'
        assert blocked1['videos']['remote']['decoded_frames']==blocked0['videos']['remote']['decoded_frames'],'Remote kept decoding during block'
        act('unblock');wait_live();time.sleep(3);sample('recovered')
        act('block',6)
        deadline=time.monotonic()+18
        expired=False
        while time.monotonic()<deadline:
            snapshot=api('/api/state')
            current=next(e for e in snapshot['events'] if e['id']==event['id'])
            if current['status']=='expired' and not snapshot['blocks']:
                expired=True;break
            time.sleep(1)
        assert expired,'Kernel TTL expiry was not reflected by console'
        wait_live();time.sleep(3);sample('ttl_recovered')
        result['passed']=True
    except Exception as error:
        result['passed']=False
        result['error']=str(error)
    finally:
        if event:
            try:api('/api/action',{'event_id':event['id'],'action':'unblock','reason':'Integration test cleanup'})
            except Exception as error:result['cleanup_error']=str(error)
        result['finished_at']=time.time()
        output=state/'results'/time.strftime('console-%Y%m%dT%H%M%SZ',time.gmtime())
        output.mkdir(parents=True,mode=0o700)
        (output/'integration.json').write_text(json.dumps(result,indent=2))
        print(json.dumps({'passed':result['passed'],'error':result.get('error'),'output':str(output),'samples':result['samples']},indent=2),flush=True)
    if not result['passed'] or result.get('cleanup_error'):raise SystemExit(1)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state',type=Path,default=Path.home()/'nids-lab/physical-camera')
    parser.add_argument('--url',default='http://127.0.0.1:8765')
    parser.add_argument('--apply-lab-block',action='store_true',required=True)
    args=parser.parse_args()
    if args.url!='http://127.0.0.1:8765':parser.error('Only the local lab console is allowed')
    run(args.state,args.url)
