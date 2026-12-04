#!/usr/bin/env python3
"""Opt-in native connection-rule→HITL test, using 12 benign OPTIONS connections.

This validates a connection-count signal, NOT password-guess detection accuracy.
"""
import argparse
import json
from pathlib import Path
import socket
import time
import urllib.request


def run(state):
    token=(state/'console/session_token').read_text().strip()
    def api(path='/api/state',body=None):
        request=urllib.request.Request('http://127.0.0.1:8765'+path,
            data=json.dumps(body).encode() if body is not None else None,
            headers={'Content-Type':'application/json','X-Operator-Token':token})
        with urllib.request.urlopen(request,timeout=20) as response:return json.load(response)
    def wait_live():
        deadline=time.monotonic()+35
        while time.monotonic()<deadline:
            snapshot=api()
            if all(v['live'] for v in snapshot['videos'].values()):return snapshot
            time.sleep(1)
        raise AssertionError('Video streams not live')
    if api('/api/state').get('auth',{}).get('enabled'):
        raise SystemExit('Use deploy/auth/validate_live.py for explicit-auth camera acceptance.')
    output=state/'results'/time.strftime('native-review-%Y%m%dT%H%M%SZ',time.gmtime())
    output.mkdir(mode=0o700,parents=True)
    report={'started_at':time.time(),'requests':[],'meaning':'benign connection burst; no authentication-failure inference'}
    event=None
    def act(action):
        return api('/api/action',{'event_id':event['id'],'action':action,'ttl':25,
                                 'reason':'Authorized native connection-rule integration test'})
    try:
        before=wait_live();report['before']=before['videos']
        assert before['worker_status']=='capturing'
        for i in range(12):
            with socket.create_connection(('127.0.0.1',18555),timeout=4) as sock:
                sock.settimeout(4)
                sock.sendall(b'OPTIONS rtsp://192.168.219.184/ch0_0.h264 RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: MedSec-authorized-connection-check\r\n\r\n')
                reply=sock.recv(1024)
                assert reply.startswith(b'RTSP/1.0 '),'Unexpected RTSP reply'
                report['requests'].append({'at':time.time(),'status':reply.split(b'\r\n',1)[0].decode('ascii','replace')})
            time.sleep(1.5)
        deadline=time.monotonic()+155
        while time.monotonic()<deadline:
            snapshot=api()
            matches=[e for e in snapshot['events'] if e.get('origin')=='connection_rule' and
                     e['received_at']>=report['started_at'] and e['src']=='203.0.113.50' and
                     e['dst']=='192.168.219.184' and e['dport']==554 and not e['demo']]
            if matches:event=matches[0];break
            time.sleep(2)
        assert event is not None,'No native count-rule event observed within bounded wait'
        report['native_event']=event
        assert event['actionable'] and event['connection_count']>=10
        assert not api()['blocks'],'A prediction applied a firewall action without approval'
        stable=wait_live();report['before_block']=stable['videos']
        act('block');time.sleep(5)
        blocked0=api();time.sleep(8);blocked1=api()
        report['blocked_start']=blocked0['videos'];report['blocked_end']=blocked1['videos']
        assert blocked1['videos']['admin']['decoded_frames']>blocked0['videos']['admin']['decoded_frames']
        assert blocked1['videos']['admin']['reconnects']==stable['videos']['admin']['reconnects']
        assert blocked1['videos']['remote']['decoded_frames']==blocked0['videos']['remote']['decoded_frames']
        act('unblock');report['recovered']=wait_live()['videos']
        report['passed']=True
    except Exception as error:
        report['passed']=False;report['error']=str(error)
    finally:
        if event:
            try:act('unblock')
            except Exception as error:report['cleanup_error']=str(error)
        report['finished_at']=time.time()
        (output/'native_review.json').write_text(json.dumps(report,indent=2))
        print(json.dumps(report,indent=2),flush=True)
        print('Evidence:',output,flush=True)
    if not report['passed'] or report.get('cleanup_error'):raise SystemExit(1)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state',type=Path,default=Path.home()/'nids-lab/physical-camera')
    parser.add_argument('--apply-lab-block',action='store_true',required=True)
    args=parser.parse_args();run(args.state)
