#!/usr/bin/env python3
"""Read-only, finite benign-operation observation; never applies a firewall rule."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import time
import urllib.request


def observe(state,seconds):
    def read():
        with urllib.request.urlopen('http://127.0.0.1:8765/api/state',timeout=10) as response:return json.load(response)
    started=time.time();deadline=time.monotonic()+seconds
    output=state/'results'/time.strftime('soak-%Y%m%dT%H%M%SZ',time.gmtime())
    output.mkdir(mode=0o700,parents=True)
    first=read();samples=[];verdicts={};issues=[];last=first
    def save_partial():
        (output/'partial.json').write_text(json.dumps({'started_at':started,'samples':samples,'issues':issues},indent=2))
    while True:
        try:
            last=read()
            for event in last['verdicts']:
                if event['received_at']>=started:verdicts[event['id']]=event
            row={k:last[k] for k in ('at','worker_status','flows','raw_flags','alerts','invalid_messages','videos','blocks','firewall_error')}
            try:
                pid=int((state/'console/server.pid').read_text())
                resident=int((Path('/proc')/str(pid)/'statm').read_text().split()[1])
                row['console_rss_bytes']=resident*os.sysconf('SC_PAGE_SIZE')
            except (OSError,ValueError,IndexError):row['console_rss_bytes']=None
            samples.append(row)
            if last['worker_status']!='capturing':issues.append({'at':last['at'],'kind':'worker_not_capturing'})
            if last['blocks']:issues.append({'at':last['at'],'kind':'unexpected_active_block'})
            if last['firewall_error']:issues.append({'at':last['at'],'kind':'firewall_readback_error'})
            for role,video in last['videos'].items():
                if not video['live']:issues.append({'at':last['at'],'kind':'video_not_live','role':role})
        except Exception as error:
            issues.append({'at':time.time(),'kind':'snapshot_error','detail':str(error)})
        save_partial()
        remaining=deadline-time.monotonic()
        if remaining<=0:break
        time.sleep(min(5,remaining))
    groups={}
    for event in verdicts.values():
        key=f"{event['src']}->{event['dst']}:{event['dport']}/{event['proto']}"
        group=groups.setdefault(key,{'flows':0,'raw_flags':0,'behaviors':Counter()})
        group['flows']+=1;group['raw_flags']+=bool(event['raw_flag']);group['behaviors'][event['behavior']]+=1
    continuity={role:{'frames_delta':last['videos'][role]['decoded_frames']-initial['decoded_frames'],
                      'reconnects_delta':last['videos'][role]['reconnects']-initial['reconnects']}
                for role,initial in first['videos'].items()}
    rss=[r['console_rss_bytes'] for r in samples if r.get('console_rss_bytes') is not None]
    report={'started_at':started,'finished_at':time.time(),'requested_seconds':seconds,'samples':len(samples),
            'capture':first.get('capture',{'mode':'legacy-unverified'}),
            'model_bundle_sha256':first.get('model',{}).get('bundle_sha256'),
            'n_features':first.get('model',{}).get('n_features'),
            'context_flows_start':first.get('context_flows'),'context_flows_end':last.get('context_flows'),
            'context':'known benign lab operation; no attack ground truth or model selection',
            'first':{k:first[k] for k in ('flows','raw_flags','alerts','invalid_messages')},
            'last':{k:last[k] for k in ('flows','raw_flags','alerts','invalid_messages')},
            'unique_verdicts':len(verdicts),'groups':groups,'video_continuity':continuity,'issues':issues,
            'console_rss_first_bytes':rss[0] if rss else None,'console_rss_max_bytes':max(rss) if rss else None,
            'console_rss_last_bytes':rss[-1] if rss else None,
            'passed':not issues and all(v['frames_delta']>0 and v['reconnects_delta']==0 for v in continuity.values())}
    (output/'report.json').write_text(json.dumps(report,indent=2))
    with (output/'verdicts.jsonl').open('w') as target:
        for row in verdicts.values():target.write(json.dumps(row)+'\n')
    print(json.dumps(report,indent=2),flush=True)
    print('Evidence:',output,flush=True)
    if not report['passed']:raise SystemExit(1)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state',type=Path,default=Path.home()/'nids-lab/physical-camera')
    parser.add_argument('--seconds',type=int,default=1800)
    args=parser.parse_args()
    if not 60<=args.seconds<=21600:parser.error('--seconds must be 60..21600')
    observe(args.state,args.seconds)
