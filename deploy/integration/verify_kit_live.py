"""Opt-in verification of the isolated WBS9 KIT clones, never the physical profile."""
from pathlib import Path
import argparse,hashlib,json,re,subprocess,time

p=argparse.ArgumentParser(description=__doc__);p.add_argument('--apply',action='store_true');p.add_argument('--state',type=Path,default=Path.home()/'nids-lab/wbs9-integration');p.add_argument('--repo',type=Path,default=Path(__file__).resolve().parents[2]);a=p.parse_args()
if not a.apply:p.error('--apply is required: this exercises automatic blocking in dedicated KIT clones')
S=a.state;R=a.repo;ssh=json.loads((S/'ssh.json').read_text());checks=[]
assert ssh[0]=='ssh' and ssh[-1]=='root@127.0.0.1', 'Only the dedicated localhost KIT target is supported'
for role in ['router','camera','admin','remote']:
    pid=(S/'run'/(role+'.pid')).read_text().strip()
    command=(Path('/proc')/pid/'cmdline').read_bytes()
    assert ('medsec-wbs9-'+role).encode() in command and str(S/(role+'.raw')).encode() in command, 'Not the owned WBS9 clone process'
def remote(script,timeout=30):
    r=subprocess.run(ssh+['sh -s'],input=script,text=True,capture_output=True,timeout=timeout)
    if r.returncode:raise RuntimeError('KIT command failed ('+str(r.returncode)+'): '+r.stderr[-1500:])
    return r.stdout
def passed(name):checks.append({'check':name,'passed':True});print('PASS '+name,flush=True)
def state():return json.loads(remote('cat /tmp/nids/state.json'))
def feed(row):remote("printf '%s\\n' '"+json.dumps(row,separators=(',',':'))+"' | /opt/nids-response/responder");time.sleep(2)
def probes(role):
    return [(s,int(t)) for s,t in re.findall(r'PROBE '+role+r' (OPEN|DENIED) ([0-9]+)',(S/(role+'.serial.log')).read_text(errors='replace'))]
def wait_probe(role,desired,after,timeout=35):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        rows=probes(role)
        if any(s==desired and t>after for s,t in rows):return
        time.sleep(1)
    raise RuntimeError('Missing actual '+role+' '+desired+' probe after '+str(after))
report={'scope':'Actual native KIT VM functionality; fixture policy tests are not ML attack effectiveness','checks':checks,'physical_profile_modified':False,'source_branch':'codex/wbs9-response-integration','main_commit':subprocess.check_output(['git','-C',str(R),'rev-parse','origin/main'],text=True).strip(),'historical_failed_boot_attempt':'Initial forced TCG clones did not reach usable SSH; stopped, retained logs, restarted with available KVM','historical_initial_pipeline_attempt':'KIT image lacked timeout utility; first live attempt failed and was not counted as pass. Replaced with PID-scoped SIGTERM and FIFO drain.'}
report['response_source_sha256']=json.loads((R/'deploy/response/SOURCE_MANIFEST.json').read_text())['sha256']
try:
    remote("set -eu\ntest ! -e /sys/class/net/eth6\nip -o -4 addr show eth2 | grep -q '10.0.30.1/'\ntest -f /opt/nids-response/controller.uc\n/etc/init.d/nids-response running\n/etc/init.d/nids-profile running\nnft list table inet nids >/dev/null\nnft list table inet nids_profile >/dev/null\n")
    passed('Dedicated KIT topology guard; response/profile daemons and both nft tables active')
    remote('mkdir -p /opt/nids-detector')
    scp=['scp','-O']+ssh[1:-1]+[str(S/'build/flow_extractor'),str(S/'build/detector'),str(S/'build/gro_ctl'),str(R/'deploy/integration/run_response_pipeline.sh'),'root@127.0.0.1:/opt/nids-detector/']
    # scp uses uppercase -P for the SSH port option.
    scp[scp.index('-p')]='-P';subprocess.run(scp,check=True,capture_output=True)
    remote('chmod 755 /opt/nids-detector/*')
    hashes={n:hashlib.sha256((S/'build'/n).read_bytes()).hexdigest() for n in ['flow_extractor','detector','gro_ctl']}
    actual=remote('sha256sum /opt/nids-detector/flow_extractor /opt/nids-detector/detector /opt/nids-detector/gro_ctl')
    assert all(v in actual for v in hashes.values());report['native_binary_sha256']=hashes
    passed('OpenWrt-installed extractor and team-header detector hashes match SDK builds')
    now=int(remote('date +%s').strip());wait_probe('remote','OPEN',now-15);wait_probe('admin','OPEN',now-15)
    passed('Real remote and protected admin KIT VMs can reach virtual camera FTP before enforcement')
    t=int(remote('date +%s'));feed({'ts':t,'src':'203.0.113.50','dst':'10.0.30.21','dport':21,'label':'Benign'})
    fixture={'ts':t,'src':'203.0.113.50','dst':'10.0.30.21','dport':21,'label':'Recon','why':{'integration_fixture':1},'_qualified':True}
    feed(fixture);assert not state()['held']
    passed('Latest WBS7 first candidate cannot trigger a block or bypass streak with forged _qualified')
    feed({'ts':t,'src':'203.0.113.50','dst':'10.0.30.21','dport':21,'label':'Benign'});feed(fixture);assert not state()['held']
    passed('Benign verdict resets the source streak; one subsequent candidate remains unqualified')
    feed(fixture)
    if state().get('policy_version')==16:
        assert not state()['held'],'Same-stage repetition must remain alert-only under WBS16'
        passed('WBS16 same-stage repetition cannot block; distinct stages required')
        feed(dict(fixture,label='Login guess'))
    remote("nft get element inet nids blocklist '{ 203.0.113.50 }' >/dev/null")
    wait_probe('remote','DENIED',t);wait_probe('admin','OPEN',t)
    report['fixture_event']=[e for e in map(json.loads,remote('cat /tmp/nids/events.jsonl').splitlines()) if e.get('why',{}).get('integration_fixture')==1 and e['action']=='block'][-1]
    passed('Labeled fixture triggers tier3 external IP block; actual remote TCP denied while admin TCP continues')
    for _ in range(2):feed({'ts':int(remote('date +%s')),'src':'10.0.40.10','dst':'10.0.30.21','dport':21,'label':'Exfiltration','why':{'integration_fixture':2}})
    assert not any(x['ip']=='10.0.40.10' for x in state()['held'].values())
    passed('Protected admin source is not blocked even on an injected attack label')
    feed({'op':'release','ip':'203.0.113.50'});t=int(remote('date +%s'));wait_probe('remote','OPEN',t)
    passed('Manual responder release restores the actual remote KIT connection')
    # Real extractor output -> current frozen C headers -> actual responder inbox.
    before=state()['totals'].copy();before_lines=set(remote('cat /tmp/nids/events.jsonl').splitlines())
    script='''set -eu
set -o pipefail
work=/tmp/nids-wbs9-verify
mkdir -p "$work"
/opt/nids-detector/gro_ctl off eth0 eth1 eth2 eth3 eth4 >&2
test ! -e "$work/flows.pipe"
mkfifo "$work/flows.pipe"
(cat "$work/flows.pipe" | tee "$work/flows.csv" | /opt/nids-detector/detector --response-jsonl 2>"$work/detector.log" | tee "$work/verdicts.jsonl" | /opt/nids-response/responder) &
pipeline=$!
/opt/nids-detector/flow_extractor --live-multi eth0 eth1 eth2 eth3 eth4 >"$work/flows.pipe" 2>"$work/extractor.log" &
extractor=$!
trap 'kill -TERM "$extractor" "$pipeline" 2>/dev/null || true; rm -f "$work/flows.pipe"' EXIT
sleep 35
kill -TERM "$extractor"
wait "$extractor"
wait "$pipeline"
rm -f "$work/flows.pipe"
trap - EXIT
'''
    remote(script,timeout=80);time.sleep(3)
    raw=remote('cat /tmp/nids-wbs9-verify/verdicts.jsonl');rows=[json.loads(x) for x in raw.splitlines() if x.strip()];after=state()['totals']
    assert len(rows)>0,'No real native Flow prediction; cannot claim pipeline execution'
    assert all(set(r)=={'ts','src','dst','dport','proto','label','why'} and len(r['why'])==7 for r in rows)
    assert after['verdicts']-before['verdicts']>=len(rows) and after['rejected']==before['rejected']
    report['live_pipeline']={'native_flow_verdicts':len(rows),'controller_verdict_delta':after['verdicts']-before['verdicts'],'controller_reject_delta':after['rejected']-before['rejected'],'labels':{label:sum(r['label']==label for r in rows) for label in sorted({r['label']for r in rows})},'automatic_actions_delta':after['actions']-before['actions'],'schema_features':7,'head_count':3,'accuracy_measured':False}
    prior={};regressions=0
    for r in rows:
        if r['src'] in prior and r['ts']<prior[r['src']]:regressions+=1
        prior[r['src']]=r['ts']
    report['live_pipeline']['per_source_timestamp_regressions']=regressions
    report['live_pipeline']['automatic_action_events']=[e for line in remote('cat /tmp/nids/events.jsonl').splitlines() if line not in before_lines for e in [json.loads(line)] if e['action'] in ['block','quarantine'] and 'integration_fixture' not in e['why']]
    report['live_pipeline']['traffic_intent']='Harness generated legitimate TCP service reachability probes; background VM traffic is possible. No attack scenario or independent per-packet labels were supplied.'
    (S/'native_verdicts.jsonl').write_text(raw);(S/'native_verdicts.jsonl').chmod(0o600)
    passed('Real live KIT packets traverse extractor -> three frozen C heads -> response JSONL -> running controller')
    report['wbs7_final_policy_aligned']=True
    report['qualification']='WBS7 and WBS16 response integration verified with explicit fixtures; independent ML attack accuracy remains separate'
finally:
    try:
        feed({'op':'release','ip':'all'});report['active_holds_after_cleanup']=len(state()['held'])
    except Exception as error:report['cleanup_error']=type(error).__name__
    report['finished_at_unix']=time.time();(S/'acceptance.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
print(json.dumps({'passed':len(checks),'report':str(S/'acceptance.json'),'live_pipeline':report.get('live_pipeline'),'cleanup_holds':report.get('active_holds_after_cleanup')}),flush=True)
