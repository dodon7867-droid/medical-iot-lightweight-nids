"""Owned KIT fixtures verify response policy; not ML attack effectiveness."""
from pathlib import Path
import json,subprocess,time,re
S=Path.home()/'nids-lab/wbs9-integration';R=Path(__file__).resolve().parents[2];ssh=json.loads((S/'ssh.json').read_text())
assert '2224'in ssh and ssh[-1]=='root@127.0.0.1'
for role in ['router','camera','admin','remote']:
    pid=(S/'run'/f'{role}.pid').read_text().strip();cmd=(Path('/proc')/pid/'cmdline').read_bytes()
    assert ('medsec-wbs9-'+role).encode()in cmd and str(S/f'{role}.raw').encode()in cmd
checks=[]
def remote(script):return subprocess.check_output(ssh+['sh -s'],input=script,text=True,timeout=15)
def state():return json.loads(remote('cat /tmp/nids/state.json'))
def events():return [json.loads(x)for x in remote('cat /tmp/nids/events.jsonl').splitlines()]
def feed(src,label,case,dst='10.0.30.21'):
    row={'ts':int(time.time()),'src':src,'dst':dst,'dport':21,'label':label,'why':{'wbs16_fixture':case}}
    remote("printf '%s\\n' '"+json.dumps(row,separators=(',',':'))+"' | /opt/nids-response/responder");time.sleep(1.3)
def release(ip):remote("printf '%s\\n' '"+json.dumps({'op':'release','ip':ip})+"' | /opt/nids-response/responder");time.sleep(1.3)
def passed(name):checks.append({'check':name,'passed':True});print('PASS '+name,flush=True)
def probe(role,status,after):
    end=time.monotonic()+35
    while time.monotonic()<end:
        rows=re.findall(r'PROBE '+role+r' (OPEN|DENIED) ([0-9]+)',(S/f'{role}.serial.log').read_text(errors='replace'))
        if any(s==status and int(t)>after for s,t in rows):return
        time.sleep(.5)
    raise AssertionError('Missing actual VM probe: '+role+' '+status)
assert state().get('policy_version')==16
assert not state()['held'],'Preserve preexisting operator/test holds'
report={'scope':'fixture response policy, not learned attack detection','checks':checks,'main_modified':False,'physical_policy_installed':False}
try:
    feed('203.0.113.7','Recon',101)
    row=[e for e in events()if e.get('why',{}).get('wbs16_fixture')==101][-1]
    assert row['action']=='alert' and row['qualified']is False and row['notify']is False and not state()['held']
    passed('First model candidate is retained in events.jsonl with notify=false and qualified=false')
    for n,label in enumerate(['Lateral movement','Lateral movement','Exfiltration','Exfiltration']):feed('203.0.113.50',label,102+n)
    rows=[e for e in events()if 102<=e.get('why',{}).get('wbs16_fixture',0)<=105]
    assert len(rows)==4 and all(e['action']=='alert' for e in rows) and not state()['held']
    assert '203.0.113.50'not in state()['stage_state']
    passed('External lateral/exfiltration verdicts alert only and never add internal stages')
    t=int(remote('date +%s'));probe('admin','OPEN',t-15);probe('remote','OPEN',t-15)
    feed('10.0.30.21','Off-profile',106,dst='203.0.113.50')
    remote("nft get element inet nids quarantine '{ 10.0.30.21 }' >/dev/null")
    row=[e for e in events()if e.get('why',{}).get('wbs16_fixture')==106][-1]
    assert row['action']=='quarantine' and row['stage']=='명세 밖' and row['qualified']is True
    passed('One camera-origin Off-profile event produces real kernel quarantine without a model streak')
    probe('remote','DENIED',t);probe('admin','DENIED',t)
    passed('Actual KIT clients lose virtual camera TCP replies while that virtual camera is quarantined')
    release('10.0.30.21');t=int(remote('date +%s'));probe('admin','OPEN',t);probe('remote','OPEN',t)
    passed('Explicit camera release restores both actual KIT client connections')
finally:
    release('203.0.113.7');release('203.0.113.50');release('10.0.30.21')
    report['holds_after_cleanup']=len(state()['held']);report['state_version']=state().get('policy_version')
    dest=S/'wbs16_policy_acceptance.json';dest.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
assert report['holds_after_cleanup']==0
print(json.dumps({'passed':len(checks),'report':str(dest),'holds_after':0}))
