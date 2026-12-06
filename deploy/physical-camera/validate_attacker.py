"""Opt-in actual .7 attacker VM -> RTSP auth -> operator-approved IP enforcement.

Requires updated physical-profile gateway and console. Credentials stay private;
only numerical streaming/audit/enforcement evidence is written. No recording.
"""
from pathlib import Path
import argparse,hashlib,importlib.util,json,os,secrets,signal,socket,subprocess,sys,time,urllib.request,urllib.error

p=argparse.ArgumentParser(description=__doc__);p.add_argument('--apply',action='store_true');p.add_argument('--state',type=Path,default=Path.home()/'nids-lab/physical-camera');a=p.parse_args()
if not a.apply:p.error('--apply is required: starts an isolated attacker clone and exercises its camera-only block')
R=Path(__file__).resolve().parents[2];S=a.state
assert subprocess.check_output(['git','-C',str(R),'branch','--show-current'],text=True).strip()=='physical-camera-nids'
sys.path[:0]=[str(R/'deploy/dashboard'),str(R/'deploy/auth'),str(R/'deploy/physical-camera')]
from prepare_disk import prepare
from video import VideoStream
from rtsp_auth import describe,read_response
from firewall import Firewall
camera=(S/'camera_ip').read_text().strip();credentials=json.loads((S/'rtsp_credentials.json').read_text());checks=[];event=None;stream=None;pid=None
report={'scope':'Actual original-attacker-address .7 VM, not the .50 trial-role substitute; controlled access-control acceptance, not ML attack accuracy','source_ip':'203.0.113.7','camera_ip':camera,'checks':checks,'camera_configuration_modified':False,'raw_video_saved':False,'school_hotspot_field_tested':False}
def api(path='/api/state',data=None):
    headers={'Content-Type':'application/json'}
    if data is not None:headers['X-Operator-Token']=(S/'console/session_token').read_text().strip()
    req=urllib.request.Request('http://127.0.0.1:8765'+path,data=None if data is None else json.dumps(data).encode(),headers=headers)
    with urllib.request.urlopen(req,timeout=15) as r:return json.load(r)
def wait(predicate,seconds=50):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        s=api()
        if predicate(s):return s
        time.sleep(.3)
    raise AssertionError('Acceptance condition timed out')
def passed(name):checks.append({'check':name,'passed':True});print('PASS '+name,flush=True)
def action(kind):return api('/api/action',{'event_id':event['id'],'action':kind,'reason':'WBS11 dedicated original attacker VM acceptance','ttl':30})
try:
    baseline=wait(lambda s:s['videos']['admin']['live'] and not s['blocks']);normal0=baseline['videos']['admin']['decoded_frames']
    folder=S/'attacker-disks'/camera;folder.mkdir(parents=True,exist_ok=True);disk=folder/'attacker.raw';startup=folder/'attacker.start'
    startup.write_text('#!/bin/sh\nip link set eth1 up\nip addr add 10.0.90.15/24 dev eth1\n/usr/local/bin/medsec-camera-relay '+camera+' 203.0.113.7 10.0.90.15 attacker 21600 >>/dev/ttyS0 2>&1 &\nexit 0\n')
    if not disk.exists():prepare(Path.home()/'nids-lab/lab-v1/attacker.qcow2',disk,'attacker',startup,[(S/'build/tcp_relay','/usr/local/bin/medsec-camera-relay',0o755)])
    run=S/'attacker-run';run.mkdir(exist_ok=True);pidfile=run/'attacker.pid'
    if pidfile.exists():
        try:
            previous=int(pidfile.read_text());args=(Path('/proc')/str(previous)/'cmdline').read_bytes()
            if b'medsec-physical-attacker' in args:raise RuntimeError('An owned attacker VM is already running; stop it before repeating this acceptance')
        except FileNotFoundError:pass
    accel=['-enable-kvm']if os.access('/dev/kvm',os.W_OK)else['-accel','tcg']
    subprocess.run(['qemu-system-x86_64','-name','medsec-physical-attacker',*accel,'-m','256','-smp','1','-display','none','-daemonize','-pidfile',str(pidfile),'-chardev',f'socket,id=s,path={run}/attacker.sock,server=on,wait=off,logfile={run}/serial.log,logappend=on','-serial','chardev:s','-drive',f'file={disk},format=raw','-netdev','socket,id=wan,mcast=230.0.0.2:10002,localaddr=127.0.0.1','-device','e1000,netdev=wan,mac=52:54:00:00:71:07','-netdev','user,id=ctl,net=10.0.90.0/24,restrict=on,ipv6=off,hostfwd=tcp:127.0.0.1:18556-10.0.90.15:8554','-device','e1000,netdev=ctl,mac=52:54:00:fe:90:15'],check=True)
    pid=int(pidfile.read_text());report['attacker_qemu']={'name':'medsec-physical-attacker','source_disk_modified':False,'private_clone':True,'memory_mib':256}
    deadline=time.monotonic()+150
    while True:
        try:
            with socket.create_connection(('127.0.0.1',18556),timeout=2) as sock:
                sock.settimeout(3);sock.sendall(f'DESCRIBE rtsp://{camera}/ch0_0.h264 RTSP/1.0\r\nCSeq: 1\r\nAccept: application/sdp\r\n\r\n'.encode());status,_=read_response(sock)
            assert status==401;break
        except (OSError,ValueError,AssertionError):
            if time.monotonic()>deadline:raise AssertionError('Attacker VM RTSP readiness timeout')
            time.sleep(2)
    passed('Original .7 attacker VM reaches actual camera through OpenWrt; unauthenticated DESCRIBE receives401')
    bad=secrets.token_urlsafe(18)
    for _ in range(3):assert not describe(18556,camera,'controlled-attacker',bad)['authorized']
    s=wait(lambda s:any(e.get('origin')=='auth_rule' and e['src']=='203.0.113.7' and e['status']=='pending' for e in s['events']))
    event=next(e for e in s['events']if e.get('origin')=='auth_rule' and e['src']=='203.0.113.7' and e['status']=='pending')
    report['alert_origin']=event['origin'];assert any(r['src']=='203.0.113.7' and r['result']=='auth_failure' for r in s['auth']['logs'])
    passed('Actual .7 authentication failures are audited on OpenWrt and generate an explicitly labeled rule warning')
    assert describe(18556,camera,credentials['username'],credentials['password'])['authorized']
    stream=VideoStream('attacker',18556,S,credentials);stream.start();wait(lambda _:stream.snapshot()['live'])
    passed('Correct saved camera account permits actual attacker-VM video reception before blocking')
    firewall=Firewall(S,camera);before_drops=firewall.drop_counters();began=time.monotonic();action('block')
    wait(lambda s:any(b['src']=='203.0.113.7'for b in s['blocks']));report['operator_to_block_readback_ms']=(time.monotonic()-began)*1000
    wait(lambda _:not stream.snapshot()['live'],seconds=25);frozen=stream.snapshot()['decoded_frames'];time.sleep(2);assert stream.snapshot()['decoded_frames']==frozen
    s=api();assert s['videos']['admin']['live'] and s['videos']['admin']['decoded_frames']>normal0
    assert firewall.drop_counters()>before_drops
    passed('Approved camera-only .7 block stops an existing video stream; kernel drops increase and normal video continues')
    denied=False
    try:denied=not describe(18556,camera,credentials['username'],credentials['password'])['authorized']
    except (OSError,ValueError):denied=True
    assert denied;passed('Correct credentials cannot open a new attacker connection while the IP block is active')
    action('unblock');wait(lambda _:stream.snapshot()['live'] and stream.snapshot()['decoded_frames']>frozen,seconds=35)
    passed('Operator release restores actual attacker reception; protected normal receiver remains live')
finally:
    if event:
        try:action('unblock')
        except Exception:report['cleanup_action_error']=True
    if stream:stream.close(clear=True)
    if pid:
        try:
            args=(Path('/proc')/str(pid)/'cmdline').read_bytes()
            if b'medsec-physical-attacker' in args and str(disk).encode() in args:os.kill(pid,signal.SIGTERM)
        except FileNotFoundError:pass
    report['finished_at_unix']=time.time();s=api();report['normal_video_live_after']=s['videos']['admin']['live'];report['blocks_after']=len(s['blocks']);report['trial_frames_after']=s['videos']['remote']['decoded_frames']
    out=S/'results/original_attacker_acceptance.json';out.write_text(json.dumps(report,indent=2)+'\n');out.chmod(0o600)
print(json.dumps({'passed':len(checks),'normal_live':report['normal_video_live_after'],'blocks_after':report['blocks_after'],'raw_video_saved':False}),flush=True)
