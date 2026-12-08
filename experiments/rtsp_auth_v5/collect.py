"""Collect locked, labelled auth episodes through actual owned VM/camera paths.

No password search: controlled invalid credentials and the known saved account.
Raw rows remain private. Published examples contain only nine numeric features.
"""
from pathlib import Path
import argparse,hashlib,json,os,random,secrets,signal,socket,subprocess,sys,time,urllib.request
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--apply',action='store_true');p.add_argument('--private',type=Path,default=Path.home()/'nids-lab/model-study/rtsp-auth-v5');a=p.parse_args()
if not a.apply:p.error('--apply explicitly authorizes the controlled camera-login collection')
ROOT=Path(__file__).resolve().parents[2];STATE=Path.home()/'nids-lab/physical-camera';PRIVATE=a.private;PUBLIC=ROOT/'experiments/rtsp_auth_v5'
sys.path[:0]=[str(ROOT/'deploy/auth'),str(ROOT/'deploy/physical-camera')]
from rtsp_auth import describe,read_response
from rtsp_episode import FEATURES,summarize
from prepare_disk import prepare
assert subprocess.check_output(['git','-C',str(ROOT),'branch','--show-current'],text=True).strip()=='physical-camera-nids'
PRIVATE.mkdir(parents=True,exist_ok=True,mode=0o700);PUBLIC.mkdir(parents=True,exist_ok=True)
if (PRIVATE/'dataset.json').exists():raise SystemExit('Completed dataset exists; do not overwrite or rerun a used holdout')
camera=(STATE/'camera_ip').read_text().strip();credentials=json.loads((STATE/'rtsp_credentials.json').read_text());rng=random.Random(17)
train_normal=['valid1','valid1','valid1','valid3','valid3','typo1_good','typo1_good','typo3_good','typo3_good','challenge3','challenge3','typo1_only']
train_attack=['bad4','bad4','bad4','bad6','bad6','bad6','slow4','slow4','vary4','vary4','bad6_good','bad6_good']
groups={'train':(train_normal,train_attack),'validation':(['valid2','typo2_good','typo3_good','challenge4'],['bad5','slow5','vary5','bad5_good']),
        'holdout':(['valid1','valid5','typo1_only','typo2_good','typo4_good','challenge4'],['bad5','bad7','slow4','vary6','bad5_good','bad7_good'])}
protocol=[]
for split,(normal,attack) in groups.items():
    items=[(x,'normal')for x in normal]+[(x,'controlled_guess')for x in attack];rng.shuffle(items)
    for profile,label in items:
        protocol.append({'episode_id':f'ep{len(protocol)+1:03}','split':split,'profile':profile,'label':label,'interattempt_jitter':rng.uniform(-.05,.05)})
plan={'version':1,'features':FEATURES,'episode_inactivity_seconds':10,'minimum_idle_gap_seconds':11,'seed':17,'protocol':protocol,'training_client_disjoint_from_holdout':True,
      'labels_from_predeclared_scenarios':True,'max_failed_auth_attempts':sum(int(''.join(c for c in r['profile']if c.isdigit()))for r in protocol if r['profile'].startswith(('bad','slow','vary','typo'))),
      'camera_or_credentials_modified':False,'raw_video_recorded':False,'scope':'one camera, one router, train and held-out client VM paths; no intent or clinical generalization'}
raw_plan=json.dumps(plan,sort_keys=True,indent=2)+'\n';plan_path=PUBLIC/'collection_plan.json'
if plan_path.exists():assert plan_path.read_text()==raw_plan,'Locked collection protocol differs'
else:plan_path.write_text(raw_plan)
digest=hashlib.sha256(raw_plan.encode()).hexdigest();(PRIVATE/'collection.lock.json').write_text(json.dumps({'plan_sha256':digest,'created_at_unix':time.time()})+'\n')
ssh=['ssh','-i',str(STATE/'id_ed25519'),'-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','StrictHostKeyChecking=accept-new','-o','UserKnownHostsFile='+str(STATE/'known_hosts'),'-o','ConnectTimeout=4','-p','2223','root@127.0.0.1']
def remote(cmd):return subprocess.run(ssh+[cmd],text=True,capture_output=True,check=True,timeout=12).stdout
def api():
    with urllib.request.urlopen('http://127.0.0.1:8765/api/state',timeout=8) as r:return json.load(r)
def rows():
    result=[]
    for line in remote('tail -n 700 /tmp/medsec-auth/events.jsonl').splitlines():
        try:result.append(json.loads(line))
        except ValueError:pass
    return result
def healthy():
    s=api()
    if not s['videos']['admin']['live']:raise RuntimeError('Normal video is not live; preserve data and stop collection')
    if any(b['src']in ['203.0.113.7','203.0.113.50']for b in s['blocks']):raise RuntimeError('An operator block is active on a collection client; never clear it implicitly')
def challenge(port):
    with socket.create_connection(('127.0.0.1',port),timeout=3) as s:
        s.settimeout(4);s.sendall(f'DESCRIBE rtsp://{camera}/ch0_0.h264 RTSP/1.0\r\nCSeq: 1\r\nAccept: application/sdp\r\n\r\n'.encode());status,_=read_response(s);assert status==401
def operations(profile):
    count=int(''.join(c for c in profile if c.isdigit()))
    if profile.startswith('valid'):return ['good']*count
    if profile.startswith('challenge'):return ['challenge']*count
    return ['bad']*count+(['good']if profile.endswith('_good')else[])
pid=None;episodes=[];started=time.monotonic();bad='known-invalid-'+secrets.token_urlsafe(18);rawfile=PRIVATE/'raw_episodes.jsonl'
try:
    end=time.monotonic()+60
    while True:
        try:healthy();break
        except RuntimeError:
            if time.monotonic()>end:raise
            time.sleep(1)
    folder=PRIVATE/'client';folder.mkdir(exist_ok=True);disk=folder/'attacker.raw';startup=folder/'attacker.start'
    startup.write_text('#!/bin/sh\nip link set eth1 up\nip addr add 10.0.90.15/24 dev eth1\n/usr/local/bin/medsec-camera-relay '+camera+' 203.0.113.7 10.0.90.15 rtsp-study 21600 >>/dev/ttyS0 2>&1 &\nexit 0\n')
    if not disk.exists():prepare(Path.home()/'nids-lab/lab-v1/attacker.qcow2',disk,'attacker',startup,[(STATE/'build/tcp_relay','/usr/local/bin/medsec-camera-relay',0o755)])
    # Only a new study-owned clone is started. It never takes over an existing VM.
    with socket.socket() as test:
        if test.connect_ex(('127.0.0.1',18556))==0:raise RuntimeError('Attacker control port is already in use')
    accel=['-enable-kvm']if os.access('/dev/kvm',os.W_OK)else['-accel','tcg'];pidfile=folder/'client.pid'
    subprocess.run(['qemu-system-x86_64','-name','medsec-rtsp-study-attacker',*accel,'-m','192','-smp','1','-display','none','-daemonize','-pidfile',str(pidfile),'-chardev',f'socket,id=s,path={folder}/serial.sock,server=on,wait=off,logfile={folder}/serial.log','-serial','chardev:s','-drive',f'file={disk},format=raw','-netdev','socket,id=wan,mcast=230.0.0.2:10002,localaddr=127.0.0.1','-device','e1000,netdev=wan,mac=52:54:00:00:71:17','-netdev','user,id=ctl,net=10.0.90.0/24,restrict=on,ipv6=off,hostfwd=tcp:127.0.0.1:18556-10.0.90.15:8554','-device','e1000,netdev=ctl,mac=52:54:00:fe:90:17'],check=True)
    pid=int(pidfile.read_text());end=time.monotonic()+150
    while True:
        try:challenge(18556);break
        except (OSError,ValueError,AssertionError):
            if time.monotonic()>end:raise RuntimeError('Study client readiness timeout')
            time.sleep(2)
    print('[COLLECTION_LOCKED] '+digest,flush=True);time.sleep(11)
    for number,spec in enumerate(protocol,1):
        if time.monotonic()-started>1500:raise TimeoutError('25-minute collection hard timeout')
        healthy();port,src=(18555,'203.0.113.50')if spec['split']=='holdout'else(18556,'203.0.113.7')
        previous={r['id']for r in rows()};ops=operations(spec['profile']);expected_failures=expected_successes=0
        for k,op in enumerate(ops):
            if op=='challenge':challenge(port)
            else:
                user=credentials['username']if not spec['profile'].startswith('vary')else'controlled-rtsp-'+str(k)
                response=describe(port,camera,user,credentials['password']if op=='good'else bad)
                assert response['authorized']==(op=='good'),'Observed authentication differs from the fixed scenario'
                expected_successes+=int(op=='good');expected_failures+=int(op=='bad')
            if k<len(ops)-1:time.sleep((2.0 if spec['profile'].startswith('slow')else.3)+spec['interattempt_jitter'])
        time.sleep(11)
        observed=[r for r in rows()if r['id']not in previous and r['src']==src]
        values=summarize(observed)
        assert values[0]==expected_failures and values[1]==expected_successes,'Unexpected concurrent/omitted auth rows; episode is not trusted'
        assert int(remote("cut -d' ' -f1 /proc/uptime").split('.')[0])*1000-max(r['mono_ms']for r in observed)>=10000,'Native episode has not reached the idle boundary'
        episodes.append({'episode_id':spec['episode_id'],'split':spec['split'],'label':spec['label'],'values':values})
        with rawfile.open('a') as f:f.write(json.dumps({'episode_id':spec['episode_id'],'rows':observed})+'\n')
        rawfile.chmod(0o600)
        (PRIVATE/'collection.progress.json').write_text(json.dumps({'completed':number,'total':len(protocol),'phase':spec['split'],'elapsed_s':time.monotonic()-started})+'\n')
        print(f'[EPISODE {number}/44] {spec["split"]} {spec["profile"]} observed outcomes matched',flush=True)
    healthy();dataset={'schema_version':1,'features':FEATURES,'episodes':episodes,'provenance':{'collection_plan_sha256':digest,'raw_private_sha256':hashlib.sha256(rawfile.read_bytes()).hexdigest(),'episode_inactivity_seconds':10,'labels_from_predeclared_scenarios':True,'controlled_lab':True,'camera_count':1,'router_count':1,'client_vm_paths':2,'holdout_client_disjoint':True,'source_ips_users_times_in_features':False,'camera_configuration_modified':False,'raw_video_saved':False}}
    (PRIVATE/'dataset.json').write_text(json.dumps(dataset,indent=2)+'\n');(PRIVATE/'dataset.json').chmod(0o600)
    print('[COLLECTION_COMPLETED] 44 actual completed episodes; holdout not fitted or inspected',flush=True)
except Exception as error:
    (PRIVATE/'collection.failed.json').write_text(json.dumps({'error_type':type(error).__name__,'completed':len(episodes),'time':time.time()})+'\n');raise
finally:
    if pid:
        try:
            cmd=(Path('/proc')/str(pid)/'cmdline').read_bytes()
            if b'medsec-rtsp-study-attacker' in cmd and str(disk).encode()in cmd:os.kill(pid,signal.SIGTERM)
        except FileNotFoundError:pass
