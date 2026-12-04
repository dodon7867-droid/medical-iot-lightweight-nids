"""Read-only proof that the live model/extractor execute in the dedicated OpenWrt VM."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time
import urllib.request

STATE=Path(os.environ.get('STATE_DIR',str(Path.home()/'nids-lab/physical-camera')))
command=json.loads((STATE/'console/live_command.json').read_text())
host=command['start'].index('root@127.0.0.1');ssh=command['start'][:host+1]
work=re.search(r'/tmp/medsec-console-[A-Za-z0-9]+',' '.join(command['start'])).group()
assert work.startswith('/tmp/medsec-console-')
script=r'''set -eu
. /etc/openwrt_release
printf 'distribution\t%s\n' "$DISTRIB_ID"
printf 'release\t%s\n' "$DISTRIB_RELEASE"
printf 'architecture\t%s\n' "$(uname -m)"
printf 'memory_kib\t%s\n' "$(awk '/MemTotal/{print $2}' /proc/meminfo)"
for role in detector extractor; do
  pid=$(cat WORK/$role.pid)
  kill -0 "$pid"
  printf '%s_pid\t%s\n' "$role" "$pid"
  exe=$(readlink /proc/$pid/exe)
  printf '%s_exe\t%s\n' "$role" "$exe"
  printf '%s_sha256\t%s\n' "$role" "$(sha256sum "$exe" | awk '{print $1}')"
done
printf 'auth_gateway_sha256\t%s\n' "$(sha256sum /opt/medsec-auth/auth_gateway | awk '{print $1}')"
printf 'auth_gateway_running\t%s\n' "$(pidof auth_gateway | wc -w)"
'''.replace('WORK',work)
result=subprocess.run(ssh+['sh -s'],input=script,text=True,capture_output=True,timeout=20,check=True)
remote=dict(line.split('\t',1) for line in result.stdout.splitlines() if '\t' in line)
assert remote['distribution']=='OpenWrt' and remote['architecture']=='x86_64'
for role,local in [('detector',STATE/'team-main-build/nids_detector_openwrt'),('extractor',STATE/'team-main-build/flow_extractor_openwrt'),('auth_gateway',STATE/'build/auth_gateway_openwrt')]:
    assert hashlib.sha256(local.read_bytes()).hexdigest()==remote[role+'_sha256']
assert int(remote['auth_gateway_running'])>0
qemu={}
for role in ('router','admin','remote'):
    pid=int((Path('/tmp/nidslab-physical-camera')/(role+'.pid')).read_text())
    args=(Path('/proc')/str(pid)/'cmdline').read_bytes().decode().split('\0')
    assert any('medsec-physical-'+role in item for item in args)
    memory=int(args[args.index('-m')+1]);qemu[role]={'running':True,'memory_mib':memory}
deadline=time.monotonic()+150
while True:
    with urllib.request.urlopen('http://127.0.0.1:8765/api/state',timeout=10) as response:snapshot=json.load(response)
    verdict=next((row for row in snapshot['verdicts'] if row.get('models')),None)
    if verdict:break
    if time.monotonic()>=deadline:raise AssertionError('No native model verdict observed; cannot claim ML execution')
    print('Waiting for a completed native Flow verdict...',flush=True);time.sleep(15)
assert snapshot['worker_status']=='capturing' and snapshot['capture']['mode']=='nat-client-edges'
assert snapshot['model']['n_features']==7 and len(verdict['models'])==3
report={'scope':'read-only live OpenWrt/QEMU execution and ABI provenance; not detection accuracy',
        'qemu':qemu,'openwrt':remote,'native_binary_hashes_match_host_build':True,
        'api_model_id':snapshot['model']['bundle_sha256'],'native_schema_features':7,'native_head_count':3,
        'observed_labels':{head['head']:head['label'] for head in verdict['models']},'captured_flow_count':snapshot['flows'],
        'camera_ip':snapshot['camera'],'auth_alert_mode':snapshot['auth']['alert_mode'],
        'school_hotspot_field_tested':False,'collected_at_unix':time.time()}
private=STATE/'results/vm_execution_proof.json';private.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n');private.chmod(0o600)
print(json.dumps({'verified':True,'actual_openwrt':remote['release'],'qemu_roles':list(qemu),'native_heads':3,'model_schema':7,'flows':snapshot['flows'],'school_field_tested':False}),flush=True)
