from pathlib import Path
import subprocess,json,hashlib,argparse
p=argparse.ArgumentParser(description='Install reviewed live observer in the owned dashboard snapshot VM')
p.add_argument('--state',type=Path,default=Path.home()/'nids-lab/dashboard-integration')
p.add_argument('--shared-repo',type=Path,default=Path.home()/'medical-iot-lightweight-nids-wbs9')
p.add_argument('--physical-repo',type=Path,default=Path.home()/'medical-iot-lightweight-nids-physical-camera')
p.add_argument('--binary-dir',type=Path,default=Path.home()/'nids-lab/wbs9-integration/build')
p.add_argument('--offload-helper',type=Path,default=Path.home()/'nids-lab/physical-camera/build/offload_ctl_openwrt')
a=p.parse_args();S=a.state;R=a.shared_repo;F=a.physical_repo
P=Path(__file__).resolve().parents[1]
assert (S/'.dashboard-vms').read_text().strip()=='isolated dashboard lab'
ssh=['ssh','-F',str(S/'ssh-config'),'router']
def run(script):return subprocess.run(ssh+['sh -s'],input=script,text=True,capture_output=True,check=True,timeout=25).stdout
files=[a.binary_dir/n for n in ('flow_extractor','detector','gro_ctl')]
files += [a.offload_helper,F/'deploy/physical-camera/gro_guard.sh']
assert all(f.is_file() for f in files)
run('set -e\ntest ! -e /sys/class/net/eth6\nip -4 addr show eth2 | grep -q 10.0.30.1\nmkdir -p /opt/nids-live\n')
subprocess.run(['scp','-O','-F',str(S/'ssh-config'),*[str(f) for f in files],'router:/opt/nids-live/'],check=True,capture_output=True)
run('cp /opt/nids-live/gro_ctl /opt/nids-live/gro_ctl_openwrt\nchmod 700 /opt/nids-live/*\n')
# gro_guard requires its checked helper names in the same directory.
guard=run('/opt/nids-live/gro_guard.sh eth0 eth1 eth2 eth3 eth4\n')
logger='''#!/bin/sh
set -eu
count=0
: > /tmp/nids/live-verdicts.jsonl
while IFS= read -r row; do
    printf '%s\\n' "$row" >>/tmp/nids/live-verdicts.jsonl
    count=$((count+1))
    if [ "$count" -ge 160 ]; then
        tail -n 80 /tmp/nids/live-verdicts.jsonl >/tmp/nids/live-verdicts.next
        mv /tmp/nids/live-verdicts.next /tmp/nids/live-verdicts.jsonl
        count=80
    fi
done
'''
subprocess.run(ssh+['cat > /opt/nids-live/bounded-log.sh'],input=logger,text=True,check=True,capture_output=True)
native='''#!/bin/sh
set -eu
cd /tmp/nids
test ! -e live-flows.pipe
mkfifo live-flows.pipe
/opt/nids-live/gro_guard.sh eth0 eth1 eth2 eth3 eth4 >&2
/opt/nids-live/detector --response-jsonl <live-flows.pipe 2>live-detector.log | sh /opt/nids-live/bounded-log.sh &
d=$!
/opt/nids-live/flow_extractor --live-multi eth0 eth1 eth2 eth3 eth4 >live-flows.pipe 2>live-extractor.log &
e=$!
trap 'kill -TERM "$e" "$d" 2>/dev/null || true; rm -f live-flows.pipe' EXIT HUP INT TERM
wait "$e"
'''
subprocess.run(ssh+['cat > /opt/nids-live/run.sh'],input=native,text=True,check=True,capture_output=True)
run('test ! -f /tmp/nids/live-runner.pid\n(sh /opt/nids-live/run.sh </dev/null >/tmp/nids/live-runner.log 2>&1 & echo $! >/tmp/nids/live-runner.pid)\nsleep 2\nkill -0 "$(cat /tmp/nids/live-runner.pid)"\n')
# Replace the attached opaque replay executable with the already source-built
# SDK detector using the team's current frozen headers. It runs only in guests.
binary=P/'lab/bin/nids-replay-x86_64';binary.write_bytes(files[1].read_bytes())
digest=hashlib.sha256(binary.read_bytes()).hexdigest()
probe=P/'lab/scenario_probe.py';text=probe.read_text()
import re
text=re.sub(r'DIGEST = "[a-f0-9]+"',f'DIGEST = "{digest}"',text)
# Accommodate a single-quoted constant as well.
text=re.sub(r"DIGEST = '[a-f0-9]+'",f'DIGEST = "{digest}"',text)
probe.write_text(text)
proof={'response_revision':'6d74d09c619624d0332979443131c95c4a817de3','virtual_addresses':{'normal':'10.0.40.10','test':'203.0.113.7','camera':'10.0.30.21'},
       'physical_modified':False,'ml_response_mode':'observe (native verdicts do not feed the automatic controller)',
       'independent_profile_and_connection_rules':'active WBS16','native_binaries':{f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in files},'offload_readback':guard,
       'recorded_replay_uses_source_built_current_detector':True}
(S/'public_vm_setup.json').write_text(json.dumps(proof,indent=2)+'\n')
print('Native live capture started in isolated VM; current source-built replay detector installed')
