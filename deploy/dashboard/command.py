"""Build private SSH pipeline commands without placing camera secrets in argv."""
import json
import os
from pathlib import Path
import shlex
import sys
import ipaddress


def write(state,work,camera):
    state=Path(state)
    camera=str(ipaddress.IPv4Address(camera))
    if not work.startswith('/tmp/medsec-console-') or not all(c.isalnum() or c in '/-_' for c in work):
        raise ValueError('Unexpected remote workspace')
    ssh=['ssh','-i',str(state/'id_ed25519'),'-o','IdentitiesOnly=yes','-o','BatchMode=yes',
         '-o','StrictHostKeyChecking=accept-new','-o',f'UserKnownHostsFile={state/"known_hosts"}',
         '-o','ConnectTimeout=4','-p',os.environ.get('MGMT_SSH','2223'),'root@127.0.0.1']
    start=f'''set -eu
cd {work}
chmod +x nids_detector_openwrt flow_extractor_openwrt gro_ctl_openwrt gro_guard.sh offload_ctl_openwrt
./gro_guard.sh eth0 eth1
mkfifo flows.fifo
flow=; detector=
cleanup() {{ [ -z "$flow" ] || kill -INT "$flow" 2>/dev/null || true; [ -z "$detector" ] || kill -TERM "$detector" 2>/dev/null || true; }}
trap cleanup EXIT HUP INT TERM
./flow_extractor_openwrt --live-nat {camera} eth0 eth1 > flows.fifo 2> extractor.log &
flow=$!
echo "$flow" > extractor.pid
./nids_detector_openwrt < flows.fifo &
detector=$!
echo "$detector" > detector.pid
wait "$detector"
'''
    stop=f'''work={work}
for pair in extractor:flow_extractor_openwrt detector:nids_detector_openwrt; do
 name=${{pair%:*}}; exe=${{pair#*:}}
 pid=$(cat "$work/$name.pid" 2>/dev/null) || continue
 case "$pid" in ''|*[!0-9]*) continue;; esac
 [ "$(readlink /proc/$pid/exe)" = "$work/$exe" ] && kill -INT "$pid" 2>/dev/null || true
done
'''
    output=state/'console/live_command.json'
    output.write_text(json.dumps({'start':ssh+['sh -c '+shlex.quote(start)],'stop':ssh+['sh -c '+shlex.quote(stop)],
                                 'capture':{'mode':'nat-client-edges','peer':camera,'interfaces':['eth0','eth1'],'gro_required_off':True,'segmentation_offload_required_off':True,'gro_readback_required':True}}))
    output.chmod(0o600)


if __name__=='__main__':write(sys.argv[1],sys.argv[2],sys.argv[3])
