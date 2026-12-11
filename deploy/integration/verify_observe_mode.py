from pathlib import Path
import json,subprocess,hashlib
import argparse
p=argparse.ArgumentParser(description='Verify the isolated KIT module using its private localhost SSH profile')
p.add_argument('--state',type=Path,default=Path.home()/'nids-lab/wbs9-integration')
p.add_argument('--apply',action='store_true')
a=p.parse_args()
if not a.apply:p.error('--apply is required: copies the runner and performs bounded live capture in a KIT clone')
S=a.state;R=Path(__file__).resolve().parents[2];ssh=json.loads((S/'ssh.json').read_text())
assert ssh[0]=='ssh' and ssh[-1]=='root@127.0.0.1'
def remote(script):return subprocess.run(ssh+['sh -s'],input=script,text=True,capture_output=True,check=True,timeout=45).stdout
before=json.loads(remote('cat /tmp/nids/state.json'))['totals']
args=['scp','-O']+ssh[1:-1]+[str(R/'deploy/integration/run_response_pipeline.sh'),'root@127.0.0.1:/opt/nids-detector/'];args[args.index('-p')]='-P';subprocess.run(args,check=True,capture_output=True)
remote('''set -eu
test ! -e /sys/class/net/eth6
chmod 755 /opt/nids-detector/run_response_pipeline.sh
sh /opt/nids-detector/run_response_pipeline.sh eth0 eth1 eth2 eth3 eth4 > /tmp/nids-observe.jsonl 2>/tmp/nids-observe.log &
observer=$!
sleep 20
set -- $(pidof flow_extractor)
test "$#" = 1
test "$(readlink /proc/$1/exe)" = /opt/nids-detector/flow_extractor
kill -TERM "$1"
wait "$observer"
''')
rows=[json.loads(x) for x in remote('cat /tmp/nids-observe.jsonl').splitlines()];after=json.loads(remote('cat /tmp/nids/state.json'))
assert rows and after['totals']['verdicts']==before['verdicts'] and after['totals']['actions']==before['actions'] and not after['held']
report=json.loads((S/'acceptance.json').read_text());report['default_observe_live']={'native_flow_verdicts_on_stdout':len(rows),'controller_input_delta':0,'automatic_action_delta':0,'holds_after':0,'runner_sha256':hashlib.sha256((R/'deploy/integration/run_response_pipeline.sh').read_bytes()).hexdigest()}
(S/'acceptance.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
print(json.dumps({'default_observe_live':'PASS',**report['default_observe_live']}))
