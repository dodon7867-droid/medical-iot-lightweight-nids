from pathlib import Path
from datetime import datetime
import json,subprocess
import argparse
p=argparse.ArgumentParser(description='Verify the isolated KIT module using its private localhost SSH profile')
p.add_argument('--state',type=Path,default=Path.home()/'nids-lab/wbs9-integration')
a=p.parse_args()
S=a.state;R=Path(__file__).resolve().parents[2];ssh=json.loads((S/'ssh.json').read_text())
assert ssh[0]=='ssh' and ssh[-1]=='root@127.0.0.1'
script='''import * as fs from 'fs';
import {create,timestamp} from '/opt/nids-response/alert_filter.uc';
let cfg=json(fs.readfile('/opt/nids-response/config.json'));
let f=create(cfg.alert_grouping,4096),events=[['203.0.113.7','Recon',100],['203.0.113.7','Benign',101],['203.0.113.7','Recon',102],['203.0.113.7','Exfiltration',103],['203.0.113.7','Exfiltration',104],['203.0.113.7','Exfiltration',163],['203.0.113.7','Exfiltration',164],['203.0.113.8','Recon',165],['203.0.113.8','Recon',166]],out=[];
for(let e in events)push(out,f.evaluate({src:e[0],dst:'10.0.30.21',dport:21,proto:6,label:e[1]},e[2]));
print(sprintf('%J\\n',{decisions:out,dates:[timestamp('2026-02-30T00:00:00Z'),timestamp('2024-02-29T00:00:00Z'),timestamp('2026-12-05T13:00:00+09:00')],config:cfg.alert_grouping}));
'''
command="cat >/tmp/nids-filter-contract.uc <<'UCODE'\n"+script+"\nUCODE\nucode /tmp/nids-filter-contract.uc\n"
r=subprocess.run(ssh+['sh -s'],input=command,text=True,capture_output=True,check=True,timeout=20);d=json.loads(r.stdout)
expected=[(False,False),(False,False),(False,False),(True,True),(True,False),(True,False),(True,True),(False,False),(True,True)]
assert [(e['qualified'],e['alert'])for e in d['decisions']]==expected
assert d['dates']==[None,int(datetime.fromisoformat('2024-02-29T00:00:00+00:00').timestamp()),int(datetime.fromisoformat('2026-12-05T13:00:00+09:00').timestamp())]
report={'scope':'Actual OpenWrt ucode module, fresh in-memory filter; no enforcement or model accuracy test','decision_cases':9,'date_cases':3,'passed':12,'config':d['config'],'checks':['source streak','Benign reset','cross-behavior streak','same-source/behavior deduplication','exact60sec quiet boundary','61sec re-alert','source separation','invalid calendar date','leap day','KST timezone']}
(S/'filter_contract.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
