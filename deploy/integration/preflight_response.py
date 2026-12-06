#!/usr/bin/env python3
"""Inspect the supplied WBS8 module without installing or changing policies."""
import argparse,csv,hashlib,json
from pathlib import Path

def inspect(directory,settings,profile='kit',camera='10.0.30.21'):
    directory=Path(directory);config=json.loads((directory/'config.example.json').read_text())
    final=json.loads(Path(settings).read_text())
    with (directory/'devices.csv').open() as file:devices=list(csv.DictReader(file))
    required=['install.sh','responder','controller.uc','setup.uc','profile.uc','profile_setup.uc','profile.json','nids-response.init','nids-profile.init','alert_filter.uc','upgrade-config.uc']
    missing=[n for n in required if not (directory/n).is_file()]
    registered=any(d['ip']==camera and d['tier']=='3' for d in devices)
    source=(directory/'controller.uc').read_text()
    grouping=config.get('alert_grouping',{})
    integrated=(directory/'alert_filter.uc').is_file() and "import { create, timestamp }" in source and 'model_filter.evaluate' in source
    aligned=(integrated and grouping.get('enabled') is True and grouping.get('streak_k')==final['streak_k']
             and grouping.get('window_seconds')==final['group_minutes']*60 and grouping.get('min_hits')==final['group_min_flows']
             and grouping.get('allowlist')==final.get('allowlist',[]))
    return {'read_only':True,'profile':profile,'missing_files':missing,'camera_registered':registered,
      'kit_installable':not missing and registered and profile=='kit',
      'physical_install_qualified':False,'actual_alert_grouping_in_controller':integrated,
      'supplied_config':config,'required_wbs7_settings':final,'wbs7_final_policy_aligned':aligned,
      'wbs7_note':'New shared controller applies WBS7 allowlist/streak/grouping once. Configuration alignment is separate from runtime ordering and complete batch parity.',
      'automatic_response':True,'physical_note':'Physical camera uses eth6, RTSP auth proxy and HITL. Kit policy uses eth1/eth2 and 10.0/16; mapping alone is insufficient.',
      'interface_sha256':hashlib.sha256((directory/'INTERFACE.md').read_bytes()).hexdigest()}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('directory',type=Path);p.add_argument('--settings',type=Path,default=Path(__file__).resolve().parents[2]/'configs/alert_config.json');p.add_argument('--profile',choices=['kit','physical'],default='physical');p.add_argument('--camera',default='192.168.219.184');p.add_argument('--require-final-policy',action='store_true');a=p.parse_args()
    r=inspect(a.directory,a.settings,a.profile,a.camera);print(json.dumps(r,ensure_ascii=False,indent=2));raise SystemExit(0 if r['kit_installable'] and (not a.require_final_policy or r['wbs7_final_policy_aligned']) else 1)
