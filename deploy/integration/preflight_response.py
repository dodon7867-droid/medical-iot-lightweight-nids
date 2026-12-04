#!/usr/bin/env python3
"""Read-only compatibility report. Never installs or enables response policies."""
import argparse
import csv
import hashlib
import json
from pathlib import Path

def inspect(directory,settings,camera):
    expected=json.loads(settings.read_text())
    config=json.loads((directory/'config.example.json').read_text())
    with (directory/'devices.csv').open() as source:devices=list(csv.DictReader(source))
    report={'source_directory':str(directory),'read_only':True,
            'required_alert_settings':{k:expected[k] for k in ('streak_k','group_minutes','group_min_flows','allowlist')},
            'filter_owner':'response module only when using detector --response-jsonl',
            'raw_producer_preserves_benign_and_order':True,
            'has_profile':all((directory/n).exists() for n in ('profile.uc','profile_setup.uc','profile.json')),
            'has_alert_filter':(directory/'alert_filter.uc').exists(),
            'physical_camera_registered':any(d.get('ip')==camera and d.get('tier')=='3' for d in devices),
            'bundled_configuration':config,
            'interface_sha256':hashlib.sha256((directory/'INTERFACE.md').read_bytes()).hexdigest(),
            'installation_performed':False}
    # An old config's disabled alert_grouping is not the team's final filter.
    report['needs_update_before_response_install']=(not report['has_alert_filter'] or not report['physical_camera_registered'])
    return report

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory',type=Path)
    parser.add_argument('--settings',type=Path,default=Path(__file__).resolve().parents[2]/'configs/alert_config.json')
    parser.add_argument('--camera',default='192.168.219.184')
    args=parser.parse_args()
    report=inspect(args.directory,args.settings,args.camera)
    print(json.dumps(report,ensure_ascii=False,indent=2))
    raise SystemExit(1 if report['needs_update_before_response_install'] else 0)
