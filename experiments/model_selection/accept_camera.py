#!/usr/bin/env python3
"""Evaluate a frozen run's predeclared benign camera-B gates without fitting."""
import argparse
import hashlib
import json
from pathlib import Path


def check(study,report_path):
    lock=json.loads((study/'selection.lock.json').read_text())
    report=json.loads(report_path.read_text())
    gates=lock['camera_B_acceptance']
    checks={
        'full_camera_capture':report['capture']['mode']=='nat-client-edges',
        'duration':report['finished_at']-report['started_at']>=gates['seconds'],
        'same_model':report['model_bundle_sha256']==hashlib.sha256((study/'selected/model_bundle.c').read_bytes()).hexdigest(),
        'camera_flow_count':report['last']['flows']-report['first']['flows']>=gates['minimum_camera_flows'],
        'new_filtered_alerts':report['last']['alerts']-report['first']['alerts']==gates['new_filtered_alerts'],
        'video_continuity':all(v['frames_delta']>0 and v['reconnects_delta']==gates['video_reconnects']
                               for v in report['video_continuity'].values()),
        'no_control_or_capture_issues':report['passed'] and not report['issues'],
    }
    result={'passed':all(checks.values()),'checks':checks,
            'report_sha256':hashlib.sha256(report_path.read_bytes()).hexdigest(),
            'report_directory':report_path.parent.name,
            'selection_lock_sha256':hashlib.sha256((study/'selection.lock.json').read_bytes()).hexdigest(),
            'meaning':'benign temporal acceptance only; no independent attack accuracy claim; no retuning on camera-B'}
    (study/'camera_B_acceptance.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result,indent=2))
    return result['passed']


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('study',type=Path)
    parser.add_argument('report',type=Path)
    args=parser.parse_args()
    raise SystemExit(0 if check(args.study,args.report) else 1)
