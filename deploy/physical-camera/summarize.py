#!/usr/bin/env python3
"""Summarize connectivity flows; do not classify these as attacks or video."""
from collections import Counter
import csv
import json
from pathlib import Path
import sys
from render_config import camera_address


def summarize(path, camera):
    sources = Counter()
    count = 0
    with path.open(newline='') as handle:
        for row in csv.DictReader(handle):
            count += 1
            if row['Dst IP'] == camera and row['Dst Port'] == '554':
                sources[row['Src IP']] += 1
            elif row['Src IP'] == camera and row['Src Port'] == '554':
                sources[row['Dst IP']] += 1
    return {'total_flows': count, 'camera_rtsp_flows': sum(sources.values()),
            'camera_rtsp_flows_by_receiver': dict(sorted(sources.items())),
            'both_receivers_observed': all(sources[ip] for ip in ('10.0.40.10', '203.0.113.50')),
            'video_reception_verified': False, 'attack_detection_verified': False}


if __name__ == '__main__':
    print(json.dumps(summarize(Path(sys.argv[1]), camera_address(sys.argv[2])), indent=2))
