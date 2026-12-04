#!/usr/bin/env python3
"""Measure both RTP receivers before, during and after an isolated firewall drop."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from render_config import camera_address

STATE = Path(os.environ.get('STATE_DIR', str(Path.home() / 'nids-lab/physical-camera')))
CAMERA = camera_address(os.environ.get('CAMERA_IP', '192.168.219.184'))
SSH = ['ssh', '-i', str(STATE / 'id_ed25519'), '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes',
       '-o', 'StrictHostKeyChecking=accept-new', '-o', f'UserKnownHostsFile={STATE / "known_hosts"}',
       '-o', 'ConnectTimeout=4', '-p', os.environ.get('MGMT_SSH', '2223'), 'root@127.0.0.1']


def remote(script, check=True):
    return subprocess.run(SSH + ['sh -s'], input=script, text=True, capture_output=True,
                          check=check, timeout=15)


def table_absent():
    # A transport error must never be mistaken for a successfully removed rule.
    response = remote('nft -j list tables')
    tables = json.loads(response.stdout)['nftables']
    return not any(item.get('table', {}).get('family') == 'inet' and
                   item.get('table', {}).get('name') == 'medsec_rtsp_test' for item in tables)


class Samples:
    def __init__(self, offsets):
        self.offsets = offsets
        self.counts = {'admin': 0, 'remote': 0}
        self.latest = {}
        self.events = []

    def update(self):
        for role in self.counts:
            path = STATE / f'logs/{role}.serial.log'
            if not path.exists():
                continue
            with path.open('rb') as stream:
                stream.seek(self.offsets[role])
                text = stream.read().decode(errors='replace')
            records = re.findall(r'MEDSEC_MEDIA (\{[^\r\n]+\})', text)
            for raw in records[self.counts[role]:]:
                record = json.loads(raw)
                if record['role'] != role:
                    raise RuntimeError('Unexpected receiver identity')
                record['observed_at'] = time.time()
                self.latest[role] = record
                self.events.append(record)
            self.counts[role] = len(records)

    def wait(self, seconds):
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            self.update()
            time.sleep(0.25)
        self.update()

    def snapshot(self, max_age=7):
        self.update()
        if set(self.latest) != {'admin', 'remote'}:
            raise RuntimeError('Both receiver samples are required')
        if any(time.time() - value['observed_at'] > max_age for value in self.latest.values()):
            raise RuntimeError('Receiver telemetry is stale')
        return {role: dict(value) for role, value in self.latest.items()}


def main(output):
    offsets = json.loads((output / 'offsets.json').read_text())
    samples = Samples(offsets)
    result = {'media_decoded_or_displayed': False, 'attack_detection_tested': False}
    installed = False
    try:
        until = time.monotonic() + 120
        while time.monotonic() < until:
            samples.update()
            if len(samples.latest) == 2 and all(v['rtp_packets'] >= 30 and v['h264_nalus'] > 0
                                                and v['state'] == 'receiving' for v in samples.latest.values()):
                break
            time.sleep(0.5)
        baseline_start = samples.snapshot(3)
        samples.wait(6)
        baseline_end = samples.snapshot(3)
        result['baseline'] = {role: baseline_end[role]['rtp_bytes'] - baseline_start[role]['rtp_bytes']
                              for role in baseline_end}
        if not all(value > 0 for value in result['baseline'].values()):
            raise RuntimeError('Both receivers must receive video before blocking')
        print('Both clients authenticated and receiving H.264 RTP.', flush=True)
        # Priority -10 precedes fw4's filter/established acceptance at priority 0.
        rules = f'''nft -f - <<'NFT'
add table inet medsec_rtsp_test
add chain inet medsec_rtsp_test forward {{ type filter hook forward priority -10; policy accept; }}
add rule inet medsec_rtsp_test forward iifname "eth1" ip saddr 203.0.113.50 ip daddr {CAMERA} tcp dport 554 counter drop
add rule inet medsec_rtsp_test forward oifname "eth1" ip daddr 203.0.113.50 ip saddr {CAMERA} tcp sport 554 counter drop
NFT
'''
        # Refuse to replace any table left by another run/operator.
        if not table_absent():
            raise RuntimeError('A test firewall table already exists')
        remote(rules)
        installed = True
        blocked_at = time.time()
        samples.wait(4)  # Exclude data already queued in client TCP buffers.
        blocked_start = samples.snapshot()
        samples.wait(10)
        blocked_end = samples.snapshot()
        result['blocked'] = {role: blocked_end[role]['rtp_bytes'] - blocked_start[role]['rtp_bytes']
                             for role in blocked_end}
        result['normal_client_session_unchanged'] = baseline_end['admin']['sessions'] == blocked_end['admin']['sessions']
        result['normal_client_had_no_reconnect'] = not any(v['role'] == 'admin' and
            v['state'] in ('reconnecting', 'auth_failed') and v['observed_at'] >= blocked_at for v in samples.events)
        dump = remote('nft -j list table inet medsec_rtsp_test').stdout
        (output / 'blocked_nft.json').write_text(dump)
        remote('nft delete table inet medsec_rtsp_test')
        installed = False
        print('Temporary block removed; checking recovery.', flush=True)
        until = time.monotonic() + 35
        while time.monotonic() < until:
            samples.update()
            if samples.latest.get('remote', {}).get('rtp_bytes', 0) > blocked_end['remote']['rtp_bytes'] + 50000:
                break
            time.sleep(0.5)
        recovery = samples.snapshot()
        result['recovery'] = {role: recovery[role]['rtp_bytes'] - blocked_end[role]['rtp_bytes']
                              for role in recovery}
        result['receiver_totals'] = {role: {key: value[key] for key in ('rtp_packets', 'rtp_bytes', 'h264_nalus', 'idr_nalus', 'sessions')}
                                     for role, value in recovery.items()}
        result['passed'] = (result['blocked']['admin'] > 0 and result['blocked']['remote'] == 0
                            and result['recovery']['remote'] > 50000 and result['recovery']['admin'] > 0
                            and result['normal_client_session_unchanged'] and result['normal_client_had_no_reconnect'])
    except Exception as error:
        result['passed'] = False
        result['error'] = str(error)
    finally:
        if installed:
            cleanup = remote('nft delete table inet medsec_rtsp_test', check=False)
            result['cleanup_ok'] = cleanup.returncode == 0
        else:
            result['cleanup_ok'] = True
        try:
            result['temporary_rule_absent'] = table_absent()
        except Exception:
            result['temporary_rule_absent'] = False
        if not result['temporary_rule_absent']:
            result['passed'] = False
        samples.update()
        (output / 'media_events.json').write_text(json.dumps(samples.events, indent=2) + '\n')
        (output / 'media_summary.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))
    return 0 if result.get('passed') else 1


if __name__ == '__main__':
    raise SystemExit(main(Path(sys.argv[1])))
