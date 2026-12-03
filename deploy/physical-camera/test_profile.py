#!/usr/bin/env python3
"""Checks for profile isolation and rejected unsafe configuration."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest
from render_config import camera_address, render
from summarize import summarize

HERE = Path(__file__).resolve().parent


class ProfileTests(unittest.TestCase):
    def test_dry_run_keeps_original_lab_and_runtime_untouched(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            kit = root / 'kit'
            kit.mkdir()
            for name in ('openwrt.img', 'admin.qcow2', 'remote.qcow2'):
                (kit / name).write_bytes(b'unchanged fixture')
            env = {**os.environ, 'LAB_DIR': str(kit), 'STATE_DIR': str(root / 'state'),
                   'RUN': str(root / 'run'), 'MGMT_SSH': '2223', 'MGMT_HTTP': '8081'}
            result = subprocess.run(['bash', str(HERE / 'up.sh'), '--dry-run'],
                                    env=env, text=True, capture_output=True, check=True)
            commands = [shlex.split(line) for line in result.stdout.splitlines()]
            self.assertEqual(len(commands), 3)
            for command in commands:
                network = [command[i + 1] for i, value in enumerate(command) if value == '-netdev']
                self.assertTrue(any('mcast=230.0.0.2:' in n for n in network))
                self.assertFalse(any('mcast=230.0.0.1:' in n for n in network))
                self.assertNotIn(str(kit / 'openwrt.img'), ' '.join(command))
            router = ' '.join(commands[0])
            self.assertIn('127.0.0.1:2223-:22', router)
            self.assertIn('127.0.0.1:8081-:80', router)
            self.assertIn('id=mgmt,restrict=on', router)
            self.assertIn('id=physcam,net=10.0.60.0/24', router)
            self.assertFalse((root / 'state').exists())
            self.assertFalse((root / 'run').exists())
            self.assertTrue(all(p.read_bytes() == b'unchanged fixture' for p in kit.iterdir()))

    def test_original_ports_and_alias_of_original_run_are_rejected(self):
        for override in ({'MGMT_SSH': '2222'}, {'MGMT_HTTP': '8080'},
                         {'RUN': '/tmp/../tmp/nidslab'}):
            result = subprocess.run(['bash', str(HERE / 'up.sh'), '--dry-run', 'router'],
                                    env={**os.environ, **override}, capture_output=True)
            self.assertNotEqual(result.returncode, 0)

    def test_unknown_vm_is_rejected_before_creating_files(self):
        result = subprocess.run(['bash', str(HERE / 'up.sh'), '--dry-run', 'router', 'attacker'],
                                capture_output=True)
        self.assertNotEqual(result.returncode, 0)

    def test_camera_address_rejects_ambiguous_or_overlapping_destinations(self):
        for value in ('0.0.0.0', '127.0.0.1', '8.8.8.8', '10.0.60.2', '10.0.40.10',
                      '192.168.1.300', '192.168.1.1/24', "192.168.1.1'; reboot", '::1'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                camera_address(value)

    def test_render_retains_management_and_limits_camera_route(self):
        with tempfile.TemporaryDirectory() as root:
            render('192.168.219.184', Path(root))
            network = (Path(root) / 'network').read_text()
            firewall = (Path(root) / 'firewall').read_text()
            self.assertIn("option defaultroute '0'", network)
            self.assertIn("option target '192.168.219.184/32'", network)
            self.assertNotIn('config forwarding', firewall)
            self.assertIn("list masq_dest '192.168.219.184/32'", firewall)
            self.assertEqual(firewall.count("option dest_port '554'"), 3)
            self.assertIn("option src_ip '10.0.40.10'", firewall)
            self.assertIn("option src_ip '203.0.113.50'", firewall)

    def test_flow_summary_recognizes_both_orientations_and_ignores_other_traffic(self):
        with tempfile.TemporaryDirectory() as root:
            source = Path(root) / 'flows.csv'
            source.write_text('Src IP,Src Port,Dst IP,Dst Port\n'
                              '10.0.40.10,40001,192.168.219.184,554\n'
                              '192.168.219.184,554,203.0.113.50,40002\n'
                              '203.0.113.80,40003,10.0.30.21,80\n')
            result = summarize(source, '192.168.219.184')
            self.assertEqual(result['camera_rtsp_flows'], 2)
            self.assertTrue(result['both_receivers_observed'])
            self.assertFalse(result['video_reception_verified'])


if __name__ == '__main__':
    unittest.main()
