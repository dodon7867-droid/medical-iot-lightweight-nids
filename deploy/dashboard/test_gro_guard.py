"""Refuse live capture when the native GRO result is missing or disagrees."""
from pathlib import Path
import json,shutil,subprocess,tempfile,unittest
from command import write
GUARD=Path(__file__).resolve().parents[1]/'physical-camera/gro_guard.sh'
class GroTests(unittest.TestCase):
    def run_guard(self,body,args=('eth0','eth1'),seg_body=None):
        with tempfile.TemporaryDirectory() as d:
            d=Path(d);shutil.copyfile(GUARD,d/'gro_guard.sh')
            seg=d/'offload_ctl_openwrt';seg.write_text('#!/bin/sh\n'+(seg_body if seg_body is not None else 'shift; for iface in "$@"; do for f in tso gso gro; do echo "$iface: $f off"; done; done\n'));seg.chmod(0o700)
            p=d/'gro_ctl_openwrt';p.write_text('#!/bin/sh\n'+body);p.chmod(0o700)
            return subprocess.run(['sh',str(d/'gro_guard.sh'),*args],capture_output=True,text=True)
    def test_off_readback_allows_capture(self):
        r=self.run_guard('shift; for iface in "$@"; do echo "$iface: generic-receive-offload off"; done\n')
        self.assertEqual(r.returncode,0)
    def test_success_exit_with_on_readback_refuses_capture(self):
        r=self.run_guard('shift; for iface in "$@"; do echo "$iface: generic-receive-offload on"; done\n')
        self.assertNotEqual(r.returncode,0)
    def test_unsupported_operation_refuses_capture(self):self.assertNotEqual(self.run_guard('exit 1\n').returncode,0)
    def test_missing_interface_readback_refuses_capture(self):
        self.assertNotEqual(self.run_guard('echo "eth0: generic-receive-offload off"\n').returncode,0)
    def test_invalid_interface_refuses_capture(self):self.assertEqual(self.run_guard('exit 99\n',('eth0;echo bad',)).returncode,2)
    def test_recovery_start_command_guards_before_extractor(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d)/'console').mkdir();write(d,'/tmp/medsec-console-fixture','192.0.2.10')
            start=json.loads((Path(d)/'console/live_command.json').read_text())['start'][-1]
            self.assertLess(start.index('./gro_guard.sh eth0 eth1'),start.index('./flow_extractor_openwrt --live-nat'))
    def test_segmentation_error_refuses_capture(self):
        self.assertNotEqual(self.run_guard('shift; for i in "$@"; do echo "$i: generic-receive-offload off"; done\n',seg_body='exit 1\n').returncode,0)
    def test_segmentation_on_readback_refuses_capture(self):
        self.assertNotEqual(self.run_guard('shift; for i in "$@"; do echo "$i: generic-receive-offload off"; done\n',seg_body='shift; for i in "$@"; do for f in tso gso gro; do echo "$i: $f on"; done; done\n').returncode,0)
    def test_missing_segmentation_readback_refuses_capture(self):
        self.assertNotEqual(self.run_guard('shift; for i in "$@"; do echo "$i: generic-receive-offload off"; done\n',seg_body='exit 0\n').returncode,0)
if __name__=='__main__':unittest.main()
