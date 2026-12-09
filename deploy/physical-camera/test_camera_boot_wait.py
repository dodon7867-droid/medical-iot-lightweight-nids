from pathlib import Path
import json,tempfile,unittest
from unittest.mock import patch
import network_switch as n
import sys
sys.path.insert(0,str(n.ROOT/'deploy/auth'))
import rtsp_auth

class ColdBootWait(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.state=Path(self.tmp.name)
        (self.state/'rtsp_credentials.json').write_text(json.dumps({'username':'fixture','password':'test-only-placeholder'}))
    def tearDown(self):self.tmp.cleanup()
    def test_long_cold_boot_can_become_ready(self):
        outcomes=[ConnectionResetError() for _ in range(45)]+[{'authorized':True,'status':200}]
        with patch.object(rtsp_auth,'describe',side_effect=outcomes) as d,patch.object(n.time,'sleep'),patch.object(n.time,'monotonic',side_effect=range(100)):
            self.assertTrue(n.verify_camera_via_vm('192.0.2.5',self.state));self.assertEqual(d.call_count,46)
    def test_wrong_password_fails_without_retry(self):
        with patch.object(rtsp_auth,'describe',return_value={'authorized':False,'status':401}) as d:
            self.assertFalse(n.verify_camera_via_vm('192.0.2.5',self.state));d.assert_called_once()
    def test_deadline_is_bounded(self):
        with patch.object(rtsp_auth,'describe',side_effect=ConnectionResetError()) as d,patch.object(n.time,'sleep'),patch.object(n.time,'monotonic',side_effect=[0,1,181]):
            self.assertFalse(n.verify_camera_via_vm('192.0.2.5',self.state));d.assert_called_once()
if __name__=='__main__':unittest.main()
