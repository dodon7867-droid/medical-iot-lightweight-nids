import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import network_switch as module

class SwitchTests(unittest.TestCase):
    def test_read_only_check_accepts_hotspot_address_without_changing_configuration(self):
        with tempfile.TemporaryDirectory() as folder:
            state=Path(folder)
            with patch.object(module,'probe',return_value={'reachable':True,'rtsp_status':401,'auth_required':True}),patch.object(module,'run_step') as run:
                result=module.configure('172.20.10.5',state)
            self.assertEqual(result['mode'],'check_only');run.assert_not_called();self.assertFalse((state/'camera_ip').exists())
    def test_public_or_internal_lab_destination_is_rejected_before_any_network_action(self):
        for value in ['8.8.8.8','10.0.40.10','127.0.0.1','172.20.10.5;echo injected']:
            with self.subTest(value=value),patch.object(module,'probe') as probe:
                with self.assertRaises(ValueError):module.configure(value,Path('/unused'))
                probe.assert_not_called()
    def test_unauthenticated_camera_does_not_trigger_any_restart(self):
        with tempfile.TemporaryDirectory() as folder,patch.object(module,'probe',return_value={'reachable':True,'rtsp_status':200,'auth_required':False}),patch.object(module.subprocess,'check_output',return_value='physical-camera-nids\n'),patch.object(module,'run_step') as run:
            with self.assertRaises(RuntimeError):module.configure('172.20.10.5',Path(folder),True)
            run.assert_not_called()
    def test_failed_migration_retains_original_config_and_attempts_rollback(self):
        with tempfile.TemporaryDirectory() as folder:
            state=Path(folder);(state/'camera_ip').write_text('192.168.219.184\n');(state/'rtsp_credentials.json').write_text('{}')
            calls=[]
            def run(script,environment):
                calls.append((script,environment['CAMERA_IP']))
                if script.endswith('apply.sh') and environment['CAMERA_IP']=='172.20.10.5':raise RuntimeError('fixture failure')
            with patch.object(module,'probe',return_value={'reachable':True,'rtsp_status':401,'auth_required':True}),patch.object(module.subprocess,'check_output',return_value='physical-camera-nids\n'),patch.object(module,'run_step',side_effect=run),patch.object(module.subprocess,'run',return_value=type('Done',(),{'returncode':0})()):
                with self.assertRaises(RuntimeError):module.configure('172.20.10.5',state,True)
            self.assertEqual((state/'camera_ip').read_text(),'192.168.219.184\n')
            self.assertIn(('deploy/physical-camera/start_viewers.sh','192.168.219.184'),calls)

    def test_verified_migration_persists_one_private_address_and_keeps_credentials(self):
        with tempfile.TemporaryDirectory() as folder:
            state=Path(folder);credentials='{"username":"fixture","password":"not-a-real-password"}'
            (state/'rtsp_credentials.json').write_text(credentials)
            with patch.object(module,'probe',return_value={'reachable':True,'rtsp_status':401,'auth_required':True}),patch.object(module.subprocess,'check_output',return_value='physical-camera-nids\n'),patch.object(module,'run_step'),patch.object(module.subprocess,'run',return_value=type('Done',(),{'returncode':0})()),patch.object(module,'verify_camera_via_vm',return_value=True):
                result=module.configure('172.20.10.5',state,True)
            self.assertTrue(result['applied']);self.assertEqual((state/'camera_ip').read_text(),'172.20.10.5\n')
            self.assertEqual((state/'camera_ip').stat().st_mode&0o077,0)
            self.assertEqual((state/'rtsp_credentials.json').read_text(),credentials)

if __name__=='__main__':unittest.main()
