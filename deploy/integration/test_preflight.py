import json,tempfile,unittest,os,subprocess
from pathlib import Path
from preflight_response import inspect
R=Path(__file__).resolve().parents[2]
class Preflight(unittest.TestCase):
    def test_shared_kit_installable_and_final_filter_config_aligned(self):
        r=inspect(R/'deploy/response',R/'configs/alert_config.json');self.assertTrue(r['kit_installable']);self.assertTrue(r['wbs7_final_policy_aligned']);self.assertTrue(r['actual_alert_grouping_in_controller'])
    def test_physical_not_qualified_even_if_caller_uses_kit_address(self):
        r=inspect(R/'deploy/response',R/'configs/alert_config.json','physical');self.assertFalse(r['kit_installable']);self.assertFalse(r['physical_install_qualified'])
    def test_real_camera_not_in_kit_registry(self):
        self.assertFalse(inspect(R/'deploy/response',R/'configs/alert_config.json','physical','192.168.219.184')['camera_registered'])
    def test_runner_observes_without_responder_or_policy_side_effect(self):
        with tempfile.TemporaryDirectory() as folder:
            folder=Path(folder)
            for name in ['flow_extractor','detector','gro_ctl']:
                f=folder/name;f.write_text('#!/bin/sh\n'+{'flow_extractor':'echo fixture\n','detector':'cat\n','gro_ctl':'echo "$2: generic-receive-offload off"\n'}[name]);f.chmod(0o700)
            env=dict(os.environ,NIDS_BINARY_DIR=str(folder),NIDS_RESPONSE_MODE='observe')
            r=subprocess.run(['bash',str(R/'deploy/integration/run_response_pipeline.sh'),'lo'],env=env,capture_output=True,text=True)
            self.assertEqual(r.returncode,0,r.stderr);self.assertEqual(r.stdout.strip(),'fixture')
    def test_runner_refuses_without_gro_ctl(self):
        with tempfile.TemporaryDirectory() as folder:
            folder=Path(folder)
            for name in ['flow_extractor','detector']:
                f=folder/name;f.write_text('#!/bin/sh\necho fixture\n');f.chmod(0o700)
            env=dict(os.environ,NIDS_BINARY_DIR=str(folder),NIDS_RESPONSE_MODE='observe')
            r=subprocess.run(['bash',str(R/'deploy/integration/run_response_pipeline.sh'),'lo'],env=env,capture_output=True,text=True)
            self.assertEqual(r.returncode,1);self.assertIn('GRO',r.stderr);self.assertEqual(r.stdout,'')
    def test_runner_rejects_automatic_response_without_opt_in(self):
        env=dict(os.environ,NIDS_RESPONSE_MODE='respond',NIDS_ALLOW_AUTOMATIC_RESPONSE='0')
        r=subprocess.run(['bash',str(R/'deploy/integration/run_response_pipeline.sh'),'lo'],env=env,capture_output=True,text=True)
        self.assertEqual(r.returncode,2);self.assertIn('explicit',r.stderr)
if __name__=='__main__':unittest.main()
