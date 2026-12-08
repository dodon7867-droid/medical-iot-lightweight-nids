import unittest
from unittest.mock import patch
from pathlib import Path
import ensure_viewers as v

class PreflightGuards(unittest.TestCase):
    def run_case(self,probes,branch='physical-camera-nids',owned=True):
        return (patch.object(v,'probe',side_effect=probes),patch.object(v.subprocess,'check_output',return_value=branch),patch.object(v,'owned',return_value=owned),patch.object(v.subprocess,'run'))
    def test_ready_does_not_restart(self):
        a,b,c,d=self.run_case([True,True])
        with a,b,c,d as run:
            self.assertFalse(v.ensure('192.0.2.10',Path('/state'),Path('/run'),True)['restarted']);run.assert_not_called()
    def test_expired_owned_relays_are_repaired(self):
        a,b,c,d=self.run_case([False,True,True,True])
        with a,b,c,d as run:
            self.assertTrue(v.ensure('192.0.2.10',Path('/state'),Path('/run'),True)['restarted']);run.assert_called_once()
    def test_main_branch_cannot_restart(self):
        a,b,c,d=self.run_case([False],branch='main')
        with a,b,c,d as run:
            with self.assertRaises(RuntimeError):v.ensure('192.0.2.10',Path('/state'),Path('/run'),True)
            run.assert_not_called()
    def test_foreign_process_cannot_restart(self):
        a,b,c,d=self.run_case([False],owned=False)
        with a,b,c,d as run:
            with self.assertRaises(RuntimeError):v.ensure('192.0.2.10',Path('/state'),Path('/run'),True)
            run.assert_not_called()
    def test_camera_offline_does_not_restart(self):
        a,b,c,d=self.run_case([False,False])
        with a,b,c,d as run:
            with self.assertRaises(RuntimeError):v.ensure('192.0.2.10',Path('/state'),Path('/run'),True)
            run.assert_not_called()
if __name__=='__main__':unittest.main()
