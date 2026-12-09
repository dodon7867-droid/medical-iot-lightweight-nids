from pathlib import Path
import os,subprocess,sys,tempfile,unittest
ROOT=Path(__file__).resolve().parents[2]
class StopGuards(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.state=Path(self.tmp.name);(self.state/'console').mkdir()
    def tearDown(self):self.tmp.cleanup()
    def stop(self):return subprocess.run(['bash',str(ROOT/'deploy/dashboard/stop.sh')],env=dict(os.environ,STATE_DIR=str(self.state)),capture_output=True,text=True,timeout=5)
    def test_missing_pid_is_already_stopped(self):self.assertEqual(self.stop().returncode,0)
    def test_exited_pid_is_already_stopped(self):
        p=subprocess.Popen([sys.executable,'-c','pass']);p.wait()
        (self.state/'console/server.pid').write_text(str(p.pid));self.assertEqual(self.stop().returncode,0)
    def test_foreign_live_process_is_not_stopped(self):
        p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(15)'])
        try:
            (self.state/'console/server.pid').write_text(str(p.pid))
            self.assertNotEqual(self.stop().returncode,0);self.assertIsNone(p.poll())
        finally:p.terminate();p.wait()
if __name__=='__main__':unittest.main()
