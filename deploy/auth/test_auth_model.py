import tempfile
import unittest
from auth_model import AuthBaseline,AuthWindow

def row(kind,t=1,boot='one'):
    return {'result':kind,'boot':boot,'mono_ms':t,'username':'fixture'}

class AuthModelTests(unittest.TestCase):
    def test_challenge_is_not_a_failure_and_window_expires(self):
        w=AuthWindow()
        self.assertEqual(w.add(row('challenge'))[:3],[0,0,0])
        self.assertEqual(w.add(row('auth_failure',2))[:3],[1,1,1])
        self.assertEqual(w.add(row('challenge',60003))[:3],[0,0,0])
    def test_success_and_router_restart_reset_streak(self):
        w=AuthWindow();w.add(row('auth_failure'))
        self.assertEqual(w.add(row('auth_success',2))[1],0)
        self.assertEqual(w.add(row('challenge',3,'two'))[:3],[0,0,0])
    def test_baseline_excludes_failures_and_persists_privately(self):
        with tempfile.TemporaryDirectory() as state:
            model=AuthBaseline(state)
            with self.assertRaises(ValueError):model.fit([[1,1,1,0,0,1]]*12)
            with self.assertRaises(ValueError):model.fit([0]*12)
            rows=[[0,0,0,n,n,1 if n else 0] for n in range(13)]
            model.fit(rows)
            self.assertEqual(model.path.stat().st_mode&0o077,0)
            restored=AuthBaseline(state)
            self.assertEqual(restored.snapshot()['baseline_id'],model.snapshot()['baseline_id'])
            self.assertEqual(restored.score([3,3,1,0,3,1])['prediction'],-1)
            self.assertLess(restored.score([3,3,1,0,3,1])['decision_score'],0)

if __name__=='__main__':unittest.main()
