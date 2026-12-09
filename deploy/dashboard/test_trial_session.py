"""Trial-session recovery invariants; no camera account or real guest needed."""
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock
from auth_session import AuthSession
from firewall import PolicyError


class TrialSessionEndTests(unittest.TestCase):
    def fixture(self):
        auth=AuthSession.__new__(AuthSession)
        normal=Mock();remote=Mock();remote.stop_event=threading.Event()
        auth.app=SimpleNamespace(action_lock=threading.RLock(),videos={'admin':normal,'remote':remote},firewall=Mock())
        auth.lock=threading.RLock();auth.active_job=None;auth.blocked=False
        auth.authorized=True;auth.current_cookie='existing-authorized-cookie';auth.username='fixture-user'
        auth.job_status='authenticated';auth.router_audit=Mock();auth.line=Mock()
        auth.rows=['retained audit'];auth.failures=7;auth.successes=2
        return auth,normal,remote

    def test_revoke_cookie_and_trial_receiver_without_touching_normal_or_policy(self):
        auth,normal,remote=self.fixture()
        self.assertTrue(auth.cookie_valid('existing-authorized-cookie'))
        self.assertEqual(auth.end_session(),{'ok':True,'session_authorized':False})
        self.assertFalse(auth.cookie_valid('existing-authorized-cookie'))
        self.assertIsNone(auth.username);self.assertTrue(remote.stop_event.is_set())
        remote.clear.assert_called_once_with('session_ended')
        self.assertEqual(normal.mock_calls,[]);self.assertEqual(auth.app.firewall.mock_calls,[])
        self.assertEqual((auth.rows,auth.failures,auth.successes),(['retained audit'],7,2))
        auth.router_audit.assert_called_once_with('session_end')

    def test_active_authentication_cannot_race_with_recovery(self):
        auth,normal,remote=self.fixture();auth.active_job='in-flight-auth'
        with self.assertRaises(PolicyError):auth.end_session()
        self.assertTrue(auth.authorized);self.assertFalse(remote.stop_event.is_set())
        auth.router_audit.assert_not_called()

    def test_end_session_does_not_release_an_active_block(self):
        auth,normal,remote=self.fixture();auth.blocked=True
        auth.end_session()
        self.assertTrue(auth.blocked);self.assertEqual(auth.job_status,'blocked')
        self.assertEqual(auth.app.firewall.mock_calls,[])


if __name__=='__main__':unittest.main()
