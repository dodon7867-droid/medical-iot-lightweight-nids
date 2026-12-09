"""Authentication count warnings must not masquerade as learned-model alerts."""
from collections import deque
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from auth_session import AuthSession

class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.events={}
        def add(event):event['status']='pending';self.events[event['id']]=event
        self.app=SimpleNamespace(state=Path(self.tmp.name),camera='192.168.219.184',lock=threading.RLock(),events=self.events,alert_count=0,add_event=add)
        self.session=AuthSession(self.app,start_workers=False)
    def tearDown(self):self.session.close();self.tmp.cleanup()
    def ingest(self,n,result='auth_failure',src='203.0.113.50'):
        self.session.ingest({'id':str(n),'boot':'fixture','mono_ms':n*1000,'src':src,'dst':self.app.camera,'dport':554,
                             'username':'fixture','result':result,'status':401,'authorization_present':result=='auth_failure'})
    def test_many_failures_never_create_a_count_rule_alert(self):
        for n in range(1,10):self.ingest(n)
        self.assertFalse(self.events)
        self.assertEqual(self.session.failures,9)
        self.assertEqual(self.session.alerts,0)

    def test_shadow_score_cannot_generate_an_auth_rule(self):
        self.session.model.score=lambda vector:{'prediction':-1,'decision_score':-.5}
        for n in range(1,7):self.ingest(n)
        self.assertFalse(self.events)
        self.assertNotIn('failure_threshold',self.session.snapshot())
        self.assertNotEqual(self.session.snapshot()['alert_mode'],'rule_only')

    def test_actual_auth_records_still_reach_the_learned_specialist(self):
        from unittest.mock import Mock
        self.session.specialist.ingest=Mock()
        self.ingest(1,'challenge');self.ingest(2)
        self.assertEqual(self.session.specialist.ingest.call_count,2)
        self.assertEqual(self.session.failures,1)
        self.assertFalse(self.events)

if __name__=='__main__':unittest.main()
