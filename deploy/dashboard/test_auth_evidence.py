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
    def test_warning_is_a_rule_even_without_an_authentication_model(self):
        self.assertFalse(self.session.model.snapshot()['ready'])
        self.ingest(1,'challenge');self.ingest(2);self.ingest(3);self.assertFalse(self.events)
        self.ingest(4);event=next(iter(self.events.values()))
        self.assertEqual(event['origin'],'auth_rule');self.assertEqual(event['failure_count'],3)
        self.assertIsNone(event['shadow_model']);self.assertFalse(event['model_qualified'])
        self.assertEqual(self.session.snapshot()['alert_mode'],'rule_only')
    def test_shadow_model_cannot_turn_rule_warning_into_ml_evidence(self):
        self.session.model.score=lambda vector:{'prediction':1,'decision_score':.5}
        for n in [1,2,3]:self.ingest(n)
        event=next(iter(self.events.values()))
        self.assertEqual(event['origin'],'auth_rule');self.assertEqual(event['shadow_model']['prediction'],1)
        self.assertEqual(event['models'],[])
    def test_shadow_anomaly_does_not_generate_a_traffic_model_alert(self):
        self.session.model.score=lambda vector:{'prediction':-1,'decision_score':-.5}
        self.ingest(1);self.assertFalse(self.events)

    def test_original_attacker_has_an_independent_failure_window(self):
        self.ingest(1,src='203.0.113.50')
        self.ingest(2,src='203.0.113.7');self.ingest(3,src='203.0.113.7')
        self.assertFalse(self.events)
        self.ingest(4,src='203.0.113.7')
        self.assertEqual(len(self.events),1)
        event=next(iter(self.events.values()));self.assertEqual(event['src'],'203.0.113.7')
        self.assertEqual(event['failure_count'],3);self.assertEqual(event['origin'],'auth_rule')
        self.ingest(5,src='203.0.113.50');self.assertEqual(len(self.events),1)

if __name__=='__main__':unittest.main()
