"""Data-free operator boundary tests; never contact a camera or real firewall."""
import http.client
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
import subprocess
import sys
from unittest.mock import patch

from firewall import Firewall,Policy,PolicyError
from server import Console,serve


class FakeFirewall:
    def __init__(self):
        self.policy=Policy('192.168.219.184')
        self.entries=[]
        self.calls=[]
    def apply(self,event,action,ttl):
        src,dst,ttl=self.policy.validate(event,ttl)
        self.calls.append(action)
        self.entries=[{'src':src,'dst':dst,'dport':554}] if action=='block' else []
        return list(self.entries)
    def blocks(self):return list(self.entries)
    def close(self):self.entries=[]


class ConsoleTests(unittest.TestCase):
    def test_team_model_configuration_cannot_accept_experimental_health(self):
        import hashlib
        root=Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as state:
            with patch.dict('os.environ',{'MEDSEC_MODEL_DIR':str(root/'deploy/integration/models'),
                                        'MEDSEC_ALERT_CONFIG':str(root/'configs/alert_config.json')}):
                app=Console(state,'192.168.219.184',firewall=FakeFirewall(),video=False)
            try:
                self.assertEqual(app.manifest['upstream_commit'],'7f7fbd9758e71f9dfffc33465e3bb353ddad3dc4')
                self.assertEqual(app.config_id,hashlib.sha256((root/'configs/alert_config.json').read_bytes()).hexdigest()[:16])
                experimental=hashlib.sha256((root/'deploy/runtime/models/model_bundle.c').read_bytes()).hexdigest()
                with self.assertRaises(ValueError):
                    app.ingest({'type':'health','status':'ready','features':7,'model_id':experimental,'config_id':app.config_id})
            finally:app.close()

    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.fw=FakeFirewall()
        self.app=Console(self.tmp.name,'192.168.219.184',firewall=self.fw,demo=True,video=False)
        self.http=serve(self.app,0)
        self.thread=threading.Thread(target=self.http.serve_forever,daemon=True)
        self.thread.start()
        self.port=self.http.server_port
    def tearDown(self):
        self.http.shutdown();self.http.server_close();self.app.close();self.thread.join()
        self.tmp.cleanup()
    def request(self,path,body=None,headers=None,raw=None):
        conn=http.client.HTTPConnection('127.0.0.1',self.port,timeout=3)
        h=dict(headers or {})
        if body is not None:
            h.setdefault('Content-Type','application/json')
            raw=json.dumps(body)
        conn.request('POST' if raw is not None else 'GET',path,raw,headers=h)
        response=conn.getresponse();data=response.read()
        result=(response.status,dict(response.getheaders()),data)
        conn.close()
        return result
    def api(self):return {'X-Operator-Token':self.app.token}
    def action(self,event,action='block',**kwargs):
        return {'event_id':event['id'],'action':action,'reason':'authorized unit test',**kwargs}

    def test_attacker_policy_remains_camera_only_and_protects_normal_user(self):
        policy=Policy('192.168.219.184')
        event={'src':'203.0.113.7','dst':'192.168.219.184','dport':554,'proto':6}
        self.assertEqual(policy.validate(event,30),('203.0.113.7','192.168.219.184',30))
        for change in [{'src':'10.0.40.10'},{'src':'203.0.113.8'},{'dport':23},{'dst':'192.168.219.185'}]:
            with self.assertRaises(PolicyError):policy.validate({**event,**change},30)

    def test_read_only_bootstrap_cannot_act(self):
        status,_,data=self.request('/api/bootstrap')
        self.assertEqual(status,200)
        bootstrap=json.loads(data)
        self.assertFalse(bootstrap['authenticated']);self.assertIsNone(bootstrap['csrf'])
        self.assertFalse(bootstrap['trial_authenticated']);self.assertIsInstance(bootstrap['test_csrf'],str)
        self.assertEqual(self.request('/api/demo-event',{})[0],403)
        self.assertEqual(self.fw.calls,[])

    def test_one_time_cookie_requires_csrf(self):
        path='/operator/'+self.app.ticket
        status,headers,_=self.request(path)
        self.assertEqual(status,303)
        self.assertIn('HttpOnly',headers['Set-Cookie'])
        self.assertIn('SameSite=Strict',headers['Set-Cookie'])
        self.assertEqual(self.request(path)[0],403)
        cookie=headers['Set-Cookie'].split(';')[0]
        h={'Cookie':cookie}
        status,_,data=self.request('/api/bootstrap',headers=h)
        self.assertEqual(status,200)
        csrf=json.loads(data)['csrf'];self.assertTrue(csrf)
        self.assertEqual(self.request('/api/demo-event',{},h)[0],403)
        h['X-CSRF-Token']=csrf
        self.assertEqual(self.request('/api/demo-event',{},h)[0],200)
        self.assertEqual(self.fw.calls,[])

    def test_video_requires_operator_or_successful_trial_cookie(self):
        from types import SimpleNamespace
        video=lambda:SimpleNamespace(image=lambda:b'jpeg-fixture',close=lambda:None)
        self.app.videos={'admin':video(),'remote':video()}
        self.app.auth=SimpleNamespace(authorized=False,cookie_valid=lambda c:c=='valid-trial',close=lambda:None)
        operator={'Cookie':'medsec_operator='+self.app.session};trial={'Cookie':'medsec_trial=valid-trial'}
        self.assertEqual(self.request('/api/video/admin.jpg')[1]['Content-Type'],'image/svg+xml')
        self.assertEqual(self.request('/api/video/admin.jpg',headers=operator)[2],b'jpeg-fixture')
        self.assertEqual(self.request('/api/video/remote.jpg',headers=operator)[1]['Content-Type'],'image/svg+xml')
        self.assertEqual(self.request('/api/video/remote.jpg',headers=trial)[1]['Content-Type'],'image/svg+xml')
        self.app.auth.authorized=True
        self.assertEqual(self.request('/api/video/remote.jpg')[1]['Content-Type'],'image/svg+xml')
        self.assertEqual(self.request('/api/video/remote.jpg',headers={'Cookie':'medsec_trial=wrong'})[1]['Content-Type'],'image/svg+xml')
        self.assertEqual(self.request('/api/video/remote.jpg',headers=trial)[2],b'jpeg-fixture')
        self.app.auth.authorized=False
        self.assertEqual(self.request('/api/video/remote.jpg',headers=trial)[1]['Content-Type'],'image/svg+xml')

    def test_log_export_is_operator_only_and_filters_secret_fields(self):
        from types import SimpleNamespace
        self.app.auth=SimpleNamespace(close=lambda:None)
        self.fw.remote=lambda *a,**k:json.dumps({'version':1,'result':'auth_failure','password':'must-not-export','Authorization':'must-not-export'})
        self.assertEqual(self.request('/api/auth/logs.jsonl')[0],403)
        status,headers,data=self.request('/api/auth/logs.jsonl',headers=self.api())
        self.assertEqual(status,200)
        self.assertEqual(json.loads(data),{'version':1,'result':'auth_failure'})

    def test_host_origin_and_cross_site_rejected_even_with_api_key(self):
        for extra in [{'Host':'attacker.invalid'},{'Origin':'https://attacker.invalid'},
                      {'Sec-Fetch-Site':'cross-site'}]:
            self.assertEqual(self.request('/api/demo-event',{},self.api()|extra)[0],403)
        self.assertEqual(self.fw.calls,[])

    def test_shape_size_and_content_type_rejected(self):
        self.assertEqual(self.request('/api/action',headers=self.api()|{'Content-Type':'text/plain'},raw='{}')[0],415)
        self.assertEqual(self.request('/api/action',headers=self.api()|{'Content-Type':'application/json'},raw='x'*4097)[0],400)
        self.assertEqual(self.request('/api/action',headers=self.api()|{'Content-Type':'application/json'},raw='[]')[0],400)
        self.assertEqual(self.request('/api/action',headers=self.api()|{'Content-Type':'application/json'},raw='{')[0],400)
        self.assertEqual(self.fw.calls,[])

    def test_unknown_and_protected_events_cannot_block(self):
        event=self.app.demo_event()
        event['src']='10.0.40.10'
        self.assertEqual(self.request('/api/action',self.action(event),self.api())[0],400)
        self.assertEqual(self.request('/api/action',self.action({'id':'forged'}),self.api())[0],400)
        self.assertEqual(self.fw.calls,[])

    def test_body_cannot_override_trusted_event_target(self):
        event=self.app.demo_event()
        body=self.action(event,src='10.0.40.10',dst='8.8.8.8',dport=443,ttl=10)
        status,_,_=self.request('/api/action',body,self.api())
        self.assertEqual(status,200)
        self.assertEqual(self.fw.entries,[{'src':'203.0.113.50','dst':'192.168.219.184','dport':554}])
        self.assertEqual(self.app.audit[0]['actor'],'local-api')

    def test_ttl_bounds_and_stale_event(self):
        event=self.app.demo_event()
        for ttl in [0,4,601,True,'10']:
            self.assertEqual(self.request('/api/action',self.action(event,ttl=ttl),self.api())[0],400)
        event['received_at']=time.time()-901
        self.assertEqual(self.request('/api/action',self.action(event),self.api())[0],400)
        self.assertEqual(self.fw.calls,[])

    def test_expiry_is_observed_and_persisted(self):
        event=self.app.demo_event()
        self.app.action(self.action(event,ttl=5))
        self.fw.entries=[]
        self.app.refresh_firewall()
        self.assertEqual(event['status'],'expired')
        self.assertEqual(self.app.audit[0]['action'],'expire')
        rows=[json.loads(x) for x in (Path(self.tmp.name)/'console/actions.jsonl').read_text().splitlines()]
        self.assertEqual([x['action'] for x in rows],['block','expire'])
        self.assertEqual(rows[-1]['actor'],'firewall-observer')

    def test_predictions_never_call_firewall_and_health_checks_schema(self):
        health={'type':'health','status':'ready','features':self.app.manifest['n_features'],
                'model_id':self.app.model_id,'config_id':self.app.config_id}
        self.app.ingest(health)
        event={'type':'alert','id':1,'src':'203.0.113.50','dst':self.app.camera,
               'sport':1000,'dport':554,'proto':6,'behavior':'Login guess'}
        self.app.ingest(event)
        self.assertEqual(self.app.alert_count,1)
        self.assertEqual(self.fw.calls,[])
        with self.assertRaises(ValueError):
            self.app.ingest({'type':'health','status':'ready','features':-1})
        with self.assertRaises(ValueError):
            self.app.ingest(health|{'model_id':'wrong-model-with-same-schema'})

    def test_actual_model_predictions_and_authentication_rules_have_separate_provenance(self):
        base={'id':100,'src':'203.0.113.50','dst':self.app.camera,'sport':40001,'dport':554,'proto':6,
              'behavior':'Benign','origin':'model','raw_flag':False,
              'models':[{'head':head,'label':'Benign','class_id':0,'class_probability':-1,'attack_probability':-1} for head in ('flood','guess','stage')]}
        self.app.ingest(dict(base,type='verdict'))
        self.app.ingest(dict(base,type='alert',id=101,behavior='Service flood',raw_flag=True))
        self.app.add_event(dict(base,type='alert',id='rule-fixture',origin='auth_rule',received_at=time.time(),failure_count=3))
        snapshot=self.app.snapshot()
        self.assertEqual(snapshot['alert_sources']['model'],1);self.assertEqual(snapshot['alert_sources']['auth_rule'],1)
        self.assertEqual(snapshot['verdicts'][0]['models'][0]['label'],'Benign')
        self.assertFalse(snapshot['model_assessment']['rtsp_attack_qualified']);self.assertEqual(self.fw.calls,[])

    def test_demo_disabled_does_not_create_alert(self):
        self.app.demo=False
        self.assertEqual(self.request('/api/demo-event',{},self.api())[0],400)
        self.assertEqual(len(self.app.events),0)

    def test_duplicate_port_does_not_rotate_live_operator_credentials(self):
        token=(Path(self.tmp.name)/'console/session_token').read_text()
        recovery=(Path(self.tmp.name)/'console/recovery_code').read_text()
        result=subprocess.run([sys.executable,str(Path(__file__).with_name('server.py')),
                               '--state',self.tmp.name,'--no-video','--port',str(self.port)],
                              capture_output=True,text=True,timeout=5)
        self.assertNotEqual(result.returncode,0)
        self.assertEqual((Path(self.tmp.name)/'console/session_token').read_text(),token)
        self.assertEqual((Path(self.tmp.name)/'console/recovery_code').read_text(),recovery)
        self.assertEqual(self.request('/api/demo-event',{},self.api())[0],200)

    def test_slow_firewall_poll_keeps_state_responsive(self):
        self.app.stop_event.set()
        entered=threading.Event();release=threading.Event()
        def slow():
            entered.set();release.wait(2);return []
        self.fw.blocks=slow
        thread=threading.Thread(target=self.app.refresh_firewall)
        thread.start();self.assertTrue(entered.wait(1))
        timer=threading.Timer(1,release.set);timer.start()
        try:
            started=time.monotonic();self.app.snapshot()
            self.assertLess(time.monotonic()-started,0.3)
        finally:release.set();thread.join();timer.cancel()

    def test_stale_poll_cannot_clear_a_newer_approved_block(self):
        self.app.stop_event.set()
        entered=threading.Event();release=threading.Event()
        def stale():
            entered.set();release.wait(2);return []
        self.fw.blocks=stale
        event=self.app.demo_event()
        thread=threading.Thread(target=self.app.refresh_firewall)
        thread.start();self.assertTrue(entered.wait(1))
        try:self.app.action(self.action(event,ttl=5))
        finally:release.set();thread.join()
        self.assertEqual(event['status'],'blocked')
        self.assertEqual(len(self.app.blocks_cache),1)
        self.assertFalse(any(row['action']=='expire' for row in self.app.audit))

    def test_slow_approved_action_keeps_collection_state_responsive(self):
        self.app.stop_event.set()
        entered=threading.Event();release=threading.Event()
        original=self.fw.apply
        def slow(*args):
            entered.set();release.wait(2);return original(*args)
        self.fw.apply=slow
        event=self.app.demo_event()
        thread=threading.Thread(target=lambda:self.app.action(self.action(event,ttl=5)))
        thread.start();self.assertTrue(entered.wait(1))
        timer=threading.Timer(1,release.set);timer.start()
        try:
            started=time.monotonic();self.app.snapshot()
            self.assertLess(time.monotonic()-started,0.3)
        finally:release.set();thread.join();timer.cancel()
        self.assertEqual(event['status'],'blocked')

    def test_poll_started_during_action_cannot_override_completed_change(self):
        self.app.stop_event.set()
        action_started=threading.Event();allow_action=threading.Event()
        poll_started=threading.Event();allow_poll=threading.Event()
        original=self.fw.apply
        def delayed_action(*args):
            action_started.set();allow_action.wait(2);return original(*args)
        def old_read():
            poll_started.set();allow_poll.wait(2);return []
        self.fw.apply=delayed_action;self.fw.blocks=old_read
        event=self.app.demo_event()
        action=threading.Thread(target=lambda:self.app.action(self.action(event,ttl=5)))
        action.start();self.assertTrue(action_started.wait(1))
        poll=threading.Thread(target=self.app.refresh_firewall)
        poll.start();self.assertTrue(poll_started.wait(1))
        try:
            allow_action.set();action.join(timeout=2)
            self.assertFalse(action.is_alive())
        finally:allow_action.set();allow_poll.set();action.join();poll.join()
        self.assertEqual(event['status'],'blocked')
        self.assertEqual(len(self.app.blocks_cache),1)

    def test_uncertain_mutation_is_reconciled_from_kernel_readback(self):
        self.app.stop_event.set()
        event=self.app.demo_event();original=self.fw.apply
        def uncertain(*args):
            original(*args)
            raise RuntimeError('Readback lost after mutation')
        self.fw.apply=uncertain
        with self.assertRaises(RuntimeError):self.app.action(self.action(event,ttl=5))
        self.assertEqual(event['status'],'unconfirmed')
        self.app.refresh_firewall()
        self.assertEqual(event['status'],'blocked')
        self.assertEqual(self.app.audit[0]['action'],'reconcile')
        self.fw.apply=original
        self.app.action(self.action(event,action='unblock'))
        self.assertEqual(event['status'],'released')

    def test_only_read_only_transport_calls_are_retried(self):
        fw=Firewall(self.tmp.name,'192.168.219.184')
        failed=subprocess.CompletedProcess([],255,'','transport interrupted')
        passed=subprocess.CompletedProcess([],0,'ok','')
        with patch('firewall.subprocess.run',side_effect=[failed,passed]) as invoke:
            self.assertEqual(fw.remote('nft -j list tables',retry_read=True),'ok')
            self.assertEqual(invoke.call_count,2)
        with patch('firewall.subprocess.run',return_value=failed) as invoke:
            with self.assertRaises(RuntimeError):fw.remote('nft add element ...')
            self.assertEqual(invoke.call_count,1)

    def test_old_firewall_state_is_explicitly_marked_uncertain(self):
        self.app.stop_event.set()
        self.app.last_firewall_refresh=time.time()-11
        self.assertIsNotNone(self.app.snapshot()['firewall_error'])
        self.app.refresh_firewall()
        self.assertIsNone(self.app.snapshot()['firewall_error'])

    def test_non_ascii_authentication_headers_are_rejected_without_disconnect(self):
        self.assertEqual(self.request('/api/demo-event',{}, {'X-Operator-Token':'é'})[0],403)
        self.assertEqual(self.request('/api/demo-event',{},
                         {'Cookie':'medsec_operator='+self.app.session,'X-CSRF-Token':'é'})[0],403)
        self.assertEqual(self.fw.calls,[])

    def test_other_devices_are_context_observations_not_camera_verdicts(self):
        event={'type':'verdict','id':1,'src':'10.0.40.10','dst':'10.0.10.33',
               'sport':40000,'dport':1883,'proto':6,'behavior':'Service flood','raw_flag':True}
        self.app.ingest(event)
        self.app.ingest(event|{'type':'alert'})
        self.assertEqual(self.app.context_flows,1)
        self.assertEqual(self.app.context_alerts,1)
        self.assertEqual((self.app.flow_count,self.app.raw_flags,self.app.alert_count),(0,0,0))
        self.assertEqual(self.fw.calls,[])

    def test_unverified_capture_command_cannot_replace_operator_credentials(self):
        token=(Path(self.tmp.name)/'console/session_token').read_text()
        with self.assertRaises(ValueError):
            Console(self.tmp.name,self.app.camera,firewall=self.fw,video=False,command={'start':['true']})
        self.assertEqual((Path(self.tmp.name)/'console/session_token').read_text(),token)


if __name__=='__main__':unittest.main()
