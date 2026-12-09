import http.client,json,threading,time,unittest
from unittest.mock import patch
from integration_server import serve,redact_state
from operator_relay import Operator,replay_rows,TEST,CAMERA

class EvidenceTests(unittest.TestCase):
    def test_replay_keeps_original_time_and_camera_origin(self):
        e={'ts':'2026-12-07T16:12:24Z','src':CAMERA,'dst':'10.0.10.33','dport':22,'tier':3,'why':{},'label':'Lateral movement','action':'alert'}
        r=replay_rows(6,[e],time.time(),'run')[0]
        self.assertEqual((r['ts'],r['src'],r['dst']),(e['ts'],e['src'],e['dst']))
        self.assertEqual(r['source'],'scenario-replay');self.assertIn('replayed_at',r)
    def test_replayed_event_is_not_a_firewall_candidate(self):
        class Router:
            def events(self):return time.time(),[]
            def policy(self):return False
            def journal(self):return [{'kind':'replay','events':[{'id':'a'*24,'ts':time.time(),'src':TEST,'dst':CAMERA,'tier':3,'action':'alert','scenario':5,'source':'scenario-replay'}]}]
        op=Operator(Router(),lambda role:{'status':'streaming'},None)
        try:self.assertIsNone(op.refresh()['candidate'])
        finally:op.pool.shutdown()
    def test_record_only_native_event_not_a_candidate(self):
        class Router:
            def events(self):return time.time(),[{'id':'b'*24,'ts':time.time(),'src':TEST,'dst':CAMERA,'tier':3,'action':'alert','label':'Recon','notify':False}]
            def policy(self):return False
            def journal(self):return []
        op=Operator(Router(),lambda role:{'status':'streaming'},None)
        try:self.assertIsNone(op.refresh()['candidate'])
        finally:op.pool.shutdown()
    def test_projection_masks_audited_ids_and_terminal_ids(self):
        raw=json.dumps({'auth':{'username':'same-as-password','logs':[{'username':'same-as-password'}],'terminal':[{'message':'$ rtsp-login --id same-as-password --password ********'}]}}).encode()
        self.assertNotIn(b'same-as-password',redact_state(raw))

class GatewayTests(unittest.TestCase):
    def setUp(self):
        self.server=serve(0);self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
    def tearDown(self):self.server.shutdown();self.server.server_close();self.thread.join()
    def request(self,method,path,headers=None,body=None):
        c=http.client.HTTPConnection('127.0.0.1',self.server.server_port,timeout=3)
        c.request(method,path,body,headers or {});r=c.getresponse();value=(r.status,r.read());c.close();return value
    def test_untrusted_host_rejected(self):self.assertEqual(self.request('GET','/',{'Host':'attacker.example'})[0],403)
    def test_external_document_navigation_allowed_but_api_denied(self):
        h={'Sec-Fetch-Site':'cross-site','Sec-Fetch-Mode':'navigate','Sec-Fetch-Dest':'document'}
        self.assertEqual(self.request('GET','/',h)[0],200)
        self.assertEqual(self.request('GET','/api/state',h)[0],403)
    def test_cross_origin_post_never_contacts_upstream(self):
        self.assertEqual(self.request('POST','/api/action',{'Origin':'https://attacker.example','Content-Type':'application/json'},'{}')[0],403)
    def test_arbitrary_proxy_destination_rejected(self):self.assertEqual(self.request('GET','/http://example.com')[0],404)
    def test_unknown_action_rejected(self):self.assertEqual(self.request('POST','/api/anything',{'Content-Type':'application/json'},'{}')[0],404)
    def test_anonymous_action_remains_forbidden(self):
        self.assertEqual(self.request('POST','/api/action',{'Content-Type':'application/json'},'{}')[0],403)
    def test_unified_monitor_and_assets_are_local_static_resources(self):
        for path in ['/live-console','/live-console.css','/live-console.js','/live-contract.js']:
            self.assertEqual(self.request('GET',path)[0],200)
    def test_unified_monitor_top_level_navigation_keeps_api_guard(self):
        headers={'Sec-Fetch-Site':'cross-site','Sec-Fetch-Mode':'navigate','Sec-Fetch-Dest':'document'}
        self.assertEqual(self.request('GET','/live-console',headers)[0],200)
        self.assertEqual(self.request('GET','/api/bootstrap',headers)[0],403)

if __name__=='__main__':unittest.main()
