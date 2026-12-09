"""Authentication and isolation boundaries for recovery; no camera/VM access."""
import http.client
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from firewall import Policy
from server import Console,serve


class Video:
    def __init__(self,*a,**k):self.closed=False;self.started=False;self.thread=SimpleNamespace(is_alive=lambda:False)
    def start(self):self.started=True
    def image(self):return b'jpeg'
    def snapshot(self):return {'live':True}
    def close(self,clear=False):self.closed=True


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.path=Path(self.tmp.name)
        self.fw=SimpleNamespace(policy=Policy('192.168.219.184'),blocks=lambda:[],close=lambda:None)
        self.app=Console(self.path,'192.168.219.184',firewall=self.fw,video=False,demo=True)
        self.http=serve(self.app,0);self.worker=threading.Thread(target=self.http.serve_forever,daemon=True);self.worker.start()
    def tearDown(self):
        self.http.shutdown();self.http.server_close();self.app.close();self.worker.join();self.tmp.cleanup()
    def request(self,path,body=None,headers=None):
        conn=http.client.HTTPConnection('127.0.0.1',self.http.server_port,timeout=3)
        h={'Content-Type':'application/json',**(headers or {})}
        conn.request('GET' if body is None else 'POST',path,None if body is None else json.dumps(body),h)
        response=conn.getresponse();data=response.read();result=response.status,dict(response.getheaders()),json.loads(data);conn.close();return result
    def api(self):return {'X-Operator-Token':self.app.token}
    def trial(self):return {'X-Test-Token':self.app.test_csrf}
    def setup_video(self):
        self.old=Video();self.remote=Video();self.app.videos={'admin':self.old,'remote':self.remote}
        self.credentials={'username':'fixture-id','password':'fixture-current-secret'}
        (self.path/'rtsp_credentials.json').write_text(json.dumps(self.credentials))
    def done(self):
        self.app.recovery.thread.join(timeout=3);self.assertFalse(self.app.recovery.busy)
        return self.app.recovery.snapshot()
    def test_trial_end_requires_operator_not_just_a_trial_token(self):
        from unittest.mock import Mock
        end=Mock(return_value={'ok':True,'session_authorized':False})
        self.app.auth=SimpleNamespace(end_session=end)
        try:
            self.assertEqual(self.request('/api/operator/end-trial',{})[0],403)
            self.assertEqual(self.request('/api/operator/end-trial',{},self.trial())[0],403)
            self.assertEqual(self.request('/api/operator/end-trial',{},self.api()|{'Origin':'https://invalid.test'})[0],403)
            self.assertEqual(self.request('/api/operator/end-trial',{},self.api())[0],200)
            end.assert_called_once_with()
        finally:self.app.auth=None

    def test_code_is_private_rotates_and_revokes_previous_operator_cookie(self):
        code=self.app.recovery_code;old=self.app.session;old_ticket=self.app.ticket
        self.assertEqual((self.path/'console/recovery_code').stat().st_mode&0o077,0)
        self.assertEqual(self.request('/api/operator/recover',{'code':code})[0],403)
        self.assertEqual(self.request('/api/operator/recover',{'code':code},self.trial()|{'Origin':'https://invalid.test'})[0],403)
        self.assertEqual(self.request('/api/operator/recover',{'code':'invalid'},self.trial())[0],400)
        status,headers,data=self.request('/api/operator/recover',{'code':code},self.trial())
        self.assertEqual(status,200);self.assertEqual(data,{'ok':True});self.assertIn('HttpOnly',headers['Set-Cookie'])
        new_cookie=headers['Set-Cookie'].split(';')[0]
        self.assertTrue(self.request('/api/bootstrap',headers={'Cookie':new_cookie})[2]['authenticated'])
        self.assertFalse(self.request('/api/bootstrap',headers={'Cookie':'medsec_operator='+old})[2]['authenticated'])
        self.assertNotEqual(self.app.recovery_code,code)
        self.assertNotEqual(self.app.ticket,old_ticket)
        status,_,body=self.request('/api/bootstrap',headers={'Cookie':new_cookie})
        self.assertTrue(body['authenticated'])
        self.assertEqual(self.request('/api/operator/recover',{'code':code},self.trial())[0],400)
        self.assertNotIn(code,(self.path/'console/actions.jsonl').read_text())
        self.assertNotIn(self.app.recovery_code,json.dumps(self.request('/api/state')[2]))
    def test_recovery_guessing_is_bounded(self):
        for _ in range(5):self.assertEqual(self.request('/api/operator/recover',{'code':'invalid'},self.trial())[0],400)
        status,_,data=self.request('/api/operator/recover',{'code':self.app.recovery_code},self.trial())
        self.assertEqual(status,400);self.assertIn('1분',data['error'])
    def test_normal_recovery_requires_operator_and_valid_credentials_shape(self):
        self.setup_video()
        self.assertEqual(self.request('/api/recovery/normal',{})[0],403)
        self.assertEqual(self.request('/api/recovery/normal',{},self.trial())[0],403)
        self.assertEqual(self.request('/api/recovery/normal',{'username':'only-id'},self.api())[0],400)
        self.assertEqual(self.request('/api/recovery/normal',{},self.api()|{'Origin':'https://invalid.test'})[0],403)
        self.assertFalse(self.old.closed)
    def test_rejected_camera_auth_keeps_working_receiver_and_saved_account(self):
        self.setup_video()
        with patch('recovery.describe',return_value={'authorized':False,'status':401}):
            self.assertEqual(self.request('/api/recovery/normal',{'username':'fixture-other','password':'rejected-secret'},self.api())[0],200)
            result=self.done()
        self.assertEqual(result['status'],'credentials_rejected');self.assertFalse(self.old.closed)
        self.assertEqual(json.loads((self.path/'rtsp_credentials.json').read_text()),self.credentials)
        self.assertNotIn('rejected-secret',json.dumps(self.app.snapshot()))
    def test_successful_recovery_preserves_trial_alerts_and_ip_blocks(self):
        self.setup_video();event=self.app.demo_event();self.app.alert_count=3
        blocks=[{'src':'203.0.113.50','dst':self.app.camera,'dport':554}];self.app.blocks_cache=blocks
        new={'username':'fixture-new','password':'accepted-new-secret'}
        with patch('recovery.describe',return_value={'authorized':True,'status':200}),patch('recovery.VideoStream',Video):
            self.assertEqual(self.request('/api/recovery/normal',new,self.api())[0],200);result=self.done()
        self.assertEqual(result['status'],'complete');self.assertTrue(self.old.closed)
        self.assertIs(self.app.videos['remote'],self.remote);self.assertFalse(self.remote.closed)
        self.assertEqual(self.app.blocks_cache,blocks);self.assertIn(event['id'],self.app.events);self.assertEqual(self.app.alert_count,3)
        self.assertEqual(json.loads((self.path/'rtsp_credentials.json').read_text()),new)
        self.assertEqual((self.path/'rtsp_credentials.json').stat().st_mode&0o077,0)
    def test_slow_probe_keeps_status_responsive_and_rejects_duplicate_jobs(self):
        self.setup_video();entered=threading.Event();release=threading.Event()
        def slow(*a):entered.set();release.wait(3);return {'authorized':False}
        with patch('recovery.describe',side_effect=slow):
            try:
                self.assertEqual(self.request('/api/recovery/normal',{},self.api())[0],200);self.assertTrue(entered.wait(1))
                began=time.monotonic();self.assertEqual(self.request('/api/state')[0],200);self.assertLess(time.monotonic()-began,.5)
                self.assertEqual(self.request('/api/recovery/normal',{},self.api())[0],400)
            finally:release.set();self.done()
    def test_unavailable_saved_account_has_actionable_nonsecret_status(self):
        self.app.videos={'admin':Video()}
        self.app.recovery.submit({});result=self.done()
        self.assertEqual(result['status'],'credentials_required')

if __name__=='__main__':unittest.main()
