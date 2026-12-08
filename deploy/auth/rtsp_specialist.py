"""Qualified lab authentication model; aggregation on WSL, scoring on OpenWrt.

The traffic classifiers retain their original labels. This independent model
learns from completed authentication episodes, and never applies a firewall rule.
"""
from collections import deque
import json,math,queue,threading,time,uuid
from pathlib import Path
from rtsp_episode import EpisodeTracker,FEATURES

class RtspSpecialist:
    def __init__(self,app,start_worker=True,runner=None,metadata=None):
        self.app=app;self.lock=threading.RLock();self.stop_event=threading.Event()
        self.tracker=EpisodeTracker();self.queue=queue.Queue(maxsize=32)
        self.started_us=int(time.time()*1e6);self.latest=deque(maxlen=30)
        self.error=None;self.scored=0;self.alerts=0;self.runner=runner or self.native_score
        try:
            self.metadata=metadata if metadata is not None else json.loads((app.state/'rtsp-auth-v5/metadata.json').read_text())
            if self.metadata.get('features')!=FEATURES:raise ValueError('Feature schema mismatch')
            self.qualified=self.metadata.get('lab_qualified') is True
            if not isinstance(self.metadata.get('model_id'),str):raise ValueError('Missing model identity')
            threshold=self.metadata.get('threshold')
            if not isinstance(threshold,(int,float)) or not math.isfinite(threshold) or not .5<threshold<=1:raise ValueError('Invalid threshold')
        except (OSError,ValueError,TypeError):
            self.metadata={};self.qualified=False;self.error='검증된 RTSP 모델을 불러오지 못했습니다.'
        if start_worker:
            threading.Thread(target=self.watch,name='rtsp-native-model',daemon=True).start()

    def ingest(self,row):
        if not self.qualified:return
        # A reconnect must not turn historic audit rows into fresh warnings.
        if not isinstance(row.get('ts_us'),(int,float)) or row['ts_us']<self.started_us:return
        with self.lock:
            try:done=self.tracker.add(row)
            except ValueError:self.error='인증 구간 입력 한도/형식 오류';return
        self.enqueue(done)

    def enqueue(self,episodes):
        for episode in episodes:
            if episode['reason']!='idle':continue
            try:self.queue.put_nowait(episode)
            except queue.Full:
                with self.lock:self.error='인증 모델 처리 대기 한도 초과 · 해당 구간 미판정'

    def watch(self):
        while not self.stop_event.wait(.5):
            with self.lock:done=self.tracker.flush()
            self.enqueue(done)
            try:episode=self.queue.get_nowait()
            except queue.Empty:continue
            try:self.score_episode(episode)
            except Exception:
                with self.lock:self.error='OpenWrt 모델 추론 실패 · 규칙 경고와 별도 확인 필요'
            finally:self.queue.task_done()

    def native_score(self,values):
        if len(values)!=len(FEATURES) or not all(math.isfinite(v) and v>=0 for v in values):raise ValueError('Invalid features')
        # Numeric-only shell arguments; no username, credential or network input.
        command='/opt/medsec-auth/rtsp_auth_score '+' '.join(format(float(v),'.17g') for v in values)
        return json.loads(self.app.firewall.remote(command))

    def score_episode(self,episode):
        result=self.runner(episode['features'])
        if result.get('model_id')!=self.metadata['model_id']:raise ValueError('Native model identity differs')
        score=result.get('score');threshold=result.get('threshold');prediction=result.get('prediction')
        if not isinstance(score,(int,float)) or not math.isfinite(score) or not 0<=score<=1:raise ValueError('Invalid score')
        if not isinstance(threshold,(int,float)) or abs(threshold-self.metadata['threshold'])>1e-12:raise ValueError('Threshold mismatch')
        if prediction not in ('guessing_pattern','typical','uncertain'):raise ValueError('Unknown prediction')
        expected='guessing_pattern' if score>=threshold else 'typical' if score<=1-threshold else 'uncertain'
        if prediction!=expected:raise ValueError('Prediction mismatch')
        evidence={'src':episode['src'],'dst':episode['dst'],'received_at':time.time(),
                  'model_id':result['model_id'],'score':score,'threshold':threshold,'prediction':prediction,
                  'features':dict(zip(FEATURES,episode['features'])),'events':episode['events'],
                  'runtime':'OpenWrt native C','aggregation_runtime':'WSL gateway-log episode aggregator',
                  'qualification':'controlled_lab_only','episode_idle_seconds':self.tracker.idle_seconds}
        with self.lock:self.latest.appendleft(evidence);self.scored+=1;self.error=None
        if prediction!='guessing_pattern' or not self.qualified:return
        event=dict(evidence,type='alert',id=uuid.uuid4().hex[:24],sport=0,dport=554,proto=6,
                   behavior='RTSP password guessing pattern',origin='auth_model',demo=False,
                   evidence_type='learned_auth_episode',model_qualified=True,models=[])
        with self.app.lock:
            self.app.alert_count+=1;self.app.add_event(event)
        with self.lock:self.alerts+=1

    def snapshot(self):
        with self.lock:
            return {'enabled':self.qualified,'lab_qualified':self.qualified,'model_id':self.metadata.get('model_id'),
                    'threshold':self.metadata.get('threshold'),'features':FEATURES,'error':self.error,
                    'scored':self.scored,'alerts':self.alerts,'pending_episodes':len(self.tracker.sources),
                    'queue_depth':self.queue.qsize(),'latest':list(self.latest),
                    'episode_idle_seconds':self.tracker.idle_seconds,
                    'runtime':'OpenWrt native C','aggregation_runtime':'WSL',
                    'scope':'Controlled lab only; not proof of intent or field accuracy',
                    'validation':self.metadata.get('validation'), 'holdout':self.metadata.get('holdout')}

    def close(self):self.stop_event.set()
