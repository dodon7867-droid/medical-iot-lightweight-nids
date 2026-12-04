"""Normal-only authentication novelty model; calibrated with real router logs.

This is a single-camera proof of concept, not an attack-accuracy benchmark.
The three-failure gate prevents an ordinary initial Digest challenge or one typo
from becoming an alert. The actual OneClassSVM novelty score is also required.
"""
from collections import deque
import hashlib
import json
import os
from pathlib import Path
import threading
import time

FEATURES=['failures_60s','failure_streak','failure_ratio','successes_60s','challenges_60s','distinct_users_60s']


class AuthWindow:
    def __init__(self):self.rows=deque(maxlen=512);self.streak=0;self.boot=None
    def add(self,row):
        if row['boot']!=self.boot:self.rows.clear();self.streak=0;self.boot=row['boot']
        now=row['mono_ms']
        while self.rows and now-self.rows[0]['mono_ms']>60000:self.rows.popleft()
        self.rows.append(row)
        if row['result'] in ('auth_failure','unauthorized_request'):self.streak+=1
        elif row['result']=='auth_success':self.streak=0
        return self.vector()
    def vector(self):
        self.streak=0
        for row in reversed(self.rows):
            if row['result']=='auth_success':break
            if row['result'] in ('auth_failure','unauthorized_request'):self.streak+=1
        failures=sum(r['result'] in ('auth_failure','unauthorized_request') for r in self.rows)
        successes=sum(r['result']=='auth_success' for r in self.rows)
        challenges=sum(r['result'] in ('challenge','challenge_refresh') for r in self.rows)
        users=len({r.get('username','') for r in self.rows if r.get('username')})
        return [failures,self.streak,failures/max(1,failures+successes),successes,challenges,users]


class AuthBaseline:
    def __init__(self,state):
        self.path=Path(state)/'console/auth_baseline.joblib'
        self.lock=threading.RLock();self.model=None;self.rows=0;self.fitted_at=None;self.fingerprint=None
        if self.path.exists() and self.path.stat().st_mode&0o077==0:
            import joblib
            bundle=joblib.load(self.path)
            if bundle.get('features')==FEATURES and bundle.get('version')==1:
                self.model=bundle['model'];self.rows=bundle['rows'];self.fitted_at=bundle['fitted_at'];self.fingerprint=bundle['fingerprint']
    def fit(self,rows):
        import joblib
        import numpy as np
        from sklearn.pipeline import make_pipeline
        from sklearn.preprocessing import StandardScaler
        from sklearn.svm import OneClassSVM
        data=np.asarray(rows,dtype=float)
        if data.ndim!=2 or data.shape[0]<12 or data.shape[1]!=len(FEATURES) or not np.isfinite(data).all() or (data[:,0]!=0).any():
            raise ValueError('Normal-only gateway calibration is required')
        model=make_pipeline(StandardScaler(),OneClassSVM(kernel='rbf',gamma='scale',nu=.05))
        model.fit(data)
        with self.lock:
            self.model=model;self.rows=len(data);self.fitted_at=time.time()
            self.fingerprint=hashlib.sha256(json.dumps(rows,separators=(',',':')).encode()).hexdigest()
            bundle={'version':1,'features':FEATURES,'model':model,'rows':self.rows,'fitted_at':self.fitted_at,'fingerprint':self.fingerprint}
            self.path.parent.mkdir(parents=True,exist_ok=True)
            temporary=self.path.with_suffix('.new')
            joblib.dump(bundle,temporary);temporary.chmod(0o600);os.replace(temporary,self.path)
    def score(self,vector):
        with self.lock:
            if self.model is None:return None
            prediction=int(self.model.predict([vector])[0]);score=float(self.model.decision_function([vector])[0])
            return {'model':'OneClassSVM','prediction':prediction,'decision_score':score,'features':dict(zip(FEATURES,vector)),
                    'baseline_rows':self.rows,'baseline_id':self.fingerprint[:12],
                    'training':'real OpenWrt normal-auth windows; single-camera proof of concept'}
    def snapshot(self):
        with self.lock:return {'ready':self.model is not None,'model':'OneClassSVM','baseline_rows':self.rows,'fitted_at':self.fitted_at,
                               'baseline_id':self.fingerprint[:12] if self.fingerprint else None,
                               'scope':'정상 인증 로그로 학습한 단일 카메라 실험용 이상 탐지'}
