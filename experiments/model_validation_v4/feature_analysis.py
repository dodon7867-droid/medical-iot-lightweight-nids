"""Validation-only, noncausal feature sensitivity; no fitting or public-test prediction."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import time
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--repo',type=Path,required=True);parser.add_argument('--private',type=Path,required=True)
args=parser.parse_args();ROOT=args.repo;PRIVATE=args.private;PUBLIC=ROOT/'experiments/model_validation_v4'
sys.path[:0]=[str(ROOT/'experiments/model_selection'),str(ROOT/'src')]
import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import f1_score,balanced_accuracy_score
from finalize import matrix
plan='''# Feature sensitivity protocol

## Material Passport
- Origin Skill: experiment-agent
- Origin Mode: run
- Origin Date: 2026-12-04 KST
- Verification Status: PLAN_LOCKED_BEFORE_EXECUTION
- Version Label: model_validation_v4_feature_sensitivity

Use the already-fitted adapted v4 candidate and original validation partition only. No new fitting, model selection, threshold selection, public test, RunB, or runtime action. Freeze seeds202612040/041/042 and shuffle each of seven feature columns marginally across validation rows. Report mean/range deltas in union binary false-positive rate, missed-attack rate, F1 and balanced accuracy. Also report each head's impurity-based feature importance. Three shuffles measure sensitivity, not a confidence interval or causal effect. Correlated features, unrealistic shuffled combinations, capture/time/label artifacts and source-window construction limit interpretation. Hard timeout300sec, one thread, output/process monitoring.
'''
(PUBLIC/'FEATURE_PLAN.md').write_text(plan)
lock={'plan_sha256':hashlib.sha256((PUBLIC/'FEATURE_PLAN.md').read_bytes()).hexdigest(),
      'model_sha256':hashlib.sha256((PRIVATE/'adapted_models.joblib').read_bytes()).hexdigest(),
      'seeds':[202612040,202612041,202612042],'created_utc':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())}
(PUBLIC/'feature_plan.lock.json').write_text(json.dumps(lock,indent=2)+'\n')
prepared=joblib.load(Path.home()/'nids-lab/model-study/run-v1/prepared.joblib');va=prepared['va'];frame=prepared['D'].loc[va];ys=prepared['ys'][va]
bundle=joblib.load(PRIVATE/'adapted_models.joblib');features=bundle['features'];X=matrix(frame,features);truth=ys!='Benign'
for model in bundle['models'].values():
    if hasattr(model,'n_jobs'):model.n_jobs=1
def score(X):
    pred=np.logical_or.reduce([m.predict(X)!='Benign' for m in bundle['models'].values()])
    return {'fpr':float(pred[~truth].mean()),'missed_attack_rate':float((~pred[truth]).mean()),
            'binary_f1':float(f1_score(truth,pred)),'balanced_accuracy':float(balanced_accuracy_score(truth,pred))}
baseline=score(X);rows=[];started=time.monotonic()
for index,feature in enumerate(features):
    values=[]
    for seed in lock['seeds']:
        changed=X.copy();changed[:,index]=changed[np.random.default_rng(seed).permutation(len(changed)),index]
        metric=score(changed);values.append({key:metric[key]-baseline[key] for key in metric})
    row={'feature':feature,'mean_delta':{k:float(np.mean([r[k] for r in values])) for k in baseline},
         'range_delta':{k:[float(min(r[k] for r in values)),float(max(r[k] for r in values))] for k in baseline}}
    rows.append(row);print('[FEATURE]',json.dumps(row),flush=True)
counts=pd.Series(ys).value_counts().astype(int).to_dict()
result={'validation_rows':len(X),'class_counts':counts,'always_attack_accuracy':float(truth.mean()),'baseline':baseline,
        'permutation_sensitivity':rows,'head_impurity_importance':{h:dict(zip(features,map(float,m.feature_importances_))) for h,m in bundle['models'].items()},
        'seeds':lock['seeds'],'seconds':time.monotonic()-started,'public_test_predictions':0,'lab_RunB_read':False,
        'interpretation':'descriptive, noncausal, reused original validation; three random shuffles are not confidence intervals',
        'limits':['Marginal shuffles may create implausible combinations and break correlated substitutes.',
                  'Impurity importance can favor continuous/cardinal features; it is not causality.',
                  'Original labels use testbed identities; raw IP is absent from model inputs but source-based windows retain topology/workload patterns.',
                  'Validation is not a globally time-disjoint or new-device holdout; previous adaptive choices used it.',
                  'These Flow labels do not establish physical RTSP authentication attack accuracy.']}
(PUBLIC/'feature_analysis.json').write_text(json.dumps(result,indent=2)+'\n');(PRIVATE/'feature_analysis.json').write_text(json.dumps(result,indent=2)+'\n')
print('[FEATURE_COMPLETE]',result['seconds'],flush=True)
