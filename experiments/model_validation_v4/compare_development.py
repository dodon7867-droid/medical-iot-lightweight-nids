"""Bounded development comparison. Never predicts MedSec public test or lab RunB."""
import argparse
import ctypes
import hashlib
import itertools
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--repo',type=Path,required=True)
parser.add_argument('--private',type=Path,required=True)
group=parser.add_mutually_exclusive_group(required=True)
group.add_argument('--camera-a',type=Path)
group.add_argument('--camera-features',type=Path)
parser.add_argument('--first',type=Path,default=Path.home()/'nids-lab/model-study/run-v1')
parser.add_argument('--rolling',type=Path,default=Path.home()/'nids-lab/model-study/run-v2')
args=parser.parse_args();ROOT=args.repo;PRIVATE=args.private
assert subprocess.check_output(['git','branch','--show-current'],cwd=ROOT,text=True).strip()=='physical-camera-nids'
if (PRIVATE/'result.json').exists():raise SystemExit('Use a fresh private output directory; completed experiments are not overwritten.')
PUBLIC=ROOT/'experiments/model_validation_v4';PUBLIC.mkdir(parents=True,exist_ok=True)
PRIVATE.mkdir(parents=True,exist_ok=True,mode=0o700)
os.umask(0o077)
sys.path[:0]=[str(ROOT/'experiments/model_selection'),str(ROOT/'src')]
import joblib
import numpy as np
import pandas as pd
from compare_models import make_model,model_bytes,evaluate_head,WEIGHTS,signed_log
from finalize import eligible,matrix
from export_c import export_bundle
from common import DETECTORS,class_weights

HEADS=['flood','guess','stage']
FIRST=args.first;ROLL=args.rolling
plan='''# Development-only model validation v4

## Material Passport
- Origin Skill: experiment-agent
- Origin Mode: run
- Origin Date: 2026-12-05 KST
- Verification Status: PLAN_LOCKED_BEFORE_EXECUTION
- Version Label: model_validation_v4

## Scope and frozen criteria
Read existing MedSec prepared train/validation and saved early/middle/late development predictions only. Do not predict the public test, read lab RunB, read raw PCAP, or control camera/VM/runtime.

1. Compile frozen main K100 and experimental v3 class ABIs into private host libraries; compare their predictions on the two packet-audited camera-A normal RTSP flows. Camera-A was already used in v3 development and is not a fresh holdout.
2. Enumerate existing seven-feature tree/forest head combinations satisfying every original forward-fold attack/macro-F1 gate and 512KiB static estimate. Report the frontier, prioritizing camera-A normal errors then worst-fold FPR; this is a development diagnostic and cannot select a deployment-qualified winner.
3. Train exactly one additional candidate: v3 head families (ExtraTrees16 / DT10 / DT10), original MedSec training rows only, plus camera-A benign examples with fixed sample weight100. Evaluate on the original validation partition only. Camera-A prediction is an in-training calibration check, not accuracy evidence. No further hyperparameter adjustment after this result.
4. Export the additional candidate privately and check Python/C parity on up to1000 validation rows. This checks numerical implementation only.

The validation partition and camera-A have been repeatedly used in earlier development. Report negative results; no independent attack accuracy or deployment-best claim. No score-driven promotion to active runtime. Hard runtime budget:15min, one CPU per model, process/output monitoring. A failure is retained rather than silently retried.
'''
(PUBLIC/'PLAN.md').write_text(plan)
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
lock={'created_utc':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),'plan_sha256':digest(PUBLIC/'PLAN.md'),
      'source_commit':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
      'camera_A_sha256':digest(args.camera_a) if args.camera_a else json.loads(args.camera_features.read_text())['provenance']['source_csv_sha256'],'prepared_sha256':digest(FIRST/'prepared.joblib'),
      'rolling_metrics_sha256':digest(ROLL/'rolling_metrics.json'),'sample_weight_camera':100,'jobs':1,
      'public_test_predicted':False,'lab_RunB_read':False}
(PUBLIC/'plan.lock.json').write_text(json.dumps(lock,indent=2)+'\n')
start=time.monotonic();print('[PLAN_LOCKED]',flush=True)

class Prediction(ctypes.Structure):
    _fields_=[('class_id',ctypes.c_int),('class_probability',ctypes.c_double),('attack_probability',ctypes.c_double)]
def c_library(directory,name):
    target=PRIVATE/(name+'.so')
    subprocess.run(['gcc','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(directory/'model_bundle.c'),'-lm','-o',str(target)],check=True,timeout=60)
    library=ctypes.CDLL(str(target));library.nids_predict_all.argtypes=[ctypes.POINTER(ctypes.c_float),ctypes.c_size_t,ctypes.POINTER(Prediction)]
    library.nids_class_name.argtypes=[ctypes.c_int,ctypes.c_int];library.nids_class_name.restype=ctypes.c_char_p
    return library
def c_predict(library,X):
    rows=[]
    for x in np.ascontiguousarray(X,dtype=np.float32):
        p=(Prediction*3)();assert library.nids_predict_all(x.ctypes.data_as(ctypes.POINTER(ctypes.c_float)),len(x),p)==0
        rows.append([library.nids_class_name(h,p[h].class_id).decode() for h in range(3)])
    return np.array(rows,dtype=object)
def camera_summary(prediction):
    return {'rows':len(prediction),'union_raw_flags':int(np.any(prediction!='Benign',axis=1).sum()),
            'head_raw_flags':{h:int((prediction[:,i]!='Benign').sum()) for i,h in enumerate(HEADS)},
            'labels':{h:pd.Series(prediction[:,i]).value_counts().astype(int).to_dict() for i,h in enumerate(HEADS)}}

features=json.loads((ROOT/'deploy/integration/models/meta.json').read_text())['features']
if args.camera_features:
    published=json.loads(args.camera_features.read_text());assert published['features']==features
    assert all(r['label']=='Benign' for r in published['examples'])
    camera=pd.DataFrame([r['values'] for r in published['examples']],columns=features)
    Xcamera=matrix(camera,features)
    assert hashlib.sha256(Xcamera.tobytes()).hexdigest()==published['provenance']['feature_matrix_float32_sha256']
else:
    camera=pd.read_csv(args.camera_a);camera=camera[(camera['Dst IP']=='192.168.219.184')&(camera['Dst Port']==554)]
    audit=json.loads(args.camera_a.with_name('nat_summary.json').read_text());assert audit['passed'] and audit['interior_missing']==0 and audit['interior_extra']==0
    Xcamera=matrix(camera,features)
assert len(camera)==2
cam_results={}
for name,path in [('frozen_main_K100',ROOT/'deploy/integration/models'),('experimental_v3',ROOT/'deploy/runtime/models')]:
    prediction=c_predict(c_library(path,name),Xcamera);cam_results[name]=camera_summary(prediction)
print('[CAMERA_A]',json.dumps(cam_results),flush=True)

rolling=json.loads((ROLL/'rolling_metrics.json').read_text());folds=['early','middle','late']
rows={row['candidate']:row for row in json.loads((FIRST/'comparison.json').read_text())}
options={h:[name for name,row in rows.items() if name.startswith('k7_') and row['kind']!='lr' and all(eligible(rolling[f][name],h,rolling[f]['k7_dt10']) for f in folds)] for h in HEADS}
flags={}
for f in folds:
    directory=FIRST if f=='late' else ROLL/f
    flags[f]={name:dict(np.load(directory/(name+'_flags.npz'))) for name in set(sum(options.values(),[]))}
camera_flags={}
for name in set(sum(options.values(),[])):
    bundle=joblib.load(FIRST/'models'/(name+'.joblib'))
    camera_flags[name]={h:bundle['models'][h].predict(Xcamera)!='Benign' for h in HEADS}
frontier=[]
for combo in itertools.product(*(options[h] for h in HEADS)):
    selected=dict(zip(HEADS,combo));size=16384+sum(rows[n]['heads'][h]['estimated_c_bytes'] for h,n in selected.items())
    if size>512*1024:continue
    fpr={f:float(np.logical_or.reduce([flags[f][n][h] for h,n in selected.items()]).mean()) for f in folds}
    nflags=int(np.logical_or.reduce([camera_flags[n][h] for h,n in selected.items()]).sum())
    frontier.append({'heads':selected,'camera_A_train_only_raw_flags':nflags,'camera_A_rows':2,'fold_union_fpr':fpr,'worst_fold_fpr':max(fpr.values()),'estimated_bytes':size})
frontier.sort(key=lambda r:(r['camera_A_train_only_raw_flags'],r['worst_fold_fpr'],r['estimated_bytes'],str(r['heads'])))
print('[DEVELOPMENT_FRONTIER]',len(frontier),json.dumps(frontier[:3]),flush=True)

prepared=joblib.load(FIRST/'prepared.joblib');frame=prepared['D'];y=prepared['ys'];tr=prepared['tr'];va=prepared['va']
assert features==prepared['feature_sets']['k7']
models={};metrics={};ref={};union=[];baseunion=[]
configs={'flood':('extra',{'n_estimators':16,'max_depth':10,'min_samples_leaf':20}),'guess':('dt',{'max_depth':10,'min_samples_leaf':5}),'stage':('dt',{'max_depth':10,'min_samples_leaf':5})}
benign=va&(y=='Benign')
for head in HEADS:
    scope=np.isin(y,DETECTORS[head]);train=tr&scope;valid=va&scope
    kind,params=configs[head];model=make_model(kind,params,class_weights(y[train],*WEIGHTS[head]))
    if hasattr(model,'n_jobs'):model.n_jobs=1
    Xtrain=np.concatenate([matrix(frame.loc[train],features),Xcamera]);ytrain=np.concatenate([y[train],np.array(['Benign']*len(camera))])
    weights=np.concatenate([np.ones(int(train.sum())),np.full(len(camera),100)])
    began=time.monotonic();model.fit(Xtrain,ytrain,sample_weight=weights);models[head]=model
    metrics[head]=evaluate_head(y[valid],model.predict(matrix(frame.loc[valid],features)))
    metrics[head]['fit_seconds']=time.monotonic()-began;metrics[head]['estimated_c_bytes']=model_bytes(model)
    union.append(model.predict(matrix(frame.loc[benign],features))!='Benign')
    # Baseline validation metrics from train-only original candidate, not refit v3 bundle.
    name='k7_extra16' if head=='flood' else 'k7_dt10';ref[head]=rows[name]['heads'][head]
    baseunion.append(flags['late'][name][head])
    print('[FIT]',head,json.dumps({k:metrics[head][k] for k in ['fpr','attack_recall','macro_f1','fit_seconds']}),flush=True)
adapted={'heads':metrics,'validation_union_fpr':float(np.logical_or.reduce(union).mean()),
         'validation_union_false_positives':int(np.logical_or.reduce(union).sum()),'validation_benign_n':int(benign.sum()),
         'train_only_reference_union_fpr':float(np.logical_or.reduce(baseunion).mean()),
         'camera_A_used_in_fit':True,'camera_A_sample_weight':100,
         'validation_role':'reused development validation; not independent','head_reference':{h:{k:ref[h][k] for k in ['fpr','attack_recall','macro_f1']} for h in HEADS}}
bundle={'models':models,'features':features,'head_features':{h:features for h in HEADS}}
joblib.dump(bundle,PRIVATE/'adapted_models.joblib',compress=3)
destination=PRIVATE/'adapted_c';destination.mkdir(exist_ok=True)
export_bundle(models,bundle['head_features'],features,destination)
pred=np.column_stack([models[h].predict(Xcamera) for h in HEADS]);cam_results['adapted_v4_camera_A_in_training']=camera_summary(pred)
library=c_library(destination,'adapted_v4')
all_indices=np.flatnonzero(va);rng=np.random.default_rng(20261204)
mandatory=np.concatenate([rng.choice(all_indices[y[all_indices]==label],min(10,int((y[all_indices]==label).sum())),replace=False) for label in sorted(set(y[all_indices]))])
indices=np.concatenate([mandatory,rng.choice(np.setdiff1d(all_indices,mandatory),1000-len(mandatory),replace=False)])
X=matrix(frame.iloc[indices],features)
expected=np.column_stack([models[h].predict(X) for h in HEADS]);actual=c_predict(library,X)
agreement={'sampling':'fixed-seed stratified validation ABI check; at least10per present ground-truth label','class_coverage':pd.Series(y[indices]).value_counts().astype(int).to_dict(),'rows':len(X),'predictions':actual.size,'mismatches':int((expected!=actual).sum()),'role':'ABI parity only; not attack-accuracy validation'}
assert agreement['mismatches']==0
new_gate=all(eligible({'heads':metrics},h,{'heads':ref}) for h in HEADS)
result={'environment':{'python':platform.python_version(),'numpy':np.__version__},'features':features,'main_probability_semantics':'class only; -1 unavailable',
        'camera_A_diagnostics':cam_results,'development_options':options,'development_combination_count':len(frontier),
        'development_frontier_top10':frontier[:10],'adapted_candidate':adapted,'adapted_original_recall_gates_pass':new_gate,
        'adapted_static_estimated_bytes':sum(model_bytes(m) for m in models.values()),'python_c_agreement':agreement,
        'deployment_qualified':False,'elapsed_seconds':time.monotonic()-start,'public_test_predictions':0,'lab_RunB_read':False,
        'limits':['Camera-A has only two normal flows and was already used in v3 selection.','No independent labelled physical RTSP attack sessions available.','Original validation has already been reused for prior adaptive model choices.','Frozen main/v3 refit validation predictions would be in-sample and were not used for ranking.','Benign adaptation uses camera-A as training; its camera-A result is not generalization.','Original forward folds retain capture/label/attacker group timing overlap.']}
(PRIVATE/'result.json').write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
(PUBLIC/'comparison.json').write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
print('[COMPLETE]',json.dumps({'seconds':result['elapsed_seconds'],'gate':new_gate,'camera_A':cam_results,'val_fpr':adapted['validation_union_fpr'],'reference_fpr':adapted['train_only_reference_union_fpr'],'parity':agreement}),flush=True)
