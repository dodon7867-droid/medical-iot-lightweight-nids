#!/usr/bin/env python3
"""Development-only rolling folds; original public test is never predicted here.

This second protocol follows a failed first deployment candidate. It must not
be presented as an untouched preregistered final evaluation.
"""
import argparse
import hashlib
import itertools
import json
import os
from pathlib import Path
import shutil
import sys
import time
import warnings

import joblib
import numpy as np
import pandas as pd
from sklearn.dummy import DummyClassifier
from compare_models import CONFIGS, WEIGHTS, make_model, signed_log, evaluate_head
from finalize import eligible, matrix
from export_c import HEADS

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'src'))
from common import DETECTORS,class_weights


def main(first, output):
    output.mkdir(parents=True,exist_ok=True)
    prepared=joblib.load(first/'prepared.joblib')
    frame,y=prepared['D'],prepared['ys']
    groups=frame.groupby(['cap','y','att'])
    rank=(groups.cumcount()/groups['sec'].transform('size')).to_numpy()
    # Expanding training prefixes, disjoint forward validation blocks.
    folds=[('early',0.28,0.42),('middle',0.42,0.56)]
    original=json.loads((first/'comparison.json').read_text())
    by_name={row['candidate']:row for row in original}
    all_rows={}
    all_flags={}
    for fold,cut,end in folds:
        train=rank<cut
        valid=(rank>=cut)&(rank<end)
        benign=valid&(y=='Benign')
        fold_dir=output/fold
        fold_dir.mkdir(exist_ok=True)
        metrics=[]
        for feature_name,features in prepared['feature_sets'].items():
            X=matrix(frame,features)
            for name,kind,params in CONFIGS:
                candidate=f'{feature_name}_{name}'
                path=fold_dir/f'{candidate}.json'
                flag_path=fold_dir/f'{candidate}_flags.npz'
                if path.exists() and flag_path.exists():
                    row=json.loads(path.read_text())
                else:
                    row={'candidate':candidate,'heads':{},'feature_set':feature_name}
                    flags={}
                    for head in HEADS:
                        scope=np.isin(y,DETECTORS[head])
                        tr,va=train&scope,valid&scope
                        if len(set(y[tr]))<2:
                            model=DummyClassifier(strategy='most_frequent')
                        else:
                            model=make_model(kind,params,class_weights(y[tr],*WEIGHTS[head]))
                        started=time.monotonic()
                        with warnings.catch_warnings(record=True) as caught:
                            warnings.simplefilter('always')
                            model.fit(X[tr],y[tr])
                        if hasattr(model,'n_jobs'): model.n_jobs=1
                        if not np.any(y[va]!='Benign'):
                            metric={'macro_f1':float('nan'),'attack_recall':float('nan'),
                                    'fpr':float((model.predict(X[va])!='Benign').mean()),'attack_classes':{}}
                        else:
                            metric=evaluate_head(y[va],model.predict(X[va]))
                        metric['fit_seconds']=time.monotonic()-started
                        metric['warnings']=[str(w.message) for w in caught]
                        metric['training_classes']=list(map(str,model.classes_))
                        row['heads'][head]=metric
                        flags[head]=model.predict(X[benign])!='Benign'
                        print('[ROLL]',fold,candidate,head,'recall',metric['attack_recall'],'fpr',metric['fpr'],flush=True)
                    row['union_fpr']=float(np.logical_or.reduce(list(flags.values())).mean())
                    np.savez_compressed(flag_path,**flags)
                    path.write_text(json.dumps(row,indent=2))
                metrics.append(row)
        all_rows[fold]={row['candidate']:row for row in metrics}
        all_flags[fold]={name:dict(np.load(fold_dir/f'{name}_flags.npz')) for name in by_name}
    all_rows['late']=by_name
    all_flags['late']={name:dict(np.load(first/f'{name}_flags.npz')) for name in by_name}
    options={head:[row for row in original if all(eligible(all_rows[f][row['candidate']],head,all_rows[f]['k7_dt10']) for f in all_rows)] for head in HEADS}
    combinations=[]
    for combo in itertools.product(*(options[h] for h in HEADS)):
        size=16384+sum(row['heads'][head]['estimated_c_bytes'] for head,row in zip(HEADS,combo))
        if size>512*1024: continue
        fprs={}
        for fold in all_rows:
            union=np.logical_or.reduce([all_flags[fold][row['candidate']][head] for head,row in zip(HEADS,combo)])
            fprs[fold]=float(union.mean())
        combinations.append({'heads':{h:r['candidate'] for h,r in zip(HEADS,combo)},'fold_union_fpr':fprs,
                             'worst_fold_fpr':max(fprs.values()),'mean_fold_fpr':float(np.mean(list(fprs.values()))),
                             'estimated_bytes_with_reserve':size})
    minimum=min(row['worst_fold_fpr'] for row in combinations)
    acceptable=[row for row in combinations if row['worst_fold_fpr']<=minimum+0.0005+1e-12]
    selected=min(acceptable,key=lambda r:(r['estimated_bytes_with_reserve'],r['mean_fold_fpr'],str(r['heads'])))
    selected.update({'comparison_sha256':hashlib.sha256((first/'comparison.json').read_bytes()).hexdigest(),
                     'selected_at_utc':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),
                     'protocol':'three expanding temporal folds within the original development 70%',
                     'development_protocol_changed_after_v1_test_diagnostic':True,
                     'public_test_is_not_fresh':True,'test_used_for_this_selection':False,
                     'eligible_options':{h:len(v) for h,v in options.items()},
                     'baseline_fold_fpr':{f:all_rows[f]['k7_dt10']['union_fpr'] for f in all_rows},
                     'combinations_evaluated':len(combinations)})
    lock=output/'selection.lock.json'
    if lock.exists() and json.loads(lock.read_text())['heads']!=selected['heads']:
        raise RuntimeError('Frozen selection changed')
    lock.write_text(json.dumps(selected,indent=2)+'\n')
    shutil.copyfile(first/'comparison.json',output/'comparison.json')
    if not (output/'prepared.joblib').exists(): os.link(first/'prepared.joblib',output/'prepared.joblib')
    (output/'rolling_metrics.json').write_text(json.dumps(all_rows,indent=2))
    print('[ROLLING_SELECTION]',json.dumps(selected),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('first',type=Path)
    parser.add_argument('output',type=Path)
    args=parser.parse_args()
    main(args.first,args.output)
