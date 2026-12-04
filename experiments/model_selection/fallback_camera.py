#!/usr/bin/env python3
"""Freeze the documented v3 Guess fallback using development folds and camera-A.

The supplied camera-A CSV is private, known-benign development material. This
script neither predicts the public test nor reads a camera-B acceptance report.
Run finalize.py separately after this selection record has been written.
"""
import argparse
import hashlib
import ipaddress
import json
from pathlib import Path
import shutil
import sys
import time

import joblib
import numpy as np
import pandas as pd

from compare_models import WEIGHTS, make_model, model_bytes
from finalize import eligible, matrix

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'src'))
from common import DETECTORS, class_weights


def freeze(first,second,output,camera_csv,camera_ip):
    if output.exists():raise ValueError('Use a new private output directory; frozen runs are never overwritten')
    heads={'flood':'k7_extra16','guess':'k7_dt10','stage':'k7_dt10'}
    metrics=json.loads((second/'rolling_metrics.json').read_text())
    folds={}
    for fold,rows in metrics.items():
        for head,candidate in heads.items():
            if not eligible(rows[candidate],head,rows['k7_dt10']):raise ValueError('Development gate failed')
        directory=first if fold=='late' else second/fold
        flags=[np.load(directory/f'{candidate}_flags.npz')[head] for head,candidate in heads.items()]
        folds[fold]=float(np.logical_or.reduce(flags).mean())
    prepared=joblib.load(first/'prepared.joblib')
    frame,y=prepared['D'],prepared['ys']
    train=(prepared['tr']|prepared['va'])&np.isin(y,DETECTORS['guess'])
    features=prepared['feature_sets']['k7']
    guess=make_model('dt',{'max_depth':10,'min_samples_leaf':5},class_weights(y[train],*WEIGHTS['guess']))
    guess.fit(matrix(frame.loc[train],features),y[train])
    current=joblib.load(second/'selected_models.joblib')
    if current['selection']['heads']!={'flood':'k7_extra16','guess':'k32_dt4','stage':'k7_dt10'}:
        raise ValueError('This fallback requires the documented v2 selection')
    camera=pd.read_csv(camera_csv)
    camera=camera[(camera['Dst IP']==str(camera_ip))&(camera['Dst Port']==554)]
    if len(camera)<2:raise ValueError('Camera-A must contain at least two complete known-benign RTSP flows')
    diagnostic={'kind':'development diagnostic; no public-test predictions','rows':len(camera),
                'v2_guess':current['models']['guess'].predict(matrix(camera,current['head_features']['guess'])).tolist(),
                'baseline_k7_guess':guess.predict(matrix(camera,features)).tolist()}
    if diagnostic['baseline_k7_guess']!=['Benign']*len(camera):raise ValueError('Fallback fails camera-A diagnostic')
    bundle={'models':current['models']|{'guess':guess},'features':features,
            'head_features':{h:features for h in heads}}
    if sum(model_bytes(m) for m in bundle['models'].values())+16384>512*1024:raise ValueError('Size gate failed')
    lock={'heads':heads,'fold_union_fpr':folds,'worst_fold_fpr':max(folds.values()),
          'mean_fold_fpr':float(np.mean(list(folds.values()))),
          'comparison_sha256':hashlib.sha256((first/'comparison.json').read_bytes()).hexdigest(),
          'selected_at_utc':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),
          'protocol':'fallback Guess to original k7 baseline after camera-A diagnosis; all three development-fold gates retained',
          'camera_A':diagnostic,'camera_A_sha256':hashlib.sha256(camera_csv.read_bytes()).hexdigest(),
          'test_used_for_selection':False,'public_test_is_not_fresh':True,
          'development_protocol_changed_after_v2_camera_diagnostic':True,
          'camera_B_acceptance':{'seconds':1800,'new_filtered_alerts':0,'video_reconnects':0,
              'unrecovered_control_errors':0,'minimum_camera_flows':20,
              'meaning':'benign temporal acceptance; separate from original lab RunB attack holdout'}}
    output.mkdir(parents=True,mode=0o700)
    (output/'selection.lock.json').write_text(json.dumps(lock,indent=2)+'\n')
    shutil.copyfile(first/'comparison.json',output/'comparison.json')
    shutil.copyfile(first/'prepared.joblib',output/'prepared.joblib')
    joblib.dump(bundle,output/'selected_models.joblib',compress=3)
    print('Frozen documented fallback. Run finalize.py once, then observe a fresh camera-B interval.')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('first',type=Path)
    parser.add_argument('second',type=Path)
    parser.add_argument('output',type=Path)
    parser.add_argument('--camera-a',type=Path,required=True)
    parser.add_argument('--camera-ip',type=ipaddress.IPv4Address,required=True)
    args=parser.parse_args()
    freeze(args.first,args.second,args.output,args.camera_a,args.camera_ip)
