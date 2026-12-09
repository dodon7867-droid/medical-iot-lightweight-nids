#!/usr/bin/env python3
"""Validation-only model comparison; no test predictions during candidate search."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import pickle
import platform
import sys
import time
import warnings

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score, recall_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler

ROOT = Path(os.environ.get('NIDS_REPO', str(Path(__file__).resolve().parents[2])))
sys.path.insert(0, str(ROOT / 'src'))
from common import load, DETS, DETECTORS, class_weights

WEIGHTS = {'flood': (1, 1), 'guess': (1, 1), 'stage': (10, 1)}
CONFIGS = [
    ('dt4', 'dt', {'max_depth': 4, 'min_samples_leaf': 5}),
    ('dt6', 'dt', {'max_depth': 6, 'min_samples_leaf': 5}),
    ('dt10', 'dt', {'max_depth': 10, 'min_samples_leaf': 5}),
    ('dt10leaf20', 'dt', {'max_depth': 10, 'min_samples_leaf': 20}),
    ('rf16', 'rf', {'n_estimators': 16, 'max_depth': 10, 'min_samples_leaf': 5}),
    ('rf32', 'rf', {'n_estimators': 32, 'max_depth': 12, 'min_samples_leaf': 5}),
    ('extra16', 'extra', {'n_estimators': 16, 'max_depth': 10, 'min_samples_leaf': 20}),
    ('extra32', 'extra', {'n_estimators': 32, 'max_depth': 12, 'min_samples_leaf': 5}),
    ('logistic', 'lr', {'C': 1.0, 'max_iter': 400}),
]


def signed_log(X):
    values = np.asarray(X, dtype=np.float64)
    return np.sign(values) * np.log1p(np.abs(values))


def make_model(kind, params, weights):
    from sklearn.tree import DecisionTreeClassifier
    if kind == 'dt':
        return DecisionTreeClassifier(random_state=0, class_weight=weights, **params)
    if kind in ('rf', 'extra'):
        factory = RandomForestClassifier if kind == 'rf' else ExtraTreesClassifier
        return factory(random_state=0, n_jobs=2, class_weight=weights, **params)
    return Pipeline([('log', FunctionTransformer(signed_log)), ('scale', StandardScaler()),
                     ('classifier', LogisticRegression(random_state=0, class_weight=weights, **params))])


def classes(model):
    return list(model.classes_)


def model_bytes(model):
    if isinstance(model, Pipeline):
        lr = model.named_steps['classifier']
        return int((lr.coef_.size + lr.intercept_.size + model.n_features_in_ * 2) * 8 + 512)
    trees = getattr(model, 'estimators_', [model])
    total = 0
    for tree in trees:
        t = tree.tree_
        leaves = int((t.children_left == -1).sum())
        total += (t.node_count - leaves) * 24 + leaves * len(model.classes_) * 8 + 24
    return total + 512


def wilson(success, n):
    if not n:
        return [None, None]
    p, z = success/n, 1.95996398454
    scale = 1+z*z/n
    center = (p+z*z/(2*n))/scale
    half = z*np.sqrt(p*(1-p)/n+z*z/(4*n*n))/scale
    return [float(center-half), float(center+half)]


def evaluate_head(y, pred):
    attack = y != 'Benign'
    flag = pred != 'Benign'
    support = {}
    for label in sorted(set(y) - {'Benign'}):
        mask = y == label
        hits = int(flag[mask].sum())
        support[label] = {'n': int(mask.sum()), 'detected': hits,
                          'detection_recall': float(flag[mask].mean()),
                          'recall_wilson95': wilson(hits, int(mask.sum())),
                          'class_recall': float((pred[mask] == label).mean())}
    return {'macro_f1': float(f1_score(y, pred, average='macro', zero_division=0)),
            'attack_recall': float(flag[attack].mean()), 'fpr': float(flag[~attack].mean()),
            'false_positive_count': int(flag[~attack].sum()), 'benign_count': int((~attack).sum()),
            'attack_classes': support}


def audit(D, feature_sets):
    audit = {'split': {'train': int(D.tr.sum()), 'validation': int(D.va.sum()), 'test': int(D.te.sum())},
             'class_counts': {}, 'feature_vector_overlap': {}, 'capture_time_overlap': {}}
    for name, mask in [('train', D.tr), ('validation', D.va), ('test', D.te)]:
        audit['class_counts'][name] = pd.Series(D.ys[mask]).value_counts().astype(int).to_dict()
    for name, features in feature_sets.items():
        hashes = pd.util.hash_pandas_object(pd.DataFrame(D.prep(features).astype(np.float32)), index=False).to_numpy()
        audit['feature_vector_overlap'][name] = float(np.isin(hashes[D.va], np.unique(hashes[D.tr])).mean())
    for cap in sorted(set(D.cap)):
        train_times = D.d.loc[D.tr & (D.cap == cap), 'sec']
        validation_times = D.d.loc[D.va & (D.cap == cap), 'sec']
        audit['capture_time_overlap'][cap] = {'training_end': int(train_times.max()),
             'validation_start': int(validation_times.min()),
             'validation_rows_not_after_all_training_rows': int((validation_times <= train_times.max()).sum()),
             'validation_n': len(validation_times)}
    return audit


def run(data, output):
    output.mkdir(parents=True, exist_ok=True)
    (output / 'models').mkdir(exist_ok=True)
    D = load(str(data))
    fixed = json.loads((ROOT / 'c/meta.json').read_text())['features']
    feature_sets = {'k7': fixed, 'k32': D.LIGHT + D.WIN}
    (output / 'data_audit.json').write_text(json.dumps(audit(D, feature_sets), indent=2))
    (output / 'environment.json').write_text(json.dumps({'python': platform.python_version(),
        'numpy': np.__version__, 'pandas': pd.__version__, 'sklearn': sklearn.__version__,
        'dataset_sha256': hashlib.sha256(data.read_bytes()).hexdigest()}, indent=2))
    # Store source-bound state locally for final refit; it never enters git.
    joblib.dump({'D': D.d, 'ys': D.ys, 'tr': D.tr, 'va': D.va, 'te': D.te,
                 'feature_sets': feature_sets}, output / 'prepared.joblib', compress=3)
    all_results = []
    for feature_name, features in feature_sets.items():
        X = D.prep(features).astype(np.float32)
        for name, kind, params in CONFIGS:
            candidate = f'{feature_name}_{name}'
            result_path = output / f'{candidate}.json'
            if result_path.exists():
                all_results.append(json.loads(result_path.read_text()))
                print('[RESUME]', candidate, flush=True)
                continue
            started = time.monotonic()
            row = {'candidate': candidate, 'feature_set': feature_name, 'features': features,
                   'kind': kind, 'params': params, 'heads': {}}
            models, benign_flags = {}, {}
            benign = D.va & (D.ys == 'Benign')
            for head in DETS:
                scope = np.isin(D.ys, DETECTORS[head])
                train, valid = D.tr & scope, D.va & scope
                weights = class_weights(D.ys[train], *WEIGHTS[head])
                model = make_model(kind, params, weights)
                fitted = time.monotonic()
                with warnings.catch_warnings(record=True) as captured:
                    warnings.simplefilter('always')
                    model.fit(X[train], D.ys[train])
                fit_seconds = time.monotonic()-fitted
                if hasattr(model, 'n_jobs'):
                    model.n_jobs = 1  # deterministic probability summation and one-CPU inference
                prediction = model.predict(X[valid])
                metrics = evaluate_head(D.ys[valid], prediction)
                metrics.update({'fit_seconds': fit_seconds, 'estimated_c_bytes': model_bytes(model),
                                'warnings': [str(w.message) for w in captured]})
                timed = time.perf_counter()
                model.predict(X[benign])
                metrics['python_ns_per_benign_flow'] = (time.perf_counter()-timed)*1e9 / int(benign.sum())
                row['heads'][head] = metrics
                benign_flags[head] = model.predict(X[benign]) != 'Benign'
                models[head] = model
                print('[FIT]', candidate, head, json.dumps({k: metrics[k] for k in ('macro_f1','attack_recall','fpr','fit_seconds','estimated_c_bytes')}), flush=True)
            row['union_fpr'] = float(np.logical_or.reduce(list(benign_flags.values())).mean())
            row['estimated_c_bytes'] = sum(v['estimated_c_bytes'] for v in row['heads'].values())
            row['elapsed_seconds'] = time.monotonic()-started
            np.savez_compressed(output / f'{candidate}_flags.npz', **benign_flags)
            joblib.dump({'models': models, 'features': features, 'candidate': candidate}, output / 'models' / f'{candidate}.joblib', compress=3)
            result_path.write_text(json.dumps(row, indent=2))
            all_results.append(row)
            (output / 'comparison.json').write_text(json.dumps(all_results, indent=2))
            print('[DONE]', candidate, 'union_fpr', row['union_fpr'], 'seconds', row['elapsed_seconds'], flush=True)
    print('[COMPLETE]', len(all_results), 'candidate bundles; no test predictions made.', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('data', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    run(args.data, args.output)
