#!/usr/bin/env python3
"""Lock a validation-only hybrid choice, refit once, evaluate and export it."""
import argparse
import ctypes
import hashlib
import itertools
import json
from pathlib import Path
import subprocess
import sys
import time

import joblib
import numpy as np
import pandas as pd
from export_c import export_bundle, HEADS
from compare_models import make_model, signed_log, evaluate_head, model_bytes, WEIGHTS

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from common import DETECTORS, class_weights


def eligible(row, head, baseline):
    current, reference = row['heads'][head], baseline['heads'][head]
    tolerance = 0 if head == 'flood' else 0.005
    if current['attack_recall'] + 1e-12 < reference['attack_recall'] - tolerance:
        return False
    if head == 'stage' and current['macro_f1'] < reference['macro_f1'] - 0.01:
        return False
    for label, original in reference['attack_classes'].items():
        if current['attack_classes'][label]['detection_recall'] + 1e-12 < original['detection_recall'] - 0.02:
            return False
    return True


def choose(output, rows):
    digest = hashlib.sha256((output / 'comparison.json').read_bytes()).hexdigest()
    lock = output / 'selection.lock.json'
    if lock.exists():
        selected = json.loads(lock.read_text())
        if selected['comparison_sha256'] != digest:
            raise ValueError('Comparison changed after selection was locked')
        return selected
    baseline = next(row for row in rows if row['candidate'] == 'k7_dt10')
    options = {head: [row for row in rows if eligible(row, head, baseline)] for head in HEADS}
    flags = {row['candidate']: dict(np.load(output / f'{row["candidate"]}_flags.npz')) for row in rows}
    combinations = []
    for combination in itertools.product(*(options[head] for head in HEADS)):
        size = 16384 + sum(row['heads'][head]['estimated_c_bytes'] for head, row in zip(HEADS, combination))
        if size > 512 * 1024:
            continue
        union = np.logical_or.reduce([flags[row['candidate']][head] for head, row in zip(HEADS, combination)])
        combinations.append({'heads': {head: row['candidate'] for head, row in zip(HEADS, combination)},
                             'union_fpr': float(union.mean()), 'false_positives': int(union.sum()),
                             'estimated_bytes_with_reserve': int(size),
                             'feature_count': len(set().union(*(set(row['features']) for row in combination)))})
    low = min(row['union_fpr'] for row in combinations)
    acceptable = [row for row in combinations if row['union_fpr'] <= low + 0.0005 + 1e-12]
    selected = min(acceptable, key=lambda row: (row['estimated_bytes_with_reserve'], row['feature_count'], row['union_fpr'], str(row['heads'])))
    selected.update({'comparison_sha256': digest, 'selected_at_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                     'lowest_validation_union_fpr': low, 'baseline_validation_union_fpr': baseline['union_fpr'],
                     'eligible_options': {head: len(value) for head, value in options.items()},
                     'combinations_evaluated': len(combinations), 'test_used_for_selection': False})
    lock.write_text(json.dumps(selected, indent=2) + '\n')
    flat = []
    for row in rows:
        for head in HEADS:
            metric = row['heads'][head]
            flat.append({'candidate': row['candidate'], 'head': head, 'n_features': len(row['features']),
                         'macro_f1': metric['macro_f1'], 'attack_recall': metric['attack_recall'], 'fpr': metric['fpr'],
                         'c_bytes_estimate': metric['estimated_c_bytes'], 'fit_seconds': metric['fit_seconds'],
                         'eligible': eligible(row, head, baseline)})
    pd.DataFrame(flat).to_csv(output / 'comparison.csv', index=False)
    return selected


def matrix(frame, features):
    result = frame[features].to_numpy(dtype=np.float64)
    result[~np.isfinite(result)] = -1
    # pandas can expose column-major blocks; a C pointer requires contiguous rows.
    return np.ascontiguousarray(result, dtype=np.float32)


class Prediction(ctypes.Structure):
    _fields_ = [('class_id', ctypes.c_int), ('class_probability', ctypes.c_double), ('attack_probability', ctypes.c_double)]


def check_c(bundle, frame, directory, mask, output):
    source = directory / 'model_bundle.c'
    library_path = directory / 'model.so'
    subprocess.run(['gcc', '-O2', '-Wall', '-Wextra', '-Werror', '-shared', '-fPIC', str(source), '-lm', '-o', str(library_path)], check=True)
    library = ctypes.CDLL(str(library_path))
    library.nids_predict_all.argtypes = [ctypes.POINTER(ctypes.c_float), ctypes.c_size_t, ctypes.POINTER(Prediction)]
    library.nids_predict_all.restype = ctypes.c_int
    indices = np.flatnonzero(mask)
    indices = np.random.default_rng(20261204).choice(indices, min(10000, len(indices)), replace=False)
    sample = frame.iloc[indices]
    X = matrix(sample, bundle['features'])
    expected = np.column_stack([np.searchsorted(bundle['models'][head].classes_, bundle['models'][head].predict(matrix(sample, bundle['head_features'][head]))) for head in HEADS])
    actual = np.empty_like(expected)
    for index, vector in enumerate(X):
        prediction = (Prediction * 3)()
        if library.nids_predict_all(vector.ctypes.data_as(ctypes.POINTER(ctypes.c_float)), len(vector), prediction):
            raise ValueError('C input shape failed')
        actual[index] = [prediction[h].class_id for h in range(3)]
    mismatches = int((expected != actual).sum())
    agreement = {'rows': len(X), 'predictions': int(actual.size), 'mismatches': mismatches}
    (output / 'c_agreement.json').write_text(json.dumps(agreement, indent=2))
    if mismatches:
        raise RuntimeError('C predictions differ from frozen Python model')
    X.tofile(output / 'parity_input.bin')
    pd.DataFrame(actual, columns=HEADS).to_csv(output / 'parity_expected.csv', index=False)
    return agreement


def run(output):
    rows = json.loads((output / 'comparison.json').read_text())
    if len(rows) != 18:
        raise ValueError('Candidate search is incomplete')
    selection = choose(output, rows)
    print('[LOCKED]', json.dumps(selection), flush=True)
    prepared = joblib.load(output / 'prepared.joblib')
    frame, y = prepared['D'], prepared['ys']
    destination = output / 'selected'
    destination.mkdir(exist_ok=True)
    model_path = output / 'selected_models.joblib'
    if not model_path.exists():
        by_name = {row['candidate']: row for row in rows}
        models, head_features = {}, {}
        for head in HEADS:
            row = by_name[selection['heads'][head]]
            features = row['features']
            head_features[head] = features
            train = (prepared['tr'] | prepared['va']) & np.isin(y, DETECTORS[head])
            model = make_model(row['kind'], row['params'], class_weights(y[train], *WEIGHTS[head]))
            model.fit(matrix(frame.loc[train], features), y[train])
            if hasattr(model, 'n_jobs'):
                model.n_jobs = 1
            models[head] = model
        union = set().union(*map(set, head_features.values()))
        features = [f for f in prepared['feature_sets']['k32'] if f in union]
        bundle = {'models': models, 'head_features': head_features, 'features': features, 'selection': selection}
        joblib.dump(bundle, model_path, compress=3)
    else:
        bundle = joblib.load(model_path)
    test_path = output / 'final_test.json'
    if not test_path.exists():
        test = prepared['te']
        benign = test & (y == 'Benign')
        flags, report = [], {}
        for head in HEADS:
            model, features = bundle['models'][head], bundle['head_features'][head]
            scope = test & np.isin(y, DETECTORS[head])
            report[head] = evaluate_head(y[scope], model.predict(matrix(frame.loc[scope], features)))
            flags.append(model.predict(matrix(frame.loc[benign], features)) != 'Benign')
        union = np.logical_or.reduce(flags)
        report.update({'union_benign_fpr': float(union.mean()), 'union_false_positive_count': int(union.sum()),
                       'benign_n': int(benign.sum()), 'test_used_to_retune': False,
                       'test_was_already_reported_by_original_main': True,
                       'estimated_c_bytes_after_refit': sum(model_bytes(m) for m in bundle['models'].values())})
        test_path.write_text(json.dumps(report, indent=2) + '\n')
    metadata = export_bundle(bundle['models'], bundle['head_features'], bundle['features'], destination)
    metadata['selection'] = selection
    (destination / 'meta.json').write_text(json.dumps(metadata, indent=2) + '\n')
    agreement = check_c(bundle, frame, destination, prepared['te'], output)
    print('[TEST]', test_path.read_text(), flush=True)
    print('[C_AGREEMENT]', json.dumps(agreement), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    run(parser.parse_args().output)
