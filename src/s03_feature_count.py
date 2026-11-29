"""Stage 3: many features vs few features (why a small tree on light features is enough to start from).

Compares, for the three detector trees together (flood, guess, stage):
  Random Forest on all 65 flow features + 4 window features, one tree on 65+4, one tree on the
  32 light candidates (the starting set of stage 4's backward elimination).
Fit on the train split, scored on the VALIDATION split (the test split is not used).

Usage: python src/s03_feature_count.py data/MedSec-25.csv
"""
import argparse
import numpy as np
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import f1_score

from common import load, log, det_mask, class_weights, count_alerts, det_weights, DETS

ap = argparse.ArgumentParser(); ap.add_argument('csv'); a = ap.parse_args()
D = load(a.csv)
tr, te, ys = D.tr, D.va, D.ys          # te = validation split here
TW = det_weights()
log('weights from stage 2', {t: w[0] for t, w in TW.items()})
SC = [(t, det_mask(D, t), TW[t][1], TW[t][2]) for t in DETS]
G = D.LIGHT + D.WIN


def evalset(name, cols, model_fn):
    X = D.prep(cols); out = {}; flags = []; ben = te & (ys == 'Benign')
    for tag, sc, bm, am in SC:
        mtr, mte = tr & sc, te & sc
        m = model_fn(class_weights(ys[mtr], bm, am)).fit(X[mtr], ys[mtr]); pr = m.predict(X[mte]); yt = ys[mte]
        atk, fl = yt != 'Benign', pr != 'Benign'
        nodes = m.tree_.node_count if hasattr(m, 'tree_') else None
        out[tag] = (round(f1_score(yt, pr, average='macro'), 3), round(fl[atk].mean(), 4), round(fl[~atk].mean(), 4), nodes)
        flags.append(m.predict(X[ben]) != 'Benign')
        if tag == 'stage':
            labs = sorted(set(yt)); out['stage_cls'] = {l: float(v) for l, v in zip(labs, np.round(f1_score(yt, pr, labels=labs, average=None), 3))}
    u = flags[0] | flags[1] | flags[2]
    log(f'\n[{name}] n={len(cols)}')
    for tag in DETS:
        f, r, fp, nd = out[tag]; log(f'   {tag}: macroF1={f} recall={r} FPR={fp} nodes={nd}')
    log('   stage per-class', out['stage_cls'])
    log(f'   all three on every flow: FPR={u.mean():.4f} false_alerts={count_alerts(D, ben, np.where(u, "X", "Benign"))}')


dt = lambda w: DecisionTreeClassifier(max_depth=10, min_samples_leaf=5, class_weight=w, random_state=0)
rf = lambda w: RandomForestClassifier(100, n_jobs=-1, random_state=0, class_weight=w, max_depth=16)
evalset('RF all 65+4', D.FULL + D.WIN, rf)
evalset('Tree all 65+4', D.FULL + D.WIN, dt)
evalset('Tree 32 candidates', G, dt)
log('\nThe 32 candidates go to stage 4 (backward elimination).')
