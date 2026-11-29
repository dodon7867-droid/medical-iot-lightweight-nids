"""Stage 2: one small tree per detector (named by behavior), 32 candidate features, and the cost weights.

flood : Benign vs MQTT attack                                        (service flood)
guess : Benign vs Server SSH guess                                   (login guessing)
stage : Benign vs Recon / Device PW guess / Lateral / Exfiltration   (attack stages)
All three run on every flow; the device tier only decides the response (WBS 8).

Each detector tries three weightings (balanced, benign x10 = false positives are expensive,
attack x10 = misses are expensive). Trees are fit on the train split and scored on the VALIDATION
split; the test split is not touched here. The choice is written to outputs/weights.json:
  flood: keep recall at its best (a missed flood can stop monitoring data), then lowest benign FPR
  guess, stage: recall within 0.5 %p of the best, then lowest benign false positive rate
Also checks whether probability thresholds change anything (trees saturate at 0/1).

Usage: python src/s02_detector_weights.py data/MedSec-25.csv [--out outputs]
"""
import argparse, json, os, pickle
import numpy as np, pandas as pd
from sklearn.tree import DecisionTreeClassifier
from sklearn.metrics import f1_score

from common import load, log, det_mask, class_weights, count_alerts, WEIGHT_OPTIONS, pick, DETS

ap = argparse.ArgumentParser(); ap.add_argument('csv'); ap.add_argument('--out', default='outputs')
a = ap.parse_args(); os.makedirs(a.out, exist_ok=True)
D = load(a.csv)
tr, va, ys = D.tr, D.va, D.ys
X = D.prep(D.LIGHT + D.WIN)
log('labels', pd.Series(ys).value_counts().to_dict())
log('validation counts', pd.Series(ys[va]).value_counts().to_dict())


def run(name, scope, wname):
    bm, am = WEIGHT_OPTIONS[wname]
    mtr, mva = tr & scope, va & scope
    mdl = DecisionTreeClassifier(max_depth=10, min_samples_leaf=5, class_weight=class_weights(ys[mtr], bm, am),
                                 random_state=0)
    mdl.fit(X[mtr], ys[mtr]); pr = mdl.predict(X[mva]); yt = ys[mva]
    labs = sorted(set(yt)); f = f1_score(yt, pr, labels=labs, average=None)
    atk, flag = yt != 'Benign', pr != 'Benign'
    used = len({i for i in mdl.tree_.feature if i >= 0})
    row = dict(weights=wname, model=mdl, macroF1=f1_score(yt, pr, average='macro'), recall=flag[atk].mean(),
               fpr=flag[~atk].mean(), alerts=count_alerts(D, mva, pr))
    log(f'\n[{name}, {wname}] nodes={mdl.tree_.node_count} used={used} macroF1={row["macroF1"]:.3f} '
        f'attack_recall={row["recall"]:.4f} benign_FPR={row["fpr"]:.4f} false_alerts={row["alerts"]}')
    log('   F1', {l: (round(float(v), 3), int((yt == l).sum())) for l, v in zip(labs, f)})
    return row


def thr(name, mdl, scope):
    mva = va & scope
    P = mdl.predict_proba(X[mva]); bi = list(mdl.classes_).index('Benign'); p = 1 - P[:, bi]
    atk = ys[mva] != 'Benign'
    log(f'[THR {name}] share of flows with 0.05<p<0.95 = {((p > 0.05) & (p < 0.95)).mean():.4f}')
    for t in [0.09, 0.5, 0.9]:
        fl = p >= t; log(f'   t={t:.2f} recall={fl[atk].mean():.4f} FPR={fl[~atk].mean():.4f}')


NAMES = {'flood': 'flood (service flood)', 'guess': 'guess (login guessing)', 'stage': 'stage (attack stages)'}
chosen, models = {}, {}
for t in DETS:
    sc = det_mask(D, t)
    rows = [run(NAMES[t], sc, w) for w in ['balanced', 'benign x10', 'attack x10']]
    best = pick(rows, 'recall', 'fpr', need_full_recall=(t == 'flood'))
    chosen[t], models[t] = best['weights'], best['model']
    log(f'[CHOICE {t}] {best["weights"]}  (validation recall={best["recall"]:.4f} FPR={best["fpr"]:.4f}; '
        f'rule: {"best recall" if t == "flood" else "recall within 0.5%p of best"}, then lowest FPR)')
    thr(f'{t} {best["weights"]}', best['model'], sc)

json.dump(chosen, open(os.path.join(a.out, 'weights.json'), 'w'), indent=1)
log('[SAVED] weights', chosen, '->', os.path.join(a.out, 'weights.json'))

ben = va & (ys == 'Benign'); Xb = X[ben]
fl = {t: models[t].predict(Xb) != 'Benign' for t in models}
for tag, ts in [('all three on every flow', DETS), ('flood+stage on every flow (without the guess tree)', ['flood', 'stage'])]:
    u = np.logical_or.reduce([fl[t] for t in ts])
    log(f'[UNION {tag}] validation benign FPR={u.mean():.4f} per={ {t: round(float(fl[t].mean()), 4) for t in ts} } '
        f'false_alerts={count_alerts(D, ben, np.where(u, "X", "Benign"))}')
pickle.dump({**models, 'features': D.LIGHT + D.WIN}, open(os.path.join(a.out, 'detectors_32.pkl'), 'wb'))
