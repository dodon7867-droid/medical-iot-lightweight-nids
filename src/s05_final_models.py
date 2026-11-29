"""Stage 5: SHAP check on the validation split, then one look at the test split.

Uses outputs/selection.json from stage 4 (shared features + weights per detector).

  1. SHAP (course lecture 7, pp. 38-46; TreeSHAP = exact Shapley values for trees) on validation flows,
     with the trees fit on the train split: how each feature pushes the attack score 1 - P(Benign).
     Diagnostic only. Stage 4 already tried removing every feature with the same rule, so SHAP does
     not change the selection. It shows how much a tree leans on one feature (for example
     Flow IAT Min for password guessing), which MedSec-25 cannot test and the lab recordings do.
  2. refit on train + validation and score the TEST split once.
Also reports the false positive rate when all three detectors run on every flow (as on the router),
and without the guess tree (flood + stage), which WBS 10 may drop in favour of the count rule.

Writes results/shap/shap_{flood,guess,stage}.png and shap_mean_abs.csv, outputs/detectors_k{K}.pkl,
features_k{K}.json, final.json and test_sample_k{K}.npy (stage 6 reads the last three).

Usage: python src/s05_final_models.py data/MedSec-25.csv [--out outputs]
"""
import argparse, json, os, pickle

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np, pandas as pd
import shap
from sklearn.tree import DecisionTreeClassifier
from sklearn.metrics import f1_score

from common import load, log, det_mask, class_weights, count_alerts, WEIGHT_OPTIONS, DETS

ap = argparse.ArgumentParser(); ap.add_argument('csv'); ap.add_argument('--out', default='outputs')
a = ap.parse_args(); os.makedirs(a.out, exist_ok=True)
FIG = 'results/shap'; os.makedirs(FIG, exist_ok=True)
D = load(a.csv)
tr, va, te, trva, ys = D.tr, D.va, D.te, D.trva, D.ys
G = D.LIGHT + D.WIN; XG = D.prep(G); gi = {f: i for i, f in enumerate(G)}
SEL = json.load(open(os.path.join(a.out, 'selection.json')))
feats, K, W = SEL['features'], SEL['k'], SEL['weights']
cols = [gi[f] for f in feats]
log(f'selection from stage 4: k={K} weights={W}\n   features {feats}')
SC = {t: det_mask(D, t) for t in DETS}


def tree(mask, t):
    m = mask & SC[t]; bm, am = WEIGHT_OPTIONS[W[t]]
    return DecisionTreeClassifier(max_depth=10, min_samples_leaf=5, class_weight=class_weights(ys[m], bm, am),
                                  random_state=0).fit(XG[m][:, cols], ys[m])


# ---- 1) SHAP on the validation split (train-split trees) ----
NAMES = {'flood': 'Service flood tree', 'guess': 'Login guessing tree', 'stage': 'Attack stage tree'}
rng = np.random.default_rng(0)
share_rows = []
for t in DETS:
    m = tree(tr, t)
    idx = []
    for lab in sorted(set(ys[va & SC[t]])):
        cand = np.where(va & SC[t] & (ys == lab))[0]
        idx += list(rng.choice(cand, min(len(cand), 2000 if lab == 'Benign' else 1000), replace=False))
    idx = np.array(sorted(idx))
    Xs = XG[idx][:, cols]
    sv = shap.TreeExplainer(m).shap_values(Xs)                      # (n, features, classes)
    sv = np.stack(sv, axis=-1) if isinstance(sv, list) else sv
    phi = -sv[:, :, list(m.classes_).index('Benign')]                # attack score = 1 - P(Benign)
    mean_abs = np.abs(phi).mean(0); share = mean_abs / mean_abs.sum()
    order = np.argsort(-share)
    log(f'\n[SHAP {t}] validation sample {len(idx)} flows {pd.Series(ys[idx]).value_counts().to_dict()}')
    log('   mean|SHAP| share', [(feats[i], round(float(share[i]), 3)) for i in order])
    for lab in sorted(set(ys[idx]) - {'Benign'}):
        s = ys[idx] == lab; ma = np.abs(phi[s]).mean(0); sh = ma / ma.sum(); top = np.argmax(sh)
        log(f'   on {lab} flows: top feature {feats[top]} share {sh[top]:.3f}'
            + (f'; Flow IAT Min share {sh[feats.index("Flow IAT Min")]:.3f}' if 'Flow IAT Min' in feats else ''))
    for i in range(len(feats)):
        share_rows.append(dict(detector=t, feature=feats[i], mean_abs_shap=round(float(mean_abs[i]), 6),
                               share=round(float(share[i]), 4)))
    plt.figure()
    shap.summary_plot(phi, Xs, feature_names=feats, max_display=len(feats), show=False, plot_size=(8.2, 0.42 * K + 1.6))
    plt.title(f'{NAMES[t]}: SHAP on validation flows (attack score = 1 - P(benign))', fontsize=11, loc='left')
    plt.tight_layout(); plt.savefig(os.path.join(FIG, f'shap_{t}.png'), dpi=160); plt.close('all')
pd.DataFrame(share_rows).to_csv(os.path.join(FIG, 'shap_mean_abs.csv'), index=False)
log('[SAVED] SHAP figures and shares ->', FIG)


# ---- 2) refit on train + validation, score the test split once ----
def score(models, ev, tag):
    out = {}
    ben = ev & (ys == 'Benign'); Xb = XG[ben][:, cols]; fl = {}
    for t, m in models.items():
        me = ev & SC[t]
        pr = m.predict(XG[me][:, cols]); yt = ys[me]; atk, f_ = yt != 'Benign', pr != 'Benign'
        out[t] = dict(macroF1=f1_score(yt, pr, average='macro'), recall=f_[atk].mean(), fpr=f_[~atk].mean(),
                      nodes=m.tree_.node_count)
        if t == 'stage':
            labs = sorted(set(yt))
            out['stage_cls'] = {l: round(float(v), 3) for l, v in zip(labs, f1_score(yt, pr, labels=labs, average=None))}
        fl[t] = m.predict(Xb) != 'Benign'
        log(f'[{tag}] {t}: macroF1={out[t]["macroF1"]:.3f} recall={out[t]["recall"]:.4f} '
            f'FPR={out[t]["fpr"]:.4f} nodes={out[t]["nodes"]}')
    log(f'[{tag}] stage per-class F1', out['stage_cls'])
    for name, ts in [('all three', DETS), ('flood+stage (no guess tree)', ['flood', 'stage'])]:
        u = np.logical_or.reduce([fl[t] for t in ts])
        out[name] = dict(fpr=u.mean(), alerts=count_alerts(D, ben, np.where(u, 'X', 'Benign')))
        log(f'[{tag}] {name} on every flow: benign FPR={u.mean():.4f} false_alerts={out[name]["alerts"]} '
            f'(benign flows={int(ben.sum())})')
    if 'flood' in fl:
        src = D.d.loc[ben, ['Src IP', 'Dst Port']].copy(); src['fp'] = fl['flood']
        top = src[src.fp].groupby(['Src IP', 'Dst Port']).size().sort_values(ascending=False).head(3)
        log(f'[{tag}] flood false positives {int(fl["flood"].sum())}, top sources', top.to_dict())
    return out


final = {t: tree(trva, t) for t in SC}
log('\n==== TEST (looked at once) ====')
st = score(final, te, f'TEST k={K}')

pickle.dump({'features': feats, 'models': final, 'k': K, 'weights': W},
            open(os.path.join(a.out, f'detectors_k{K}.pkl'), 'wb'))
json.dump({'features': feats, 'k': K}, open(os.path.join(a.out, f'features_k{K}.json'), 'w'), indent=1)
json.dump({'k': K}, open(os.path.join(a.out, 'final.json'), 'w'))
idx = np.where(te)[0]; idx = np.random.default_rng(1).choice(idx, min(20000, len(idx)), replace=False)
np.save(os.path.join(a.out, f'test_sample_k{K}.npy'), XG[idx][:, cols].astype(np.float32))
log('[SAVED]', os.path.join(a.out, f'detectors_k{K}.pkl'))
