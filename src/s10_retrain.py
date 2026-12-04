"""Stage 10 (WBS 13): retrain the three trees with lab recording A v2 mixed into MedSec-25.

MedSec-25 has no benign remote login (FTP, SSH, Telnet) and all its attacks come from one lab. Recording A
of our virtual clinic (WBS 6) has both, so its flows go into training next to MedSec-25:
  - recording A is split inside each (label, memo) by time (src/lab.py): the first 70% (rank < 0.7) can be
    trained on, the last 30% is only used to choose. Recording B is never read here (final test, WBS 13).
  - a lab flow weighs K times a MedSec-25 flow of the same label (class weights as in stage 5, from the
    MedSec-25 counts). K = 0 adds no lab flow, which gives the stage 5 trees.
  - K is chosen by a rule fixed before the run (it is printed first):
      candidates 0, 1, 3, 10, 30, 100; trees fit on MedSec-25 train + recording A first 70%;
      keep every K whose MedSec-25 validation recall stays within 1 point of K = 0 for each detector;
      among them the K with the fewest benign flows of recording A's last 30% flagged by any tree
      (all three trees on every flow, as on the router); ties -> the smaller K.
Final trees: MedSec-25 train + validation + recording A first 70%, with the chosen K. The last 30% of A stays
out, so stage 8 (lab mode) can still choose the alert settings on it. Features, their order and the tree
settings are those of stage 5, so the C interface (feature order, class order) does not change.
The MedSec-25 test split is then scored for the report only (it chooses nothing).

Writes outputs/detectors_k7.pkl (replaces the stage 5 trees; stages 6 and 8 read it), features_k7.json,
final.json, test_sample_k7.npy, retrain.json and results/retrain/k_grid.csv. The stage 5 trees are kept as
outputs/detectors_k7_medsec.pkl.

Usage: python src/s10_retrain.py data/MedSec-25.csv --flows <runA_v2_flows.csv or its folder>
           --timelog results/alerts/runA_v2_timelog_pcap.csv [--run A] [--out outputs]
"""
import argparse, json, os, pickle, shutil, tempfile

import numpy as np, pandas as pd
from sklearn.tree import DecisionTreeClassifier
from sklearn.metrics import f1_score

from common import load, log, det_mask, class_weights, count_alerts, WEIGHT_OPTIONS, DETS, DETECTORS
from lab import load_lab

KS = [0, 1, 3, 10, 30, 100]
TOL = 0.01

ap = argparse.ArgumentParser()
ap.add_argument('csv'); ap.add_argument('--flows', required=True); ap.add_argument('--timelog', required=True)
ap.add_argument('--run', default='A'); ap.add_argument('--tz', default='Asia/Seoul'); ap.add_argument('--out', default='outputs')
a = ap.parse_args()
if a.run.strip().upper().endswith('B'):
    raise SystemExit('recording B is kept for the final test (WBS 13); it is never trained or chosen on')
os.makedirs(a.out, exist_ok=True); RES = 'results/retrain'; os.makedirs(RES, exist_ok=True)

log(f'[RULE] fixed before the run: candidates K = {KS}; keep every K whose MedSec-25 validation recall is within '
    f'{TOL * 100:.0f} point of K = 0 for each detector; among them the fewest benign flows of recording {a.run}\'s '
    f'last 30% flagged by any tree; ties -> the smaller K')

# ---- features and weights of stage 4/5 ----
sel_path = os.path.join(a.out, 'selection.json')
stage5 = [p for p in (os.path.join(a.out, 'detectors_k7_medsec.pkl'), os.path.join(a.out, 'detectors_k7.pkl'))
          if os.path.exists(p)]
if os.path.exists(sel_path):
    SEL = json.load(open(sel_path))
elif stage5:
    P0 = pickle.load(open(stage5[0], 'rb')); SEL = dict(features=P0['features'], k=P0['k'], weights=P0['weights'])
    log(f'[SEL] {sel_path} not found; features and weights from {stage5[0]}')
else:
    raise SystemExit('run stages 1-5 first (outputs/selection.json or outputs/detectors_k7.pkl)')
feats, K7, W = SEL['features'], SEL['k'], SEL['weights']
log(f'[SEL] k={K7} weights={W}\n   features {feats}')
cur = os.path.join(a.out, f'detectors_k{K7}.pkl'); keep = os.path.join(a.out, f'detectors_k{K7}_medsec.pkl')
if os.path.exists(cur) and 'lab_K' not in pickle.load(open(cur, 'rb')):
    shutil.copyfile(cur, keep); log('[SAVED] stage 5 trees kept as', keep)
REF = pickle.load(open(keep, 'rb')) if os.path.exists(keep) else None

# ---- MedSec-25 ----
D = load(a.csv)
ys = D.ys
G = D.LIGHT + D.WIN; gi = {f: i for i, f in enumerate(G)}
Xm = D.prep(G)[:, [gi[f] for f in feats]]
SC = {t: det_mask(D, t) for t in DETS}

# ---- recording A ----
fl, tmp = a.flows, None
if os.path.isfile(fl):                                    # one CSV of the whole run -> folder with all.csv
    tmp = tempfile.mkdtemp(); os.symlink(os.path.abspath(fl), os.path.join(tmp, 'all.csv')); fl = tmp
L = load_lab(fl, a.timelog, a.run, tz=a.tz)
if tmp: shutil.rmtree(tmp)
XL = L[feats].to_numpy(dtype='float64'); XL[~np.isfinite(XL)] = -1
yL = L.ys.values.astype(object); head = L['rank'].values < 0.7; tail = ~head
cnt = pd.DataFrame({'first 70% (train)': pd.Series(yL[head]).value_counts(),
                    'last 30% (choose)': pd.Series(yL[tail]).value_counts()}).fillna(0).astype(int)
log(f'[LAB {a.run}] flows per label\n' + cnt.to_string())


def fit(t, mmask, K):
    """Stage 5 tree for detector t on the MedSec-25 rows in mmask, plus recording A's first 70% weighted K."""
    bm, am = WEIGHT_OPTIONS[W[t]]
    m = mmask & SC[t]; y = ys[m]
    cw = class_weights(y, bm, am)
    X = Xm[m]; sw = pd.Series(y).map(cw).values.astype('float64')
    if K > 0:
        lm = head & np.isin(yL, DETECTORS[t])
        miss = set(yL[lm]) - set(cw)
        if miss: raise SystemExit(f'lab labels {miss} have no MedSec-25 class weight for {t}')
        X = np.vstack([X, XL[lm]]); y = np.concatenate([y, yL[lm]])
        sw = np.concatenate([sw, K * pd.Series(yL[lm]).map(cw).values.astype('float64')])
    return DecisionTreeClassifier(max_depth=10, min_samples_leaf=5, random_state=0).fit(X, y, sample_weight=sw)


def flagged(models, X):
    return np.logical_or.reduce([models[t].predict(X) != 'Benign' for t in DETS])


# ---- choose K (MedSec-25 validation + last 30% of recording A) ----
lb, la = tail & (yL == 'Benign'), tail & (yL != 'Benign')
vb = D.va & (ys == 'Benign')
rows, FITS = [], {}
for K in KS:
    M = {t: fit(t, D.tr, K) for t in DETS}; FITS[K] = M
    r = dict(K=K)
    for t in DETS:
        me = D.va & SC[t]; atk = ys[me] != 'Benign'; pr = M[t].predict(Xm[me]) != 'Benign'
        r[f'va_recall_{t}'] = round(float(pr[atk].mean()), 5); r[f'va_fpr_{t}'] = round(float(pr[~atk].mean()), 5)
        r[f'nodes_{t}'] = int(M[t].tree_.node_count)
    r['va_benign_any'] = round(float(flagged(M, Xm[vb]).mean()), 5)
    fA = flagged(M, XL)
    r['A_tail_benign'] = int(lb.sum()); r['A_tail_benign_flagged'] = int(fA[lb].sum())
    r['A_tail_attack'] = int(la.sum()); r['A_tail_attack_caught'] = int(fA[la].sum())
    rows.append(r)
    log(f'[K={K}] MedSec valid recall ' + ' '.join(f'{t} {r[f"va_recall_{t}"]:.4f}' for t in DETS)
        + f' | benign flagged (any tree) {r["va_benign_any"]:.4f} | A last 30%: benign flagged '
        f'{r["A_tail_benign_flagged"]}/{r["A_tail_benign"]}, attack caught {r["A_tail_attack_caught"]}/{r["A_tail_attack"]}'
        + ' | nodes ' + '/'.join(str(r[f'nodes_{t}']) for t in DETS))
T = pd.DataFrame(rows); T.to_csv(os.path.join(RES, 'k_grid.csv'), index=False)
ok = np.ones(len(T), bool)
for t in DETS:
    ok &= T[f'va_recall_{t}'].values >= T[f'va_recall_{t}'].values[0] - TOL - 1e-12
cand = T[ok].sort_values(['A_tail_benign_flagged', 'K'], kind='stable')
Kc = int(cand.iloc[0].K)
log(f'[CHOSEN] eligible K {T.K[ok].tolist()} -> K = {Kc}')
fA = flagged(FITS[Kc], XL)
log(f'[K={Kc}] A last 30% benign flagged by memo', pd.Series(L.memo.values[lb & fA]).value_counts().to_dict())
log(f'[K={Kc}] A last 30% attack caught by label',
    {k: f'{int(fA[la & (yL == k)].sum())}/{int((la & (yL == k)).sum())}' for k in sorted(set(yL[la]))})
f0 = flagged(FITS[0], XL)
log('[K=0] A last 30% benign flagged by memo', pd.Series(L.memo.values[lb & f0]).value_counts().to_dict())

# ---- final trees: MedSec-25 train + validation + A first 70% ----
final = {t: fit(t, D.trva, Kc) for t in DETS}
if REF is not None:
    z = {t: fit(t, D.trva, 0) for t in DETS}
    same = all(np.array_equal(z[t].tree_.feature, REF['models'][t].tree_.feature)
               and np.array_equal(z[t].tree_.threshold, REF['models'][t].tree_.threshold)
               and np.array_equal(z[t].tree_.value, REF['models'][t].tree_.value) for t in DETS)
    log(f'[CHECK] K = 0 on train + validation gives the stage 5 trees: {"same" if same else "DIFFERENT"}')
    for t in DETS:
        if list(final[t].classes_) != list(REF['models'][t].classes_):
            raise SystemExit(f'class order of {t} changed: {list(final[t].classes_)} (C interface would change)')
    log('[CHECK] class order per tree unchanged (C interface):', {t: list(final[t].classes_) for t in DETS})


def score(models, tag):
    out = {}; te = D.te; ben = te & (ys == 'Benign')
    for t in DETS:
        me = te & SC[t]; pr = models[t].predict(Xm[me]); yt = ys[me]; atk, f_ = yt != 'Benign', pr != 'Benign'
        out[t] = dict(macroF1=round(float(f1_score(yt, pr, average='macro')), 4), recall=round(float(f_[atk].mean()), 4),
                      fpr=round(float(f_[~atk].mean()), 4), nodes=int(models[t].tree_.node_count))
        log(f'[{tag}] {t}: macroF1={out[t]["macroF1"]:.3f} recall={out[t]["recall"]:.4f} FPR={out[t]["fpr"]:.4f} '
            f'nodes={out[t]["nodes"]}')
        if t == 'stage':
            labs = sorted(set(yt))
            out['stage_cls'] = {l: round(float(v), 3) for l, v in zip(labs, f1_score(yt, pr, labels=labs, average=None))}
    log(f'[{tag}] stage per-class F1', out['stage_cls'])
    u = flagged(models, Xm[ben])
    out['all three'] = dict(fpr=round(float(u.mean()), 4), alerts=int(count_alerts(D, ben, np.where(u, 'X', 'Benign'))))
    log(f'[{tag}] all three on every flow: benign FPR={u.mean():.4f} false_alerts={out["all three"]["alerts"]} '
        f'(benign flows={int(ben.sum())})')
    return out


log('\n==== MedSec-25 TEST, for the report (chooses nothing; the clean test is recording B) ====')
ref_test = score(REF['models'], 'TEST stage 5') if REF is not None else None
new_test = score(final, f'TEST K={Kc}')

pickle.dump({'features': feats, 'models': final, 'k': K7, 'weights': W, 'lab_K': Kc, 'lab_run': a.run,
             'trained_on': f'MedSec-25 train+validation + recording {a.run} first 70% (weight K={Kc})'},
            open(cur, 'wb'))
json.dump({'features': feats, 'k': K7}, open(os.path.join(a.out, f'features_k{K7}.json'), 'w'), indent=1)
json.dump({'k': K7}, open(os.path.join(a.out, 'final.json'), 'w'))
idx = np.where(D.te)[0]; idx = np.random.default_rng(1).choice(idx, min(20000, len(idx)), replace=False)
np.save(os.path.join(a.out, f'test_sample_k{K7}.npy'), Xm[idx].astype(np.float32))
json.dump({'rule': f'candidates {KS}; MedSec-25 validation recall within {TOL} of K=0 per detector; fewest benign '
                   f'flows of recording {a.run} last 30% flagged by any tree; ties -> smaller K',
           'chosen_K': Kc, 'grid': rows, 'test_stage5': ref_test, 'test_final': new_test},
          open(os.path.join(a.out, 'retrain.json'), 'w'), indent=1, ensure_ascii=False)
log('[SAVED]', cur, '(final trees)')
