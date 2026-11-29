"""Stage 4: backward elimination of the 32 candidate features, scored on the VALIDATION split.

Feature selection as a search (course lecture 7, pp. 15-24):
  state    = one feature set shared by the three detector trees (the router computes one vector per flow)
  start    = all 32 candidates (backward elimination keeps features that only help together)
  operator = remove one feature
  score    = refit the flood, guess and stage trees on the train split, score them on the validation split
Every step removes the feature whose removal costs least, down to a single feature, so the whole
path (number of features vs validation score, lecture p. 14) is logged and plotted.

Rule (fixed before the run; same tolerances as stages 2 and 5):
  acceptable set : against the 32-feature start, flood recall does not drop and
                   guess / stage recall drop by at most 0.5 %p
  each step      : among acceptable removals, the lowest benign false positive rate of the three
                   trees together (a benign flow counts once if any tree flags it); if no removal is
                   acceptable, the smallest recall shortfall (the path only continues to draw the curve)
  final set      : the smallest acceptable set whose FPR is within 0.05 %p of the lowest acceptable FPR
Then the weights are checked again with the chosen features (three options, stage 2 rule). If a
detector's weight changes, the search runs again from 32 with the new weights; at most two rounds,
because every round looks at the validation split again and makes its score more optimistic.

Writes outputs/selection.json, results/selection/backward_path_round*.csv and backward_curve.png.

Usage: python src/s04_backward_elimination.py data/MedSec-25.csv [--out outputs] [--jobs 2] [--plot-only]
"""
import argparse, json, os, time

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np, pandas as pd
from joblib import Parallel, delayed
from matplotlib.ticker import FuncFormatter
from sklearn.tree import DecisionTreeClassifier

from common import load, log, det_mask, class_weights, det_weights, WEIGHT_OPTIONS, pick, DETS

ap = argparse.ArgumentParser(); ap.add_argument('csv'); ap.add_argument('--out', default='outputs')
ap.add_argument('--jobs', type=int, default=2, help='threads for the candidate fits')
ap.add_argument('--plot-only', action='store_true', help='redraw the curve from the saved path')
a = ap.parse_args(); os.makedirs(a.out, exist_ok=True)
FIG = 'results/selection'; os.makedirs(FIG, exist_ok=True)


def plot_curve(P, ch, W, rnd, n_benign):
    """Validation score vs number of features (lecture p. 14)."""
    SURF, INK, INK2, MUTED, GRID = '#FBFAF7', '#13202F', '#3F4A5A', '#5A6474', '#E4E1D8'
    ACCENT, NAVY = '#B8491A', '#2D5DA1'
    TC = {'flood': '#2563B0', 'guess': '#0E8A72', 'stage': '#B8491A'}
    LB = {'flood': 'flood (service flood)', 'guess': 'guess (login guessing)', 'stage': 'stage (attack stages)'}
    plt.rcParams.update({'font.size': 11, 'figure.facecolor': SURF, 'axes.facecolor': SURF, 'savefig.facecolor': SURF,
                         'axes.edgecolor': GRID, 'axes.labelcolor': INK2, 'xtick.color': MUTED, 'ytick.color': INK2,
                         'axes.spines.top': False, 'axes.spines.right': False})
    P = P.sort_values('n')
    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(9.6, 7.0), sharex=True, gridspec_kw={'height_ratios': [1.15, 1]})
    fig.subplots_adjust(left=0.11, right=0.97, top=0.82, bottom=0.09, hspace=0.12)
    ok = P.acceptable.values.astype(bool)
    ax1.plot(P.n, 100 * P.fpr, color=NAVY, lw=2, zorder=2)
    ax1.scatter(P.n[ok], 100 * P.fpr[ok], s=34, color=NAVY, zorder=3, label='acceptable (recall kept)')
    ax1.scatter(P.n[~ok], 100 * P.fpr[~ok], s=34, facecolor=SURF, edgecolor=NAVY, lw=1.6, zorder=3,
                label='not acceptable (recall lost)')
    ax1.scatter([ch.n], [100 * ch.fpr], s=150, facecolor='none', edgecolor=ACCENT, lw=2.4, zorder=4)
    ax1.annotate(f'chosen: {ch.n} features\nFPR {100 * ch.fpr:.2f}%', (ch.n, 100 * ch.fpr), xytext=(14, 24),
                 textcoords='offset points', color=INK, fontsize=10.5, arrowprops=dict(arrowstyle='-', color=MUTED, lw=1))
    s32 = P[P.n == P.n.max()].iloc[0]
    ax1.annotate(f'start: 32 candidates\nFPR {100 * s32.fpr:.2f}%', (s32.n, 100 * s32.fpr), xytext=(-118, 10),
                 textcoords='offset points', color=INK2, fontsize=10, arrowprops=dict(arrowstyle='-', color=MUTED, lw=1))
    ax1.set_yscale('log')
    ax1.yaxis.set_major_formatter(FuncFormatter(lambda v, _: f'{v:g}%'))
    ax1.set_ylabel('benign FPR, three trees\non every flow (log)')
    ax1.grid(axis='y', color=GRID, lw=0.8); ax1.set_axisbelow(True)
    ax1.legend(frameon=False, fontsize=9.5, loc='upper center')
    for t in DETS:
        ax2.plot(P.n, 100 * P[f'{t}_recall'], color=TC[t], lw=2, marker='o', ms=4.5, label=LB[t])
    ax2.axvline(ch.n, color=ACCENT, lw=1.2, ls=(0, (4, 3)))
    ax2.yaxis.set_major_formatter(FuncFormatter(lambda v, _: f'{v:g}%'))
    ax2.set_ylabel('attack recall'); ax2.set_xlabel('number of features (backward elimination: 32 → 1)')
    ax2.grid(axis='y', color=GRID, lw=0.8); ax2.set_axisbelow(True)
    ax2.legend(frameon=False, fontsize=9.5, loc='lower right', ncol=3)
    ax2.set_xticks([1, 4, 8, 12, 16, 20, 24, 28, 32])
    fig.text(0.11, 0.955, 'Backward elimination on the validation split', fontsize=14, color=INK, weight='bold')
    fig.text(0.11, 0.925, 'Each step refits the three detector trees without one feature and removes the cheapest one.\n'
             'Chosen: smallest set that keeps recall, within 0.05 %p of the lowest FPR (weights: '
             + ', '.join(f'{t} {W[t]}' for t in DETS) + ').\n'
             f'Validation has {n_benign:,} benign flows, so 0.1% is about {round(n_benign / 1000)} flows. '
             f'Round {rnd} of at most 2.', fontsize=9.5, color=INK2, va='top', linespacing=1.45)
    fig.savefig(os.path.join(FIG, 'backward_curve.png'), dpi=160)
    plt.close(fig)
    log('[SAVED]', os.path.join(FIG, 'backward_curve.png'))


if a.plot_only:                       # redraw from the saved path without searching again
    sel = json.load(open(os.path.join(a.out, 'selection.json')))
    P = pd.read_csv(os.path.join(FIG, f'backward_path_round{sel["rounds"]}.csv'))
    plot_curve(P, P[P.n == sel['k']].iloc[0], sel['weights'], sel['rounds'], sel['n_benign_validation'])
    raise SystemExit

D = load(a.csv)
tr, va, ys = D.tr, D.va, D.ys
G = D.LIGHT + D.WIN; X = D.prep(G)
TIERS = DETS                                      # flood, guess, stage
TOL = {'flood': 0.0, 'guess': 0.005, 'stage': 0.005}   # allowed recall drop against the 32-feature start
FPR_TIE = 0.0005                                  # 0.05 %p: smaller set wins inside this margin

# rows each detector tree is fit on (train split) and scored on (validation split)
XTR, YTR, XAT = {}, {}, {}
for t in TIERS:
    sc = det_mask(D, t)
    XTR[t], YTR[t] = X[tr & sc], ys[tr & sc]
    XAT[t] = X[va & sc & (ys != 'Benign')]          # attack flows of the detector
XBEN = X[va & (ys == 'Benign')]                       # every detector scope contains all benign flows
log(f'[DATA] validation attack flows', {t: len(XAT[t]) for t in TIERS}, 'benign', len(XBEN))
log('[NOTE] guess has', len(XAT['guess']), 'validation attack flows: one missed flow =',
    f'{100 / len(XAT["guess"]):.2f} %p, so the 0.5 %p tolerance means no guess flow may be lost')


def fit(t, cols, wname):
    bm, am = WEIGHT_OPTIONS[wname]
    return DecisionTreeClassifier(max_depth=10, min_samples_leaf=5, class_weight=class_weights(YTR[t], bm, am),
                                  random_state=0).fit(XTR[t][:, cols], YTR[t])


def evaluate(cols, W):
    r, flags = {}, []
    for t in TIERS:
        m = fit(t, cols, W[t])
        r[f'{t}_recall'] = float((m.predict(XAT[t][:, cols]) != 'Benign').mean())
        fb = m.predict(XBEN[:, cols]) != 'Benign'
        r[f'{t}_fpr'] = float(fb.mean()); r[f'{t}_nodes'] = int(m.tree_.node_count)
        flags.append(fb)
    r['fpr'] = float(np.logical_or.reduce(flags).mean())     # three trees on every benign flow
    return r


def shortfall(r, ref):
    return max(0.0, max(ref[f'{t}_recall'] - TOL[t] - r[f'{t}_recall'] for t in TIERS))


def search(W, rnd):
    S = list(range(len(G)))
    ref = evaluate(S, W)
    rows = [dict(n=len(S), removed='', features=[G[i] for i in S], acceptable=True, **ref)]
    log(f'\n==== ROUND {rnd}: weights {W}')
    log(f'[START n=32] recall flood={ref["flood_recall"]:.4f} guess={ref["guess_recall"]:.4f} stage={ref["stage_recall"]:.4f} '
        f'| FPR all three={ref["fpr"]:.4f}')
    t0 = time.time()
    while len(S) > 1:
        cands = [[c for c in S if c != f] for f in S]
        res = Parallel(n_jobs=a.jobs, prefer='threads')(delayed(evaluate)(c, W) for c in cands)
        tried = []
        for f, c, r in zip(S, cands, res):
            sf = shortfall(r, ref)
            tried.append((sf > 1e-12, sf, r['fpr'], -sum(r[f'{t}_recall'] for t in TIERS), f, c, r))
        tried.sort(key=lambda z: z[:5])                 # acceptable first, then lowest FPR
        ok_, sf, _, _, f, c, r = tried[0]
        S = c
        rows.append(dict(n=len(S), removed=G[f], features=[G[i] for i in S], acceptable=not ok_, **r))
        n_ok = sum(1 for z in tried if not z[0])
        log(f'[n={len(S):2d}] removed {G[f]:<17} FPR={r["fpr"]:.4f} recall flood={r["flood_recall"]:.4f} '
            f'guess={r["guess_recall"]:.4f} stage={r["stage_recall"]:.4f} acceptable={not ok_} '
            f'({n_ok}/{len(tried)} removals acceptable) {time.time() - t0:.0f}s')
    P = pd.DataFrame(rows)
    acc = P[P.acceptable]
    low = acc.fpr.min()
    ch = acc[acc.fpr <= low + FPR_TIE].sort_values('n').iloc[0]
    log(f'[CHOICE round {rnd}] n={ch.n}: lowest acceptable FPR={low:.4f} (n={int(acc.loc[acc.fpr.idxmin(), "n"])}); '
        f'smallest acceptable set within 0.05 %p -> FPR={ch.fpr:.4f}')
    log('[CHOICE] features', ch.features)
    out = P.copy(); out['features'] = out.features.map(lambda z: ' | '.join(z))
    out.to_csv(os.path.join(FIG, f'backward_path_round{rnd}.csv'), index=False, float_format='%.6f')
    return P, ch


def recheck(cols, W):
    """Stage 2 weight rule again, with the chosen features."""
    new = {}
    for t in TIERS:
        rows = []
        for w in WEIGHT_OPTIONS:
            m = fit(t, cols, w)
            rows.append(dict(weights=w, recall=float((m.predict(XAT[t][:, cols]) != 'Benign').mean()),
                             fpr=float((m.predict(XBEN[:, cols]) != 'Benign').mean())))
        b = pick(rows, 'recall', 'fpr', need_full_recall=(t == 'flood'))
        new[t] = b['weights']
        log(f'[RECHECK {t}]', [(r['weights'], round(r['recall'], 4), round(r['fpr'], 4)) for r in rows],
            '->', b['weights'], '(was', W[t] + ')')
    return new


W = {t: w[0] for t, w in det_weights(a.out).items()}
log('weights from stage 2 (32 candidates)', W)
for rnd in (1, 2):
    P, ch = search(W, rnd)
    cols = [G.index(f) for f in ch.features]
    W2 = recheck(cols, W)
    if W2 == W:
        log(f'[LOOP] weights unchanged with the chosen {ch.n} features -> stop after round {rnd}')
        break
    if rnd == 2:
        log('[LOOP] weights would change again; stop at two rounds and keep round 2 (features + weights used in it)')
        break
    log('[LOOP] weights changed', W, '->', W2, '-> search again from 32 with the new weights')
    W = W2

# redundancy inside the chosen set (same 100k training sample as the EDA heatmap)
rng = np.random.default_rng(0); smp = rng.choice(np.where(tr)[0], 100000, replace=False)
R = pd.DataFrame(X[smp], columns=G).rank().corr().abs()
sub = R.loc[ch.features, ch.features].values; iu = np.triu_indices(len(ch.features), 1)
log(f'[REDUNDANCY] chosen {ch.n}: max|rho|={sub[iu].max():.3f} pairs>=0.9={(sub[iu] >= 0.9).sum()}')
pairs = [(G[i], G[j]) for i in range(len(G)) for j in range(i + 1, len(G)) if R.iloc[i, j] >= 0.9]
kept_both = [p for p in pairs if p[0] in ch.features and p[1] in ch.features]
log(f'[REDUNDANCY] candidate pairs with |rho|>=0.9: {len(pairs)}; both kept: {len(kept_both)} {kept_both}')

sel = {'features': list(ch.features), 'k': int(ch.n), 'weights': W, 'rounds': rnd, 'n_benign_validation': len(XBEN),
       'validation': {k: round(float(ch[k]), 6) for k in ['fpr'] + [f'{t}_{m}' for t in TIERS for m in ('recall', 'fpr')]},
       'validation_start32': {k: round(float(P.iloc[0][k]), 6) for k in ['fpr'] + [f'{t}_recall' for t in TIERS]}}
json.dump(sel, open(os.path.join(a.out, 'selection.json'), 'w'), indent=1)
log('[SAVED]', os.path.join(a.out, 'selection.json'), sel)

plot_curve(P, ch, W, rnd, len(XBEN))
