"""Stage 8 (WBS 7): fewer false alerts, at the alert stage only.

Three filters on the per-flow verdicts (src/alerts.py): allowlist by device role, streak k, group N/M.
A grid of 160 settings is scored by false alerts per day, attack sessions caught, and delay, then one
setting is chosen with a rule fixed in advance (alerts.choose):
  catch every session that "no filtering" catches, each at most 60 s later -> fewest false alerts
  -> smallest worst-case delay -> fewest filters on.

Where the settings are chosen
  MedSec-25 validation has 0-2 false alerts with the current trees, so it cannot rank the filters.
  The settings are chosen on lab recording A's last 30% (WBS 6, 12/1), with the stage 5 trees.
  Recording B and the MedSec-25 test split are never used to choose.

  medsec : trees fit on the train split, scored on validation (attack side: sessions and delay), and a
           check that the filter code gives stage 5's test alert count with N=10, M=3 (no choosing).
  lab    : recording A, last 30% of each (label, memo) -> grid -> outputs/alert_config.json for WBS 8.

Usage
  python src/s08_alert_filters.py medsec data/MedSec-25.csv
  python src/s08_alert_filters.py lab --flows <dir of zone CSVs for run A> --timelog <timelog.csv> --run A
"""
import argparse, json, os, pickle

import numpy as np, pandas as pd
from sklearn.tree import DecisionTreeClassifier

import alerts as AL
from common import log, DETS, det_mask, class_weights, count_alerts, WEIGHT_OPTIONS

BEH = {'MQTT attack': 'Service flood', 'Server SSH guess': 'Login guess', 'Device PW guess': 'Login guess',
       'Reconnaissance': 'Recon', 'Lateral movement': 'Lateral movement', 'Exfiltration': 'Exfiltration'}
OUT = 'results/alerts'


def verdicts(models, X):
    """All three trees on every flow; behavior name of the first tree that flags (stage, flood, guess)."""
    pr = {t: models[t].predict(X) for t in models}
    beh = np.array(['Benign'] * len(X), dtype=object)
    for t in ['guess', 'flood', 'stage']:                 # later overwrites earlier -> stage wins
        if t in pr:
            f = pr[t] != 'Benign'; beh[f] = [BEH.get(v, v) for v in pr[t][f]]
    return beh != 'Benign', beh


def frame(d, mask, ys, flag, beh, sess):
    return pd.DataFrame({'cap': d.cap.values[mask].astype(str), 'src': d['Src IP'].values[mask].astype(str),
                         'dst': d['Dst IP'].values[mask].astype(str), 'dport': d['Dst Port'].values[mask],
                         'proto': d['Protocol'].values[mask], 'sec': d['sec'].values[mask],
                         'flag': flag, 'beh': beh, 'y': ys[mask], 'sess': sess[mask]}).reset_index(drop=True)


def report(F, G, sess, chosen, hours, tag):
    show = ['N', 'M', 'k', 'allow', 'false_alerts', 'false_per_day', 'caught', 'sessions', 'delay_med', 'delay_max',
            'before_max', 'keeps_recall']
    log(f'\n[{tag}] benign hours {hours:.2f}, attack sessions {G.sessions.iloc[0]}, settings tried {len(G)}')
    ref = G[(G.N == 1) & (G.M == 1) & (G.k == 1) & ~G.allow]
    base = G[(G.N == 10) & (G.M == 3) & (G.k == 1) & ~G.allow]
    log(f'[{tag}] no filtering (N=1 M=1 k=1)\n' + ref[show].to_string(index=False))
    log(f'[{tag}] current rule (N=10 M=3 k=1, count_alerts)\n' + base[show].to_string(index=False))
    for use in sorted(G.allow.unique()):
        top = G[G.keeps_recall & (G.allow == use)].sort_values(['false_alerts', 'delay_max', 'filters_on']).head(5)
        log(f'[{tag}] best 5 that keep recall, allowlist {"on" if use else "off"}\n' + top[show].to_string(index=False))
    if chosen is None:
        log(f'[{tag}] no setting keeps recall'); return
    log(f'[{tag}] CHOSEN N={chosen.N} min, M={chosen.M}, k={chosen.k}, allowlist={"on" if chosen.allow else "off"}: '
        f'false alerts {chosen.false_alerts} ({chosen.false_per_day:.1f}/day), caught {chosen.caught}/{chosen.sessions}, '
        f'delay median {chosen.delay_med:.0f}s max {chosen.delay_max:.0f}s')
    S = sess[(chosen.N, chosen.M, chosen.k, chosen.allow)]
    log(f'[{tag}] sessions with the chosen setting\n' + S.to_string(index=False))


def false_alert_cases(F, rules, N, M, k, use, tag, memo=None):
    al = AL.run(F, N, M, k, AL.allow_mask(F, rules) if use else None)
    fa = [a for a in al if (F.y.values[a['idx']] == 'Benign').all()]
    if not fa: log(f'[{tag}] false alerts: none'); return
    rows = [dict(src=a['src'], dport=int(pd.Series(F.dport.values[a['idx']]).mode()[0]), behavior=AL.top_behavior(F, a),
                 **({'memo': pd.Series(memo[a['idx']]).mode()[0]} if memo is not None else {})) for a in fa]
    log(f'[{tag}] false alerts by source / port / behavior\n' +
        pd.DataFrame(rows).value_counts().rename('alerts').to_frame().to_string())


def medsec(a):
    from common import load
    D = load(a.csv)
    ys, d = D.ys, D.d
    G_ = D.LIGHT + D.WIN; XG = D.prep(G_); gi = {f: i for i, f in enumerate(G_)}
    SEL = json.load(open(os.path.join(a.out, 'selection.json')))
    feats, W = SEL['features'], SEL['weights']; cols = [gi[f] for f in feats]
    SC = {t: det_mask(D, t) for t in DETS}

    def tree(mask, t):
        m = mask & SC[t]; bm, am = WEIGHT_OPTIONS[W[t]]
        return DecisionTreeClassifier(max_depth=10, min_samples_leaf=5, class_weight=class_weights(ys[m], bm, am),
                                      random_state=0).fit(XG[m][:, cols], ys[m])

    sess = np.where(ys != 'Benign', d.cap.astype(str).values + '|' + ys.astype(str) + '|' + D.att.astype(str), '')
    rules = AL.load_allowlist(a.allow or 'configs/allowlist_medsec.json')

    # validation: attack side only (the false-alert side has almost nothing to rank)
    models = {t: tree(D.tr, t) for t in DETS}
    flag, beh = verdicts(models, XG[D.va][:, cols])
    F = frame(d, D.va, ys, flag, beh, sess)
    hours = AL.benign_hours(F)
    G, S = AL.grid(F, rules, hours)
    G, chosen = AL.choose(G, S)
    report(F, G, S, chosen, hours, 'MedSec valid')
    log('[MedSec valid] false alerts are 0-2 here, so this does not choose the settings (recording A does).')
    os.makedirs(OUT, exist_ok=True); G.to_csv(os.path.join(OUT, 'grid_medsec_valid.csv'), index=False)

    # test: only check that the filter code reproduces stage 5 (no choosing)
    fin = pickle.load(open(os.path.join(a.out, f'detectors_k{SEL["k"]}.pkl'), 'rb'))
    ben = D.te & (ys == 'Benign')
    flag_t, beh_t = verdicts(fin['models'], XG[ben][:, cols])
    Ft = frame(d, ben, ys, flag_t, beh_t, sess)
    mine = len(AL.run(Ft, 10, 3, 1, by_behavior=False))
    ref = count_alerts(D, ben, np.where(flag_t, 'X', 'Benign'))
    log(f'\n[MedSec test check] N=10 M=3 k=1: alerts.py {mine}, common.count_alerts {ref} -> '
        f'{"same" if mine == ref else "DIFFERENT"}; test benign hours {AL.benign_hours(Ft):.2f}')
    assert mine == ref


def lab(a):
    from lab import load_lab
    d = load_lab(a.flows, a.timelog, a.run, tz=a.tz, margin=a.margin, clock_offset=a.clock_offset)
    fin = pickle.load(open(os.path.join(a.out, a.model), 'rb'))
    feats = fin['features']
    X = d[feats].to_numpy(dtype='float64'); X[~np.isfinite(X)] = -1
    tail = d['rank'].values >= 0.7
    if a.recall_on == 'all':
        # attack flows are too few to split (each stage happens once per recording):
        # false alerts still come from the benign last 30% only; recall is checked on every attack flow of this run
        tail = tail | (d.ys.values != 'Benign')
    log(f'[LAB {a.run}] last 30% of each (label, memo), recall on {a.recall_on} attack flows: {int(tail.sum())} flows',
        d.ys[tail].value_counts().to_dict())
    flag, beh = verdicts(fin['models'], X[tail])
    F = frame(d, tail, d.ys.values, flag, beh, d.sess.values)
    memo = d.memo.values[tail]
    log(f'[LAB {a.run}] flagged benign flows by memo',
        pd.Series(memo[(F.y.values == 'Benign') & flag]).value_counts().to_dict())
    rules = AL.load_allowlist(a.allow or 'configs/allowlist_lab.json')
    hours = AL.benign_hours(F)
    G, S = AL.grid(F, rules, hours)
    G, chosen = AL.choose(G, S)
    tag = f'LAB {a.run} last 30%'
    report(F, G, S, chosen, hours, tag)
    false_alert_cases(F, rules, 10, 3, 1, False, tag + ' current rule', memo)
    os.makedirs(OUT, exist_ok=True); G.to_csv(os.path.join(OUT, f'grid_lab_{a.run}_tail30.csv'), index=False)
    if chosen is None: return
    false_alert_cases(F, rules, chosen.N, chosen.M, chosen.k, chosen.allow, tag + ' chosen', memo)
    allow_path = a.allow or 'configs/allowlist_lab.json'
    cfg = dict(chosen_on=f'lab recording {a.run}: false alerts on benign last 30%, recall on {a.recall_on} attack flows', model=a.model,
               group_by='source + behavior', group_minutes=int(chosen.N), group_min_flows=int(chosen.M),
               streak_k=int(chosen.k),
               allowlist=json.load(open(allow_path, encoding='utf-8'))['rules'] if chosen.allow else [],
               false_alerts=int(chosen.false_alerts), false_per_day=round(float(chosen.false_per_day), 2),
               benign_hours=round(hours, 2), sessions_caught=f'{chosen.caught}/{chosen.sessions}',
               delay_max_s=float(chosen.delay_max))
    json.dump(cfg, open(os.path.join(a.out, 'alert_config.json'), 'w'), indent=1, ensure_ascii=False)
    log('[SAVED]', os.path.join(a.out, 'alert_config.json'), cfg)


ap = argparse.ArgumentParser()
sub = ap.add_subparsers(dest='mode', required=True)
m = sub.add_parser('medsec'); m.add_argument('csv')
l = sub.add_parser('lab'); l.add_argument('--flows', required=True); l.add_argument('--timelog', required=True)
l.add_argument('--run', default='A'); l.add_argument('--tz', default='Asia/Seoul'); l.add_argument('--margin', type=int, default=2)
l.add_argument('--model', default='detectors_k7.pkl')
l.add_argument('--recall-on', choices=['tail', 'all'], default='tail',
               help='attack flows used for the recall check: last 30%% only (tail) or every attack flow of the run (all)')
l.add_argument('--clock-offset', type=float, default=None,
               help='seconds to add to the time log so it lines up with the pcap clock (only if the clock check says so)')
for p in (m, l):
    p.add_argument('--out', default='outputs'); p.add_argument('--allow', default=None)
a = ap.parse_args()
medsec(a) if a.mode == 'medsec' else lab(a)
