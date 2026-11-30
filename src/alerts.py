"""Alert stage (WBS 7): turns per-flow verdicts into operator alerts.

The three detector trees give every flow a verdict (Benign or a behavior name). A clinic without a
security person cannot read one message per flow, so flagged flows go through three filters, in order:

  1. allowlist (on/off): flagged flows of a known internal service, written down by device role
     (configs/allowlist_*.json), do not count. A narrow list only: anything listed is never alerted.
  2. streak k: a flagged flow counts only if it is at least the k-th flagged flow in a row from its
     source; a benign verdict from the same source resets the streak. k = 1 means off.
  3. group N, M: one alert when a source has >= M counted flows of one behavior within N minutes, then
     N minutes quiet for that source and behavior. A new behavior from the same source alerts at once, so
     a false alert's quiet period cannot hide, say, exfiltration from the same camera.
     count_alerts() in common.py is the per-source version with N = 10, M = 3, k = 1, no allowlist.

Nothing here changes the model or the data split, and every step only looks at earlier flows, as on
the router. The flow table F needs the columns
  cap (capture or recording), src, dst, dport, proto, sec (int seconds), flag (bool), beh (behavior name),
  y (true label), sess (attack session id, '' for benign flows).
"""
import ipaddress, json
from collections import deque

import numpy as np
import pandas as pd

# ---------------------------------------------------------------- 1. allowlist

def _nets(v):
    if v in (None, '*'): return None
    return [ipaddress.ip_network(x, strict=False) for x in (v if isinstance(v, list) else [v])]


def load_allowlist(path):
    rules = json.load(open(path, encoding='utf-8'))['rules']
    out = []
    for r in rules:
        out.append(dict(src=_nets(r.get('src')), dst=_nets(r.get('dst')),
                        dport=None if r.get('dport') in (None, '*') else set(np.atleast_1d(r['dport']).tolist()),
                        proto=None if r.get('proto') in (None, '*') else set(np.atleast_1d(r['proto']).tolist()),
                        note=r.get('note', '')))
    return out


def allow_mask(F, rules):
    """True for flows that match any allowlist rule (direction as written: src -> dst:dport)."""
    m = np.zeros(len(F), bool)
    if not rules: return m
    ips = pd.unique(pd.concat([F.src, F.dst]).astype(str))
    addr = {s: ipaddress.ip_address(s) for s in ips}
    for r in rules:
        hit = np.ones(len(F), bool)
        for col, nets in (('src', r['src']), ('dst', r['dst'])):
            if nets is None: continue
            ok = {s for s, a in addr.items() if a.version == nets[0].version and any(a in n for n in nets)}
            hit &= F[col].astype(str).isin(ok).values
        if r['dport'] is not None: hit &= F.dport.isin(r['dport']).values
        if r['proto'] is not None: hit &= F.proto.isin(r['proto']).values
        m |= hit
    return m

# ---------------------------------------------------------------- 2. streak

def streak(F, flag):
    """Position of each flow in its source's current run of flagged flows (0 when not flagged)."""
    o = np.lexsort((np.arange(len(F)), F.sec.values, F.src.astype(str).values, F.cap.astype(str).values))
    g = F.cap.astype(str).values[o] + '|' + F.src.astype(str).values[o]
    f = flag[o].astype(np.int64)
    s = pd.DataFrame({'g': g, 'f': f})
    run = (s.f == 0).groupby(s.g).cumsum()                   # a benign verdict starts a new run
    pos = s.f.groupby([s.g, run]).cumsum().values
    out = np.zeros(len(F), np.int64); out[o] = pos
    return out

# ---------------------------------------------------------------- 3. group

def group_alerts(F, counted, N, M, by_behavior=True):
    """Alerts as dicts (cap, src, beh, sec, idx). Same loop as common.count_alerts with 600 s -> N min,
    3 -> M; by_behavior=False groups by source only (exactly count_alerts)."""
    W = N * 60; alerts = []
    idx = np.where(counted)[0]
    if len(idx) == 0: return alerts
    t = pd.DataFrame({'cap': F.cap.values[idx].astype(str), 'src': F.src.values[idx].astype(str),
                      'beh': F.beh.values[idx].astype(str) if by_behavior else '', 'sec': F.sec.values[idx],
                      'i': idx}).sort_values(['cap', 'src', 'beh', 'sec', 'i'], kind='stable')
    for (cap, src, beh), g in t.groupby(['cap', 'src', 'beh'], sort=False):
        dq = deque(); last = None
        for x, i in zip(g.sec.values, g.i.values):
            dq.append((x, i))
            while x - dq[0][0] > W: dq.popleft()
            if len(dq) >= M and (last is None or x - last > W):
                alerts.append(dict(cap=cap, src=src, beh=beh, sec=int(x), idx=[j for _, j in dq])); last = x; dq.clear()
    return alerts


def run(F, N, M, k, allow=None, by_behavior=True):
    """All three filters. allow: boolean mask from allow_mask(), or None for off."""
    flag = F.flag.values.copy()
    if allow is not None: flag &= ~allow
    counted = flag & (streak(F, flag) >= k)
    return group_alerts(F, counted, N, M, by_behavior)

# ---------------------------------------------------------------- scoring

def benign_hours(F):
    """Sum over captures of the time covered by benign flows (same as s01_baselines)."""
    b = F[F.y == 'Benign'].groupby('cap').sec.agg(['min', 'max'])
    return float((b['max'] - b['min']).sum() / 3600)


def evaluate(F, alerts, N, hours):
    """False alerts (per day), attack sessions caught, and how late.

    An alert is true when one of the flows that triggered it is an attack flow. A session counts as caught
    at the first true alert that contains one of its flows, or at its first flow that arrives while its
    source is already inside a true alert's quiet period (the operator already has that source)."""
    y, sess, sec = F.y.values, F.sess.values, F.sec.values
    src, cap = F.src.astype(str).values, F.cap.astype(str).values
    true_alerts, false_alerts = [], []
    for a in alerts:
        (true_alerts if (y[a['idx']] != 'Benign').any() else false_alerts).append(a)
    caught = {}
    for a in true_alerts:
        for s in set(sess[a['idx']]) - {''}:
            caught[s] = min(caught.get(s, 10 ** 12), a['sec'])
    by_src = {}
    for a in true_alerts: by_src.setdefault((a['cap'], a['src']), []).append(a['sec'])
    rows = []
    for s in pd.unique(sess[sess != '']):
        m = np.where(sess == s)[0]
        t0 = int(sec[m].min()); hit = caught.get(s, 10 ** 12)
        for i in m:                                              # already-alerted source
            for t in by_src.get((cap[i], src[i]), []):
                if t <= sec[i] <= t + N * 60: hit = min(hit, int(sec[i]))
        ok = hit < 10 ** 12
        rows.append(dict(sess=s, label=y[m[0]], flows=len(m), caught=ok,
                         delay_s=(hit - t0) if ok else np.nan,
                         flows_before=int((sec[m] < hit).sum()) if ok else len(m)))
    S = pd.DataFrame(rows, columns=['sess', 'label', 'flows', 'caught', 'delay_s', 'flows_before'])
    n_s = len(S)
    return dict(false_alerts=len(false_alerts), false_per_day=len(false_alerts) / max(hours, 1e-9) * 24,
                true_alerts=len(true_alerts), sessions=n_s, caught=int(S.caught.sum()) if n_s else 0,
                recall=float(S.caught.mean()) if n_s else np.nan,
                delay_med=float(S.delay_s.median()) if n_s else np.nan,
                delay_max=float(S.delay_s.max()) if n_s else np.nan,
                before_max=int(S.flows_before.max()) if n_s else 0), S, false_alerts


def top_behavior(F, a):
    b = F.beh.values[a['idx']]; b = b[b != 'Benign']
    return pd.Series(b).value_counts().index[0] if len(b) else 'Benign'

# ---------------------------------------------------------------- grid and choice

GRID_N = [1, 5, 10, 30]          # minutes
GRID_M = [1, 2, 3, 5, 10]        # flows
GRID_K = [1, 2, 3, 5]            # flagged flows in a row


def grid(F, allow_rules, hours, log=print):
    allow = allow_mask(F, allow_rules) if allow_rules else None
    if allow is not None:
        log(f'   allowlist matches {int(allow.sum())} flows, of them flagged {int((allow & F.flag.values).sum())}, '
            f'attack flows among the matches {int((allow & (F.y.values != "Benign")).sum())}')
    rows, sess = [], {}
    for use in ([False, True] if allow is not None else [False]):
        for N in GRID_N:
            for M in GRID_M:
                for k in GRID_K:
                    al = run(F, N, M, k, allow if use else None)
                    r, S, _ = evaluate(F, al, N, hours)
                    rows.append(dict(N=N, M=M, k=k, allow=use, **r)); sess[(N, M, k, use)] = S
    return pd.DataFrame(rows), sess


def choose(G, sess, max_extra_delay=60):
    """WBS 7 rule, fixed before looking at recording B:
      reference = no filtering (N=1, M=1, k=1, allowlist off);
      keep configs that catch every session the reference catches, each no more than max_extra_delay
      seconds later than the reference; among them the fewest false alerts, then the smallest
      worst-case delay, then the simplest (fewest filters on, smaller N)."""
    ref = sess[(1, 1, 1, False)].set_index('sess')
    ok = []
    for _, r in G.iterrows():
        S = sess[(r.N, r.M, r.k, r.allow)].set_index('sess')
        need = ref[ref.caught].index
        good = S.loc[need, 'caught'].all() and \
            (S.loc[need, 'delay_s'] <= ref.loc[need, 'delay_s'] + max_extra_delay).all()
        ok.append(bool(good))
    G = G.assign(keeps_recall=ok, filters_on=(G.M > 1).astype(int) + (G.k > 1).astype(int) + G.allow.astype(int))
    C = G[G.keeps_recall].sort_values(['false_alerts', 'delay_max', 'filters_on', 'N', 'M', 'k'])
    return G, (C.iloc[0] if len(C) else None)
