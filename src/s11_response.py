"""Offline replay of the router's response policy (WBS 8 + 14 + 16) for the final evaluation (stage 11).

Mirrors deploy/response/controller.uc, alert_filter.uc and stage_policy.uc on the integrated branch
(codex/wbs9-response-integration 6d74d09 = wbs16-stage-response 1d3945d), fixed before recording B is read:
  * model verdicts arrive at flow end; the WBS 7 filter qualifies a source after `streak_k` attack verdicts
    in a row (a Benign verdict resets it); grouping only deduplicates notifications, so it is not replayed
  * profile reports (Off-profile) arrive at connection start, one per (source, destination) pair per 10 min
  * kernel login rule: more than `login_connections_per_60s` new TCP connections from one source to one
    login port of one destination within 60 s -> a kernel "Login guess" (no streak needed)
  * apply(): Off-profile from a tier-3 internal source -> quarantine, other Off-profile -> alert;
    protected source (never_block or tier 1) or tier-1 destination -> alert; external source with a
    Lateral movement / Exfiltration verdict -> alert; unregistered tier -> alert; else the stage set of
    the source grows, and an unqualified model verdict or a single observed stage -> alert, two or more
    distinct stages -> block (1800 s, doubled on re-detection up to 7200 s, at most 5 actions per 60 s)
  * expiry releases the hold and resets the source's stage set and streak

Offline approximations (stated in the results): the recording keeps the flows the router would drop once a
source is blocked or quarantined, so such sources keep producing verdicts (re-detections extend the hold);
poll delays (profile 2 s, kernel 10 s) are not added; flows the firewall would drop are still checked.
"""
import numpy as np, pandas as pd

STAGE = {'Recon': 1, 'Login guess': 2, 'Service flood': 2, 'Lateral movement': 3, 'Exfiltration': 4}


def devices(path):
    dev = {}
    for line in open(path, encoding='utf-8').read().splitlines()[1:]:
        p = line.strip().split(',')
        if len(p) == 5: dev[p[1]] = dict(name=p[0], tier=int(p[3]), never=p[4] == 'true')
    return dev


def internal(ip): return ip.startswith('10.0.')


def simulate(F, beh, off, cfg, dev, profile_quiet=600):
    """F: frame with src, dst, dport, proto, sec (flow start), end (flow end, s), y, sess. beh: model label per
    flow ('Benign' if none). off: profile mask (FTP data already excluded). Returns the list of actions."""
    rc = cfg['response']
    src, dst, dport, proto = F.src.values, F.dst.values, F.dport.values, F.proto.values
    t0, t1, y = F.sec.values.astype(float), F.end.values.astype(float), F.y.values
    ev = []                                                    # (time, order, kind, flow index)
    for i in range(len(F)):
        ev.append((t1[i], 2, 'model', i))
    last = {}
    for i in np.argsort(t0, kind='stable'):
        if not off[i]: continue
        pair = (src[i], dst[i])
        if pair in last and t0[i] - last[pair] < profile_quiet: continue
        last[pair] = t0[i]; ev.append((t0[i], 0, 'profile', i))
    win, fired = {}, {}
    for i in np.argsort(t0, kind='stable'):                     # kernel login rule
        if int(proto[i]) != 6 or int(dport[i]) not in rc['login_ports']: continue
        k = (src[i], dst[i], int(dport[i])); w = [t for t in win.get(k, []) if t0[i] - t < 60] + [t0[i]]; win[k] = w
        if len(w) > rc['login_connections_per_60s'] and len(w) > fired.get(k, 0):
            fired[k] = len(w); ev.append((t0[i], 1, 'kernel', i))
        elif len(w) <= rc['login_connections_per_60s']: fired[k] = 0
    ev.sort(key=lambda e: (e[0], e[1], e[3]))

    def protected(ip): d = dev.get(ip); return bool(d and (d['never'] or d['tier'] == 1))

    def related(s, d):
        a = dev.get(s); return a if internal(s) and a and a['tier'] > 0 else dev.get(d)

    streak, stages, held, acts, times = {}, {}, {}, [], []
    for t, _, kind, i in ev:
        for hid in [h for h, v in held.items() if t >= v['expires']]:
            ip = held[hid]['ip']; del held[hid]; stages.pop(ip, None); streak.pop(ip, None)
        s, dd = src[i], dst[i]
        if kind == 'model':
            lab = beh[i]
            if lab == 'Benign': streak[s] = 0; continue
            streak[s] = min(streak.get(s, 0) + 1, cfg['streak_k']); qualified = streak[s] >= cfg['streak_k']
        else:
            lab = 'Off-profile' if kind == 'profile' else 'Login guess'; qualified = True
        sd, dd_ = dev.get(s), dev.get(dd); asset = related(s, dd); tier = asset['tier'] if asset else 0
        target = None
        if lab == 'Off-profile':
            if internal(s) and sd and sd['tier'] == 3 and not protected(s): target = 'quarantine'
            else: continue
        else:
            if protected(s) or (dd_ and dd_['tier'] == 1): continue
            if not internal(s) and lab in ('Lateral movement', 'Exfiltration'): continue
            if tier < 1 or tier > 3: continue
            st = stages.setdefault(s, set()); st.add(STAGE[lab])
            if kind == 'model' and not qualified: continue
            if len(st) < 2: continue
            target = 'blocklist'
        times = [x for x in times if t - x < 60]
        if len(times) >= rc['actions_per_60s']: continue
        hid = (target, s); old = held.get(hid)
        dur = min(rc['max_block_seconds'], old['dur'] * rc['repeat_multiplier']) if old else rc['block_seconds']
        held[hid] = dict(ip=s, dur=dur, expires=t + dur); times.append(t)
        acts.append(dict(time=t, action='quarantine' if target == 'quarantine' else 'block', ip=s, dst=dd,
                         dport=int(dport[i]), evidence=kind, label=lab, flow_y=y[i], sess=F.sess.values[i],
                         seconds=dur, renewed=bool(old)))
    return acts


def score(F, acts, hours):
    """Wrong actions (triggered by a benign flow) and, per attack session, whether and how fast the
    session's own source (its internal source if it has one) was held."""
    A = pd.DataFrame(acts, columns=['time', 'action', 'ip', 'dst', 'dport', 'evidence', 'label', 'flow_y', 'sess',
                                    'seconds', 'renewed'])
    wrong = A[A.flow_y == 'Benign']
    rows = []
    for s, g in F[F.y != 'Benign'].groupby('sess'):
        ins = [x for x in g.src if internal(x)]
        ip = ins[0] if ins else g.src.mode()[0]
        st, en = float(g.sec.min()), float(g.end.max())
        h = A[(A.ip == ip) & (A.time <= en + 60) & (A.time + A.seconds >= st)]
        first = h.time.min() if len(h) else np.nan
        rows.append(dict(sess=s, label=g.y.iloc[0], source=ip, held=bool(len(h)),
                         action=h.action.iloc[0] if len(h) else '', evidence=h.evidence.iloc[0] if len(h) else '',
                         delay_s=max(0.0, first - st) if len(h) else np.nan))
    S = pd.DataFrame(rows)
    r = dict(actions=len(A), wrong_actions=len(wrong), wrong_sources=sorted(set(wrong.ip)),
             wrong_per_day=len(wrong) / max(hours, 1e-9) * 24, wrong_hold_s=float(wrong.seconds.sum()),
             sessions=len(S), held=int(S.held.sum()) if len(S) else 0,
             delay_med=float(S.delay_s.median()) if len(S) else np.nan,
             delay_max=float(S.delay_s.max()) if len(S) else np.nan)
    return r, S, A
