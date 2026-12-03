"""Stage 9 (WBS 2.1 task 14): communication profile, learner side.

Medical IoT devices talk to a fixed set of peers. Learn that set from normal traffic, then flag any flow
whose (initiator, responder, protocol, service port) is not in it. Same idea as MUD (RFC 8520), learned
instead of declared by the vendor. The trees judge a flow by its shape; this layer judges who talks to whom,
a second ground that does not depend on the shape. On the first run A (12/1) the trees pass the camera ->
server SSH flow of the lateral stage as benign and this layer flags it; on run A v2 the trees flag it too.

Key of a flow
  (initiator, responder, protocol, service port). The extractor lists a flow from its first packet; a flow
  cut by the 120 s timeout can start from the responder, so when the destination port is ephemeral
  (>= 32768) and the source port is not, the two ends are swapped back.
  FTP data : a flow with both ports ephemeral (passive mode) or port 20 (active mode) next to an FTP control
             flow (port 21) between the same two addresses (within 300 s) is FTP data. It is neither learned
             nor checked. The kit router (OpenWrt 25.12) has no FTP conntrack helper, so its side
             (deploy/response/profile_setup.uc) lets pass, in a similar way, new connections with both ports
             32768+ between an FTP client that sent commands in the last 5 min and its server. Learning
             FTP data would open "camera -> anywhere, any high port", where an exfiltration would hide.
  external : addresses outside 10.0.0.0/16 become '*' (wildcard, the default) or stay exact ('exact').
             Outside clients change address (the owner's phone), so the profile uses '*'; the exact form is
             printed for comparison only (it flags every new outside address, the attacker's included).

Learning and checking
  Learn on the first L minutes of recording A (all benign: the first attack row starts later; checked).
  Check on the rest of recording A: benign flows outside the profile (false alerts) and attack flows outside
  it, by stage and by attack session. L is chosen with a rule fixed in advance: the shortest L in --learn-min
  whose check part has no benign flow outside the profile.
  --check-*  applies the chosen profile to another recording (e.g. the first run A, 12/1).
  Recording B is never learned on; --check-run B is accepted only with --final (the one final evaluation,
  task 13), never to choose anything.
  --model    adds the trees' verdicts on the same flows (any of the three trees, before the alert stage of
             s08): what the profile adds to the trees in false alerts, attack flows and attack sessions.

Output
  outputs/profile_<run>.json : the chosen profile, grouped the way the router needs it
     inside       [initiator, responder, proto, port]  both ends inside
     from_outside [responder, proto, port]             any outside address may open this inside service
     to_outside   [initiator, proto, port]             this inside host may open this service anywhere outside
  The router side reads it as /opt/nids-response/profile.json: deploy/response/profile_setup.uc (nftables
  sets) and profile.uc (alerts 'Off-profile' into events.jsonl through the response module).

Usage (--flows / --check-flows take a flow CSV, or a folder with all.csv as s08 does)
  python src/s09_profile.py --flows <runA_v2_flows.csv> --timelog results/alerts/runA_v2_timelog_pcap.csv \\
         --run A --model outputs/detectors_k7.pkl | tee results/profile/s09_profile_A.log
  add --check-flows <first run A flows> --check-timelog <its timelog.csv> --check-run A \\
      --check-clock-offset -31969        to try the chosen profile on that recording
  then: cp outputs/profile_A.json configs/profile_lab.json   (what the router side reads)
"""
import argparse, atexit, bisect, collections, ipaddress, json, os, pickle, shutil, tempfile

import numpy as np

from common import log
from lab import load_lab

INSIDE = ipaddress.ip_network('10.0.0.0/16')
PROTO = {6: 'tcp', 17: 'udp', 1: 'icmp'}


def inside(ip):
    return ipaddress.ip_address(ip) in INSIDE


def flows_dir(p):
    """load_lab reads a folder (all.csv or zone CSVs); a single flow CSV is linked into a temporary folder as all.csv."""
    if os.path.isdir(p): return p
    if not os.path.isfile(p): raise SystemExit(f'no such flow file or folder: {p}')
    t = tempfile.mkdtemp(prefix='s09_'); atexit.register(shutil.rmtree, t, True)
    try: os.symlink(os.path.abspath(p), os.path.join(t, 'all.csv'))
    except OSError: shutil.copy(p, os.path.join(t, 'all.csv'))
    return t


def key(r, mode):
    s, d = str(r['Src IP']), str(r['Dst IP'])
    sp, dp, pr = int(r['Src Port']), int(r['Dst Port']), int(r['Protocol'])
    if dp >= 32768 and sp < 32768:                  # listed from the responder side: put the service back
        s, d, dp = d, s, sp
    port = dp if dp < 32768 else 'eph'
    if mode == 'wildcard':
        s = s if inside(s) else '*'
        d = d if inside(d) else '*'
    return (s, d, PROTO.get(pr, str(pr)), port)


def ftp_data(d, slack=300):
    """Boolean mask: FTP data flows (see the module notes)."""
    S, T = d['Src IP'].astype(str).values, d['Dst IP'].astype(str).values
    sp, dp, sec = d['Src Port'].astype(int).values, d['Dst Port'].astype(int).values, d.sec.values
    ctrl = collections.defaultdict(list)
    for s, t, a, b, x in zip(S, T, sp, dp, sec):
        if a == 21 or b == 21: ctrl[frozenset((s, t))].append(int(x))
    for v in ctrl.values(): v.sort()
    out = np.zeros(len(d), bool)
    for i, (s, t, a, b, x) in enumerate(zip(S, T, sp, dp, sec)):
        if not ((a >= 32768 and b >= 32768) or a == 20 or b == 20): continue
        v = ctrl.get(frozenset((s, t)))
        if not v: continue
        j = bisect.bisect_left(v, int(x))
        near = [abs(v[k] - x) for k in (j - 1, j) if 0 <= k < len(v)]
        out[i] = min(near) <= slack
    return out


def tree_flags(fin, d):
    """Any of the three trees flags the flow (verdicts before the alert stage), features as in s08."""
    X = d[fin['features']].to_numpy(dtype='float64'); X[~np.isfinite(X)] = -1
    return np.column_stack([fin['models'][t].predict(X) != 'Benign' for t in fin['models']]).any(axis=1)


def load(flows, timelog, run, margin, offset, fin):
    d = load_lab(flows_dir(flows), timelog, run, margin=margin, clock_offset=offset, verbose=False)
    d['ftp_data'] = ftp_data(d)
    if fin is not None: d['tree'] = tree_flags(fin, d)
    return d


def score(d, prof, mode, t_from):
    """Flows from t_from on (FTP data left out): how many fall outside the profile, and next to the trees."""
    part = d[(d.sec >= t_from) & ~d.ftp_data]
    k = [key(r, mode) for _, r in part.iterrows()]
    out = np.array([x not in prof for x in k], bool)
    ben = part.y.values == 'Benign'
    tree = part.tree.values.astype(bool) if 'tree' in part else None
    b_out = collections.Counter(x for x, o, b in zip(k, out, ben) if o and b)
    r = dict(benign=int(ben.sum()), benign_out=int(sum(b_out.values())), benign_out_keys=b_out.most_common(5),
             ftp_data=int(((d.sec >= t_from) & d.ftp_data).sum()))
    st, se = collections.defaultdict(lambda: [0, 0, 0, 0]), collections.defaultdict(lambda: [False, False])
    for i, (y, s) in enumerate(zip(part.y.values, part.sess.values)):
        if y == 'Benign': continue
        t = bool(tree[i]) if tree is not None else False
        st[y][0] += 1; st[y][1] += int(out[i]); st[y][2] += int(t); st[y][3] += int(out[i] and not t)
        se[s][0] |= bool(out[i]); se[s][1] |= t
    r['stages'] = {s: v[:2] for s, v in st.items()}
    r['sessions'] = (sum(v[0] for v in se.values()), len(se))
    if tree is not None:
        r['trees'] = dict(benign_flagged=int((ben & tree).sum()), benign_flagged_either=int((ben & (tree | out)).sum()),
                          attack_flows=int(sum(v[0] for v in st.values())),
                          attack_flows_trees=int(sum(v[2] for v in st.values())),
                          attack_flows_only_profile=int(sum(v[3] for v in st.values())),
                          sessions_trees=sum(v[1] for v in se.values()),
                          sessions_either=sum(v[0] or v[1] for v in se.values()), sessions=len(se),
                          sessions_only_profile=sorted(str(s) for s, v in se.items() if v[0] and not v[1]))
    return r


def show(tag, r):
    st = ', '.join(f'{s} {o}/{n}' for s, (n, o) in sorted(r['stages'].items()))
    log(f'{tag} benign outside {r["benign_out"]}/{r["benign"]} (+{r["ftp_data"]} FTP data not checked) | '
        f'attack sessions caught {r["sessions"][0]}/{r["sessions"][1]} | {st}')
    for k, n in r['benign_out_keys']: log(f'      benign outside: {n} x {k}')
    t = r.get('trees')
    if t:
        log(f'      next to the trees (flow verdicts before the alert stage): benign flagged by the trees '
            f'{t["benign_flagged"]}, by either {t["benign_flagged_either"]} | attack flows trees '
            f'{t["attack_flows_trees"]}/{t["attack_flows"]}, only the profile {t["attack_flows_only_profile"]} | '
            f'sessions trees {t["sessions_trees"]}/{t["sessions"]}, either {t["sessions_either"]}/{t["sessions"]}'
            + (f', only the profile: {", ".join(t["sessions_only_profile"])}' if t['sessions_only_profile'] else ''))


def summary(r):
    out = dict(benign=r['benign'], benign_out=r['benign_out'], sessions_caught=r['sessions'][0],
               sessions=r['sessions'][1], stages={s: f'{o}/{n}' for s, (n, o) in r['stages'].items()})
    if 'trees' in r: out['next_to_trees'] = r['trees']
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--flows', required=True); ap.add_argument('--timelog', required=True)
    ap.add_argument('--run', default='A'); ap.add_argument('--margin', type=int, default=2)
    ap.add_argument('--clock-offset', type=float, default=None)
    ap.add_argument('--learn-min', default='10,30,60,90')
    ap.add_argument('--check-flows'); ap.add_argument('--check-timelog'); ap.add_argument('--check-run', default='A')
    ap.add_argument('--check-clock-offset', type=float, default=None)
    ap.add_argument('--final', action='store_true', help='only for the one final evaluation on recording B (task 13)')
    ap.add_argument('--model', help='trees to compare with, e.g. outputs/detectors_k7.pkl')
    ap.add_argument('--out', default='outputs')
    a = ap.parse_args()
    if str(a.run).strip().upper() == 'B':
        raise SystemExit('recording B is never learned on: it is used once, for the final evaluation (task 13)')
    if a.check_flows and str(a.check_run).strip().upper() == 'B' and not a.final:
        raise SystemExit('recording B is used once, for the final evaluation (task 13): add --final only for that run')
    if a.check_flows and not a.check_timelog: raise SystemExit('--check-flows needs --check-timelog')
    if a.model and not os.path.isfile(a.model):
        raise SystemExit(f'no model file {a.model}: run src/s05_final_models.py first, or leave out --model')
    fin = pickle.load(open(a.model, 'rb')) if a.model else None

    d = load(a.flows, a.timelog, a.run, a.margin, a.clock_offset, fin)
    t0 = int(d.sec.min()); first_att = int(d.loc[d.y != 'Benign', 'sec'].min())
    log(f'[S09] run {a.run}: {len(d)} flows, {int((d.y != "Benign").sum())} attack, '
        f'first attack flow {(first_att - t0) / 60:.1f} min after the start')
    rows, best = [], None
    for L in [int(x) for x in a.learn_min.split(',')]:
        t_end = t0 + 60 * L
        if t_end > first_att - a.margin:
            log(f'[S09] L={L} min skipped: the learning part would reach the first attack'); continue
        learn = d[(d.sec < t_end) & ~d.ftp_data]
        assert (learn.y == 'Benign').all()
        for mode in ('wildcard', 'exact'):
            prof = {key(r, mode) for _, r in learn.iterrows()}
            r = score(d.drop(columns='tree', errors='ignore'), prof, mode, t_end)
            show(f'[S09] L={L:>3} min {mode:<8} profile {len(prof):>2} keys |', r)
            rows.append(dict(learn_min=L, external=mode, keys=len(prof), benign=r['benign'], benign_out=r['benign_out'],
                             sessions_caught=r['sessions'][0], sessions=r['sessions'][1],
                             stages={s: f'{o}/{n}' for s, (n, o) in r['stages'].items()}))
            if mode == 'wildcard' and best is None and r['benign_out'] == 0:
                best = (L, prof)
    if not rows: raise SystemExit('no learning length fits before the first attack: give shorter --learn-min')
    if best is None:
        L = max(x['learn_min'] for x in rows)
        best = (L, {key(r, 'wildcard') for _, r in d[(d.sec < t0 + 60 * L) & ~d.ftp_data].iterrows()})
        log(f'[S09] no L without benign flows outside the profile: taking the longest, {L} min')
    L, prof = best
    log(f'[S09] chosen: learn {L} min, external wildcard, {len(prof)} keys (rule: shortest L with 0 benign outside)')
    for k in sorted(prof, key=str): log(f'      allow {k}')
    own = score(d, prof, 'wildcard', t0 + 60 * L)
    if fin is not None: show(f'[S09] chosen profile on the rest of run {a.run} |', own)

    check = None
    if a.check_flows:
        c = load(a.check_flows, a.check_timelog, a.check_run, a.margin, a.check_clock_offset, fin)
        check = score(c, prof, 'wildcard', int(c.sec.min()))
        show(f'[S09] check on run {a.check_run} ({os.path.basename(a.check_timelog)}, {len(c)} flows), '
             f'whole recording |', check)
        check = dict(time_log=os.path.basename(a.check_timelog), flows=len(c), run=a.check_run, **summary(check))

    os.makedirs(a.out, exist_ok=True)
    inside_, from_out, to_out = [], [], []
    for s, t, p, port in sorted(prof, key=str):
        if s != '*' and t != '*': inside_.append([s, t, p, port])
        elif s == '*' and t != '*': from_out.append([t, p, port])
        elif s != '*' and t == '*': to_out.append([s, p, port])
    out = dict(learned_on=f'run {a.run}, time log {os.path.basename(a.timelog)}', learn_min=L, external='wildcard',
               keys=len(prof), inside=inside_, from_outside=from_out, to_outside=to_out,
               router_note='checked on new connections only; the kit router has no FTP conntrack helper, so '
                           'deploy/response/profile_setup.uc lets FTP data pass by a rule like this file\'s '
                           '(both ports 32768+, after FTP commands between the same two addresses)',
               rest_of_run=summary(own), grid=rows, check=check)
    path = os.path.join(a.out, f'profile_{a.run}.json')
    json.dump(out, open(path, 'w'), ensure_ascii=False, indent=1)
    log(f'[S09] wrote {path}')


if __name__ == '__main__':
    main()
