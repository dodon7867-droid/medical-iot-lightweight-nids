"""Stage 11 (WBS 13 step 4): the final evaluation on lab recording B, run once.

Everything it uses is fixed before recording B is read: the final trees (outputs/detectors_k7.pkl, stage 10),
the alert settings (configs/alert_config.json, stage 8) and the communication profile (configs/profile_lab.json,
stage 9). Three configurations on the same recording:
  1. trees     : every group of flagged flows alerts (no filter: N = 1 min, M = 1, k = 1, no allowlist)
  2. + filters : the alert settings of configs/alert_config.json
  3. + profile : configuration 2 plus the profile's alerts (a flow whose (initiator, responder, protocol,
                 service port) is not in the profile; one alert per (source, destination) pair per 10 minutes,
                 as profile.uc does on the router). Offline approximation: the router checks only connections
                 its firewall let through, while the recording also holds flows the firewall dropped.
                 The stage accumulation (WBS 16) decides the response (alert, block, quarantine), not what is
                 alerted, so it does not change these counts. Its response levels are replayed by
                 s11_response.py (rules fixed 12/8, configs/response_wbs16.json + configs/devices_lab.csv):
                 benign-triggered blocks/quarantines and how fast each attack session's source was held.
Per configuration: false alerts (and per day), attack sessions caught, delay of the first alert per session.
Flow level: attack flows per stage flagged by the trees and by the profile, benign flows flagged.

Recording B is read only with --final. Without it, run it on recording A to check the code (A's first 70% was
trained on and its last 30% chose the settings, so those numbers say nothing about performance).

Usage: python src/s11_final_eval.py --flows <runA_v2_flows.csv> --timelog results/alerts/runA_v2_timelog_pcap.csv --run A
       python src/s11_final_eval.py --flows <runB_v2_flows.csv> --timelog results/alerts/runB_v2_timelog_pcap.csv --run B --final
"""
import argparse, json, os, pickle

import numpy as np, pandas as pd

import alerts as AL
import s11_response as RP
from common import log
from s09_profile import load, key

BEH = {'MQTT attack': 'Service flood', 'Server SSH guess': 'Login guess', 'Device PW guess': 'Login guess',
       'Reconnaissance': 'Recon', 'Lateral movement': 'Lateral movement', 'Exfiltration': 'Exfiltration'}
QUIET = 600                                               # profile.uc: one alert per pair per 10 minutes

ap = argparse.ArgumentParser()
ap.add_argument('--flows', required=True); ap.add_argument('--timelog', required=True); ap.add_argument('--run', default='A')
ap.add_argument('--margin', type=int, default=2); ap.add_argument('--clock-offset', type=float, default=None)
ap.add_argument('--model', default='outputs/detectors_k7.pkl'); ap.add_argument('--config', default='configs/alert_config.json')
ap.add_argument('--profile', default='configs/profile_lab.json'); ap.add_argument('--allow', default='configs/allowlist_lab.json')
ap.add_argument('--response', default='configs/response_wbs16.json'); ap.add_argument('--devices', default='configs/devices_lab.csv')
ap.add_argument('--final', action='store_true', help='only for the one final evaluation on recording B')
a = ap.parse_args()
isB = str(a.run).strip().upper().endswith('B')
if isB and not a.final:
    raise SystemExit('recording B is used once, for the final evaluation: add --final only for that run')
if not isB:
    log(f'[CODE CHECK] run {a.run} is not the final test: its numbers only check the code')
RES = 'results/final' if isB else 'results/final_codecheck'; os.makedirs(RES, exist_ok=True)

fin = pickle.load(open(a.model, 'rb'))
cfg = json.load(open(a.config, encoding='utf-8'))
P = json.load(open(a.profile, encoding='utf-8'))
prof = {tuple(k) for k in P['inside']} | {('*', d, p, s) for d, p, s in P['from_outside']} \
       | {(s, '*', p, q) for s, p, q in P['to_outside']}
log(f'[FIXED] model {a.model} (lab_K={fin.get("lab_K")}), alert settings N={cfg["group_minutes"]} M={cfg["group_min_flows"]} '
    f'k={cfg["streak_k"]} allowlist={"on" if cfg["allowlist"] else "off"}, profile {len(prof)} keys')

d = load(a.flows, a.timelog, a.run, a.margin, a.clock_offset, None)
X = d[fin['features']].to_numpy(dtype='float64'); X[~np.isfinite(X)] = -1
pr = {t: fin['models'][t].predict(X) for t in fin['models']}
beh = np.array(['Benign'] * len(d), dtype=object)
for t in ['guess', 'flood', 'stage']:                     # same order as stage 8: stage wins
    f = pr[t] != 'Benign'; beh[f] = [BEH.get(v, v) for v in pr[t][f]]
flag = beh != 'Benign'
F = pd.DataFrame({'cap': d.cap.astype(str).values, 'src': d['Src IP'].astype(str).values, 'dst': d['Dst IP'].astype(str).values,
                  'dport': d['Dst Port'].values, 'proto': d['Protocol'].values, 'sec': d.sec.values, 'flag': flag,
                  'beh': beh, 'y': d.y.values, 'sess': d.sess.values})
hours = AL.benign_hours(F)
ys = d.y.values
log(f'[RUN {a.run}] {len(d)} flows, benign hours {hours:.2f}, attack flows', pd.Series(ys[ys != 'Benign']).value_counts().to_dict())

# flow level
off = np.array([(not ftp) and key(r, 'wildcard') not in prof for ftp, (_, r) in zip(d.ftp_data.values, d.iterrows())], bool)
ben = ys == 'Benign'
log(f'[FLOWS] benign flagged by the trees {int((flag & ben).sum())}/{int(ben.sum())}, outside the profile '
    f'{int((off & ben).sum())}/{int(ben.sum())}')
stage_rows = []
for lab in sorted(set(ys[~ben])):
    m = ys == lab
    stage_rows.append(dict(stage=lab, flows=int(m.sum()), trees=int((flag & m).sum()), profile=int((off & m).sum()),
                           either=int(((flag | off) & m).sum())))
log('[FLOWS] attack flows by stage\n' + pd.DataFrame(stage_rows).to_string(index=False))


def profile_alerts():
    out, last = [], {}
    for i in np.argsort(d.sec.values, kind='stable'):
        if not off[i]: continue
        pair = (F.src.values[i], F.dst.values[i]); t = int(F.sec.values[i])
        if pair in last and t - last[pair] < QUIET: continue
        last[pair] = t; out.append(dict(cap=F.cap.values[i], src=pair[0], sec=t, idx=np.array([i])))
    return out


def sessions(S):
    return {r.sess: (bool(r.caught), r.delay_s) for r in S.itertuples()}


rules = AL.load_allowlist(a.allow) if cfg['allowlist'] else None
allow = AL.allow_mask(F, rules) if rules else None
al1 = AL.run(F, 1, 1, 1, None)
al2 = AL.run(F, cfg['group_minutes'], cfg['group_min_flows'], cfg['streak_k'], allow)
alp = profile_alerts()
r1, S1, _ = AL.evaluate(F, al1, 1, hours)
r2, S2, _ = AL.evaluate(F, al2, cfg['group_minutes'], hours)
rp, Sp, _ = AL.evaluate(F, alp, QUIET // 60, hours)
# configuration 3: alerts of 2 and of the profile; a session counts at the earlier of the two
s2, sp = sessions(S2), sessions(Sp)
rows3 = []
for s in s2:
    c2, t2 = s2[s]; cp, tp = sp.get(s, (False, np.nan))
    ts = [x for c, x in ((c2, t2), (cp, tp)) if c]
    rows3.append(dict(sess=s, caught=bool(ts), delay_s=min(ts) if ts else np.nan))
S3 = pd.DataFrame(rows3)
r3 = dict(false_alerts=r2['false_alerts'] + rp['false_alerts'], sessions=len(S3), caught=int(S3.caught.sum()),
          delay_med=float(S3.delay_s.median()), delay_max=float(S3.delay_s.max()))
r3['false_per_day'] = r3['false_alerts'] / max(hours, 1e-9) * 24

table = pd.DataFrame([
    dict(config='1 trees', false_alerts=r1['false_alerts'], false_per_day=round(r1['false_per_day'], 1),
         sessions_caught=f'{r1["caught"]}/{r1["sessions"]}', delay_med_s=r1['delay_med'], delay_max_s=r1['delay_max']),
    dict(config='2 + filters', false_alerts=r2['false_alerts'], false_per_day=round(r2['false_per_day'], 1),
         sessions_caught=f'{r2["caught"]}/{r2["sessions"]}', delay_med_s=r2['delay_med'], delay_max_s=r2['delay_max']),
    dict(config='3 + profile', false_alerts=r3['false_alerts'], false_per_day=round(r3['false_per_day'], 1),
         sessions_caught=f'{r3["caught"]}/{r3["sessions"]}', delay_med_s=r3['delay_med'], delay_max_s=r3['delay_max'])])
log(f'\n==== run {a.run}: three configurations ({hours:.2f} benign hours) ====\n' + table.to_string(index=False))
per = S1[['sess', 'label', 'flows']].copy()
for tag, S in (('trees', S1), ('filters', S2), ('profile_only', Sp), ('profile', S3)):
    m = dict(zip(S.sess, S.caught)); per[tag] = per.sess.map(m).fillna(False)
log('[SESSIONS]\n' + per.to_string(index=False))
table.to_csv(os.path.join(RES, f'three_configs_{a.run}.csv'), index=False)
per.to_csv(os.path.join(RES, f'sessions_{a.run}.csv'), index=False)
pd.DataFrame(stage_rows).to_csv(os.path.join(RES, f'stages_{a.run}.csv'), index=False)

# response levels (WBS 16) for the full system with and without the profile
F['end'] = d.sec.values + d['Flow Duration'].values / 1e6
rcfg = dict(streak_k=cfg['streak_k'], response=json.load(open(a.response, encoding='utf-8')))
dev = RP.devices(a.devices)
rrows = []
for tag, om in (('2 + filters -> WBS16 response', np.zeros(len(F), bool)), ('3 + profile -> WBS16 response', off)):
    acts = RP.simulate(F, beh, om, rcfg, dev)
    rr, RS, RA = RP.score(F, acts, hours)
    rrows.append(dict(config=tag, actions=rr['actions'], wrong_actions=rr['wrong_actions'],
                      wrong_per_day=round(rr['wrong_per_day'], 1), wrong_sources=' '.join(rr['wrong_sources']),
                      sessions_held=f'{rr["held"]}/{rr["sessions"]}', delay_med_s=rr['delay_med'], delay_max_s=rr['delay_max']))
    log(f'[RESPONSE {tag}] sessions\n' + RS.to_string(index=False))
    if len(RA): log(f'[RESPONSE {tag}] actions\n' + RA.to_string(index=False))
    n = 'profile' if tag.startswith('3') else 'filters'
    RS.to_csv(os.path.join(RES, f'response_sessions_{n}_{a.run}.csv'), index=False)
    RA.to_csv(os.path.join(RES, f'response_actions_{n}_{a.run}.csv'), index=False)
R = pd.DataFrame(rrows)
log(f'\n==== run {a.run}: response levels (WBS 16) ====\n' + R.to_string(index=False))
R.to_csv(os.path.join(RES, f'response_{a.run}.csv'), index=False)
log('[SAVED]', RES)
