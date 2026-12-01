"""Lab recordings (WBS 6) -> flow table in the same shape as MedSec-25 (used by WBS 7 and 10).

Input
  flows dir : flow CSVs of one recording, one per zone pcap, named after the zone:
              admin*.csv, wan*.csv, cctv*.csv, clinic*.csv, monitor*.csv. Either the WBS 3 extractor's
              output (deploy/extractor, Timestamp_us in UTC microseconds; preferred, it is what the
              router runs) or Java CICFlowMeter's (e.g. cctv.pcap_Flow.csv, local-time Timestamp, --tz)
  time log  : CSV with the columns 녹화, 시작, 끝, 단계, 출발지, 목적지, 메모
              (start / end in epoch seconds on the host clock; 출발지 / 목적지 may be an IP, a CIDR or *)

Input: flow CSVs from the WBS 3 extractor. Use run_X/clean/all.pcap from deploy/lab/lab_clean_pcap.sh
(every packet once, both directions, as the router detector sees it) -> all.csv. Per-zone CSVs from the raw
pcaps still load (each flow kept from the zone it started in) but their router-sent frames are doubled.
Steps (same as MedSec-25 where it applies)
  1. a flow between two zones is in both pcaps: keep it only from the pcap of the zone it started in
  2. drop Protocol 0; parse the CICFlowMeter timestamp (local time of the converting PC, --tz)
  3. source time windows over the whole recording (w10_flows, w60_flows, w60_dports, w60_dsts)
  4. labels from the time log: an attack stage when the flow starts inside the stage's time span
     (+/- margin seconds) and its two ends match the row's 출발지 / 목적지 (either direction);
     every flow to or from the attacker VM is an attack even when no row covers its two ends (e.g. the
     attacker's own login session to the camera during lateral movement): it takes the stage that started
     last before it, and attacker flows before the first attack row (setup checks) are dropped;
     everything else is Benign with a memo (the matching normal row's 메모, or the source's role).
     Before labelling, a clock check: each attack row should have attacker traffic within seconds of its
     start. If not, the time log (VM clocks) and the pcap (host clock) disagree and the run stops
     (pass --clock-offset to shift the time log once the difference is understood).
  5. chronological split inside each (label, memo): first 70% and last 30% (rank column)
"""
import glob, ipaddress, os

import numpy as np
import pandas as pd

from common import _windows, LIGHT0, WIN, log

ZONES = {'monitor': '10.0.10.0/24', 'clinic': '10.0.20.0/24', 'cctv': '10.0.30.0/24', 'admin': '10.0.40.0/24',
         'wan': None}                                     # wan = anything outside 10.0.0.0/16
INSIDE = ipaddress.ip_network('10.0.0.0/16')
SERVER = '10.0.20.10'
ATTACKER = '203.0.113.7'                               # the kit's attacker VM: all of its traffic is attack
ROLE_MEMO = {'203.0.113.50': '정상-원장원격', '203.0.113.80': '정상-업체점검', '10.0.40.10': '정상-관리자'}
# background traffic the WBS 4 kit runs by itself (not in the time log): memo by service, before the log's rows
SERVICE_MEMO = [('10.0.40.10', '10.0.30.21', 80, '정상-영상'),      # admin PC pulls the camera video file every 5 s
                ('10.0.40.10', '10.0.10.33', 1883, '정상-MQTT')]    # admin PC subscribes to the monitor's signal
STAGES = [('정찰', 'Reconnaissance'), ('recon', 'Reconnaissance'), ('대입', 'PW guess'), ('guess', 'PW guess'),
          ('확산', 'Lateral movement'), ('lateral', 'Lateral movement'), ('유출', 'Exfiltration'),
          ('exfil', 'Exfiltration'), ('정상', 'Benign'), ('benign', 'Benign')]
COLS = ['녹화', '시작', '끝', '단계', '출발지', '목적지', '메모']


def _zone_of(ip):
    a = ipaddress.ip_address(ip)
    if a not in INSIDE: return 'wan'
    for z, net in ZONES.items():
        if net and a in ipaddress.ip_network(net): return z
    return 'wan'


def _match(ips, spec):
    """Boolean array: which of the IP strings fall in spec (IP, CIDR, list separated by ; or *)."""
    spec = str(spec).strip()
    if spec in ('', '*', 'nan'): return np.ones(len(ips), bool)
    nets = [ipaddress.ip_network(s.strip(), strict=False) for s in spec.replace(',', ';').split(';') if s.strip()]
    u = pd.unique(ips); ok = {s for s in u if any(ipaddress.ip_address(s) in n for n in nets)}
    return np.isin(ips, list(ok))


def _stage(name):
    n = str(name).lower()
    for k, v in STAGES:
        if k in n: return v
    raise ValueError(f'unknown 단계 in time log: {name!r} (expected 정찰/대입/확산/유출/정상)')


def load_lab(flows_dir, timelog, run, tz='Asia/Seoul', margin=2, clock_offset=None, verbose=True):
    say = log if verbose else (lambda *a: None)
    parts = []
    for f in sorted(glob.glob(os.path.join(flows_dir, '*.csv'))):
        zone = os.path.basename(f).split('.')[0].split('_')[0].lower()
        if zone != 'all' and zone not in ZONES: say(f'[LAB] skip {f}: zone name not in {list(ZONES)} or all'); continue
        d = pd.read_csv(f, low_memory=False); d.columns = [c.strip() for c in d.columns]
        d['zone_file'] = zone; parts.append(d)
        say(f'[LAB] {os.path.basename(f)}: {len(d)} flows')
    if not parts: raise SystemExit(f'no zone CSVs in {flows_dir}')
    d = pd.concat(parts, ignore_index=True)
    if (d.zone_file == 'all').any():                      # lab_clean_pcap.sh all.pcap: every packet once, both directions
        d = d[d.zone_file == 'all'].reset_index(drop=True); say('[LAB] using all.csv (merged clean pcap); zone CSVs ignored')
    tcol = 'Timestamp_us' if 'Timestamp_us' in d.columns else 'Timestamp'
    need = ['Src IP', 'Dst IP', 'Dst Port', 'Protocol', tcol] + LIGHT0
    miss = [c for c in need if c not in d.columns]
    if miss: raise SystemExit(f'missing CICFlowMeter columns {miss} (expected the 84-column CICFlowMeter-V4 CSV)')

    # 1) keep each flow from the pcap of the zone it started in
    zmap = {s: _zone_of(s) for s in pd.unique(d['Src IP'].astype(str))}
    keep = (d['Src IP'].astype(str).map(zmap).values == d.zone_file.values) | (d.zone_file.values == 'all')
    say(f'[LAB] flows in more than one zone pcap removed: {int((~keep).sum())} (kept {int(keep.sum())})')
    d = d[keep].reset_index(drop=True)

    # 2) Protocol 0, timestamps
    p0 = d.Protocol.eq(0); d = d[~p0].reset_index(drop=True); say('[LAB] drop protocol0', int(p0.sum()))
    if tcol == 'Timestamp_us':                            # extractor: epoch microseconds, already UTC
        ts = pd.to_datetime(pd.to_numeric(d[tcol], errors='coerce'), unit='us', utc=True)
    else:
        ts = pd.to_datetime(d['Timestamp'], format='%d/%m/%Y %I:%M:%S %p', errors='coerce')
        if ts.isna().mean() > 0.5:
            ts = pd.to_datetime(d['Timestamp'], errors='coerce', dayfirst=True)
    bad = ts.isna(); d = d[~bad].reset_index(drop=True); ts = ts[~bad].reset_index(drop=True)
    say(f'[LAB] time column {tcol}; unparsed timestamps dropped', int(bad.sum()))
    d['ts'] = ts if tcol == 'Timestamp_us' else ts.dt.tz_localize(tz, ambiguous='NaT', nonexistent='NaT')
    d['sec'] = ((d.ts - pd.Timestamp('1970-01-01', tz='UTC')) // pd.Timedelta('1s')).astype('int64')
    d['cap'] = f'lab-{run}'
    say('[LAB] time range', d.ts.min(), '->', d.ts.max(), f'({(d.sec.max() - d.sec.min()) / 3600:.2f} h)')

    # 3) source windows over the whole recording
    capv, srcv, secv = d.cap.astype(str).values, d['Src IP'].astype(str).values, d.sec.values
    o = np.lexsort((secv, srcv, capv))
    args = (o, capv[o].tolist(), srcv[o].tolist(), secv[o].tolist(),
            d['Dst Port'].values[o].tolist(), d['Dst IP'].astype(str).values[o].tolist())
    w60f, w60p, w60i = _windows(*args, 60); w10f, _, _ = _windows(*args, 10)
    d['w10_flows'], d['w60_flows'], d['w60_dports'], d['w60_dsts'] = w10f, w60f, w60p, w60i

    # 4) labels from the time log
    L = pd.read_csv(timelog, header=None, names=COLS, dtype=str, comment='#')
    if str(L.iloc[0, 1]).strip() in ('시작', 'start'): L = L.iloc[1:]
    L = L[L['녹화'].str.strip().str.upper().str.endswith(str(run).upper())].reset_index(drop=True)
    L['stage'] = L['단계'].map(_stage); L['t0'] = L['시작'].astype(float); L['t1'] = L['끝'].astype(float)
    say(f'[LAB] time log rows for run {run}: {len(L)}', L.stage.value_counts().to_dict())
    S, T, sec = d['Src IP'].astype(str).values, d['Dst IP'].astype(str).values, d.sec.values
    hit_att = (S == ATTACKER) | (T == ATTACKER)
    if clock_offset is not None:
        L['t0'] += clock_offset; L['t1'] += clock_offset
        say(f'[LAB] time log shifted by {clock_offset:+.0f} s (--clock-offset)')
    # clock check uses only rows the attacker VM is an endpoint of (정찰/대입/유출); 확산 is camera->server
    A = L[(L.stage != 'Benign') & (L['출발지'].astype(str).str.strip().eq(ATTACKER) | L['목적지'].astype(str).str.strip().eq(ATTACKER))]
    if clock_offset is None and len(A) and hit_att.any():
        fa = np.sort(sec[hit_att])
        near = [int(np.abs(fa - t).min()) for t in A.t0.values]
        say(f'[LAB] clock check: nearest attacker flow to each attack row start {near} s (should be a few seconds)')
        if np.median(near) > 30:
            gap = int(np.median(fa) - np.median((A.t0.values + A.t1.values) / 2))
            raise SystemExit(
                f'[LAB] the time log and the pcap clocks disagree: attacker traffic is about {gap:+d} s ({gap / 3600:+.2f} h) '
                f'away from the attack rows. About -9 h: the pcap was recorded without TZ=UTC (lab_up.sh before 12/1), '
                f'rerun with --clock-offset -32400. Other hours: the VMs were not started together with the router for '
                f'this recording (their clocks stop while the PC sleeps); check, then rerun with --clock-offset <seconds '
                f'to add to the time log>.')
    else:
        say('[LAB] WARNING clock check skipped: no attack rows or no attacker flows')
    ys = np.array(['Benign'] * len(d), dtype=object); sess = np.array([''] * len(d), dtype=object)
    att = np.array(['none'] * len(d), dtype=object); memo = np.array([''] * len(d), dtype=object)
    normal_hit = np.zeros(len(d), bool)
    dp = d['Dst Port'].values
    for a, b, port, note in SERVICE_MEMO:
        memo[(S == a) & (T == b) & (dp == port)] = note
    for i, r in L.iterrows():
        inwin = (sec >= r.t0 - margin) & (sec <= r.t1 + margin)
        ends = (_match(S, r['출발지']) & _match(T, r['목적지'])) | (_match(S, r['목적지']) & _match(T, r['출발지']))
        m = inwin & ends
        if r.stage == 'Benign':
            memo[m & (memo == '')] = str(r['메모']).strip(); normal_hit |= m; continue
        lab = r.stage
        if lab == 'PW guess': lab = 'Server SSH guess' if (m & ((S == SERVER) | (T == SERVER))).any() else 'Device PW guess'
        newm = m & (ys == 'Benign')
        ys[newm] = lab; sess[newm] = f'{run}|{i}|{lab}'; att[newm] = str(r['출발지']).strip()
        say(f'[LAB] row {i} {r["단계"]} -> {lab}: {int(newm.sum())} flows')
    # attacker traffic no row covers: the stage that started last before the flow; before the first row: drop
    drop = np.zeros(len(d), bool)
    loose = (ys == 'Benign') & hit_att
    if loose.any():
        A = L[L.stage != 'Benign'].sort_values('t0', kind='stable')
        got = {}
        for i, r in A.iterrows():
            m = loose & (sec >= r.t0 - margin)              # later rows overwrite earlier ones
            lab = np.where((S == SERVER) | (T == SERVER), 'Server SSH guess', 'Device PW guess') if r.stage == 'PW guess' \
                else np.full(len(d), r.stage, dtype=object)
            ys[m] = lab[m]; sess[m] = f'{run}|{i}|{r.stage}'; att[m] = ATTACKER
        drop = loose & (ys == 'Benign')
        got = pd.Series(ys[loose & ~drop]).value_counts().to_dict()
        say(f'[LAB] attacker flows outside every row\'s ends: {int(loose.sum())} -> by time {got}; '
            f'dropped {int(drop.sum())} before the first attack row')
    both = (ys != 'Benign') & normal_hit
    if both.any(): say(f'[LAB] WARNING {int(both.sum())} flows match an attack row and a normal row (labelled attack)')
    rest = (ys == 'Benign') & (memo == '')
    role = pd.Series(S).map(ROLE_MEMO).fillna(pd.Series(T).map(ROLE_MEMO)).fillna('정상-평소').values
    memo[rest] = role[rest]
    d['y'] = ys; d['ys'] = ys; d['sess'] = sess; d['att'] = att; d['memo'] = memo
    d = d[~drop].reset_index(drop=True)
    say('[LAB] labels', pd.Series(ys[~drop]).value_counts().to_dict())
    say('[LAB] benign memo', pd.Series(memo[(ys == 'Benign') & ~drop]).value_counts().to_dict())

    # 5) chronological 70/30 inside each (label, memo)
    d = d.sort_values(['ys', 'memo', 'sec'], kind='stable').reset_index(drop=True)
    g = d.groupby(['ys', 'memo'])
    d['rank'] = (g.cumcount() / g['sec'].transform('size')).values
    return d
