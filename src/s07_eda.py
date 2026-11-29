"""EDA figures for the dataset (run after the data is in data/).

    python3 src/s07_eda.py data/MedSec-25.csv

Writes results/eda/eda1..eda7 as PNG plus a CSV of the plotted numbers for each
figure (the table view of the chart), and prints the key numbers to stdout.

Figures
  1 relabel   : share of benign flows inside each attack capture (why we relabel per flow)
  2 classes   : flows per label after relabel, log axis, colored by the detector tree that learns the label
  3 windows   : the two source time-window features by label (log axis, box = 25-75%, whiskers 5-95%)
  4 timeline  : flows per minute in each capture, train (first 56%) / validation (next 14%) / test (last 30%)
  5 services  : destination service mix per label (row %), benign has no remote-login flow
  6 shape     : two per-flow features by label: share of TCP flows with Flow IAT Min = 0, Flow Duration
  7 corr      : rank correlation |rho| among the 32 candidate features (same sample as stage 4)
"""
import json
import os
import sys

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib import font_manager
import numpy as np
import pandas as pd

sys.path.insert(0, os.path.dirname(__file__))
from common import load, log  # noqa: E402

OUT = 'results/eda'

# ---- look (same palette as the slides; detector colors validated for CVD) ----
SURF, INK, INK2, MUTED, GRID = '#FBFAF7', '#13202F', '#3F4A5A', '#5A6474', '#E4E1D8'
GRAY, ACCENT, NAVY = '#7A8493', '#B8491A', '#2D5DA1'
VALC = '#5AA0D8'    # validation split (light blue; legend + CSV carry the labels)
C_FLOOD, C_GUESS, C_STAGE = '#2563B0', '#0E8A72', '#B8491A'

for path in ['/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc',
             '/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc']:
    if os.path.exists(path):
        font_manager.fontManager.addfont(path)
_names = {f.name for f in font_manager.fontManager.ttflist}
KR_FONT = next((n for n in ['IBM Plex Sans KR', 'Noto Sans CJK KR', 'Malgun Gothic', 'AppleGothic', 'NanumGothic']
                if n in _names), 'DejaVu Sans')   # first Korean font this computer has
plt.rcParams.update({
    'font.family': [KR_FONT, 'DejaVu Sans'],
    'font.size': 11, 'axes.unicode_minus': False,
    'figure.facecolor': SURF, 'axes.facecolor': SURF, 'savefig.facecolor': SURF,
    'axes.edgecolor': GRID, 'axes.labelcolor': INK2, 'xtick.color': MUTED, 'ytick.color': INK2,
    'axes.spines.top': False, 'axes.spines.right': False,
    'axes.grid': False, 'grid.color': GRID, 'grid.linewidth': 0.8, 'grid.linestyle': '-',
})

STAGE_KO = {'Benign': '정상', 'Reconnaissance': '정찰', 'Initial access': '초기 침투',
            'Lateral movement': '내부 확산', 'Exfiltration': '유출'}
LABELS = [('Benign', '정상'), ('Reconnaissance', '정찰'), ('MQTT attack', '초기 침투 · MQTT 서비스 공격'),
          ('Server SSH guess', '초기 침투 · 서버 SSH 대입'), ('Device PW guess', '초기 침투 · 기기 비밀번호 대입'),
          ('Lateral movement', '내부 확산'), ('Exfiltration', '유출')]
# sequential blue ramp (one hue, light -> dark); 0 recedes to the surface
SEQ = matplotlib.colors.LinearSegmentedColormap.from_list(
    'seq_blue', list(zip([0, 0.2, 0.4, 0.6, 0.8, 1.0], [SURF, '#cde2fb', '#86b6ef', '#3987e5', '#1c5cab', '#0d366b'])))


def title(fig, main, sub, sub_y=0.905):
    fig.text(0.012, 0.975, main, ha='left', va='top', fontsize=14, fontweight='bold', color=INK)
    fig.text(0.012, sub_y, sub, ha='left', va='top', fontsize=10.5, color=MUTED)


def save(fig, name, table):
    os.makedirs(OUT, exist_ok=True)
    fig.savefig(f'{OUT}/{name}.png', dpi=200)
    plt.close(fig)
    table.to_csv(f'{OUT}/{name}.csv', index=False)
    log(f'[SAVED] {OUT}/{name}.png')


def fig_relabel(D):
    ct = pd.crosstab(D.d.cap, D.y)
    rows = []
    for c in ['Reconnaissance', 'Initial access', 'Lateral movement', 'Exfiltration']:
        tot, ben = int(ct.loc[c].sum()), int(ct.loc[c, 'Benign'])
        rows.append((f'{STAGE_KO[c]} 녹화', ben, tot, 100 * ben / tot))
    t = pd.DataFrame(rows, columns=['capture', 'benign_flows', 'all_flows', 'benign_pct'])
    log('[EDA1] benign share in attack captures\n' + t.to_string(index=False))

    fig, ax = plt.subplots(figsize=(8, 3.6))
    fig.subplots_adjust(left=0.17, right=0.80, top=0.78, bottom=0.12)
    y = np.arange(len(t))[::-1]
    hi = t.benign_pct.idxmax()
    ax.barh(y, t.benign_pct, height=0.42, color=[ACCENT if i == hi else GRAY for i in t.index])
    for yi, (_, r) in zip(y, t.iterrows()):
        ax.text(r.benign_pct + 1.5, yi, f'{r.benign_pct:.1f}%  ({r.benign_flows:,} / {r.all_flows:,})',
                va='center', fontsize=10.5, color=INK if r.name == hi else INK2,
                fontweight='bold' if r.name == hi else 'normal')
    ax.set_yticks(y, t.capture)
    ax.set_xlim(0, 100)
    ax.xaxis.grid(True)
    ax.set_axisbelow(True)
    ax.set_xticks([0, 25, 50, 75, 100], ['0%', '25%', '50%', '75%', '100%'])
    ax.tick_params(length=0)
    ax.spines['left'].set_visible(False)
    title(fig, '공격 녹화 파일 안의 정상 flow 비율',
          '녹화 파일 하나에 라벨 하나가 붙어 있어, flow마다 통신 주체를 보고 라벨을 다시 붙였다 (MedSec-25, 정리 후 552,291 flow)')
    save(fig, 'eda1_relabel', t)


def fig_classes(D):
    s = pd.Series(D.ys).value_counts()
    spec = [('Benign', '정상', GRAY, '-'), ('Reconnaissance', '정찰', C_STAGE, 'stage'),
            ('MQTT attack', '서비스 폭주 (MQTT)', C_FLOOD, 'flood'),
            ('Server SSH guess', '로그인 대입 · 서버 SSH', C_GUESS, 'guess'),
            ('Device PW guess', '로그인 대입 · 기기 Telnet·FTP', C_STAGE, 'stage'),
            ('Lateral movement', '내부 확산', C_STAGE, 'stage'), ('Exfiltration', '유출', C_STAGE, 'stage')]
    t = pd.DataFrame([(lab, ko, det, int(s.get(lab, 0))) for lab, ko, _, det in spec],
                     columns=['label', 'label_ko', 'detector', 'flows'])
    log('[EDA2] flows per label\n' + t.to_string(index=False))
    log(f'[EDA2] largest/smallest = {t.flows.max():,}/{t.flows.min():,} = {t.flows.max() / t.flows.min():.0f}x')

    fig, ax = plt.subplots(figsize=(8, 4.2))
    fig.subplots_adjust(left=0.30, right=0.90, top=0.80, bottom=0.11)
    y = np.arange(len(t))[::-1]
    ax.barh(y, t.flows, height=0.46, color=[c for _, _, c, _ in spec])
    for yi, v in zip(y, t.flows):
        ax.text(v * 1.12, yi, f'{v:,}', va='center', fontsize=10.5, color=INK2)
    ax.set_xscale('log')
    ax.set_xlim(100, 2e6)
    ax.set_xticks([1e2, 1e3, 1e4, 1e5, 1e6], ['100', '1천', '1만', '10만', '100만'])
    ax.minorticks_off()
    ax.set_yticks(y, t.label_ko)
    ax.xaxis.grid(True)
    ax.set_axisbelow(True)
    ax.tick_params(length=0)
    ax.spines['left'].set_visible(False)
    handles = [plt.Rectangle((0, 0), 1, 1, color=c) for c in (C_FLOOD, C_GUESS, C_STAGE, GRAY)]
    ax.legend(handles, ['폭주 트리', '대입 트리', '단계 트리', '정상'], loc='lower right',
              frameon=False, fontsize=10, ncol=1)
    title(fig, '라벨별 flow 수 (로그 축)',
          f'가장 큰 정찰과 가장 작은 서버 SSH 대입은 {t.flows.max() / t.flows.min():,.0f}배 차이. 색은 그 라벨을 배우는 탐지 트리 (기기 등급과는 무관)')
    save(fig, 'eda2_classes', t)


def fig_windows(D):
    feats = [('w60_dports', '최근 60초에 같은 출발지가 두드린 목적지 포트 수'),
             ('w10_flows', '최근 10초에 같은 출발지가 만든 flow 수')]
    rows = []
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.8))
    fig.subplots_adjust(left=0.20, right=0.93, top=0.74, bottom=0.11, wspace=0.16)
    y = np.arange(len(LABELS))[::-1]
    cols = [GRAY if l == 'Benign' else NAVY for l, _ in LABELS]
    for k, (ax, (f, desc)) in enumerate(zip(axes, feats)):
        data, meds = [], []
        for l, ko in LABELS:
            v = D.d[f].values[D.ys == l].astype(float)
            data.append(v + 1)                         # plotted as v + 1 for the log axis
            q = np.percentile(v, [5, 25, 50, 75, 95])
            meds.append(q[2])
            rows.append((f, l, ko, len(v), *q))
        bp = ax.boxplot(data, positions=y, orientation='horizontal', whis=(5, 95), showfliers=False, widths=0.46,
                        patch_artist=True, medianprops=dict(color=SURF, linewidth=2),
                        whiskerprops=dict(color=MUTED), capprops=dict(color=MUTED))
        for b, c in zip(bp['boxes'], cols):
            b.set_facecolor(c)
            b.set_edgecolor(c)
        ax.set_xscale('log')
        ax.set_xlim(0.8, 1.2e5)
        ax.set_xticks([1, 11, 101, 1001, 10001, 100001], ['0', '10', '100', '1천', '1만', '10만'])
        ax.minorticks_off()
        ax.xaxis.grid(True)
        ax.set_axisbelow(True)
        ax.set_yticks(y, [ko for _, ko in LABELS] if k == 0 else [''] * len(y))
        ax.tick_params(length=0)
        ax.spines['left'].set_visible(False)
        for yi, md in zip(y, meds):
            ax.text(1.02, yi, f'{md:,.0f}', transform=ax.get_yaxis_transform(), va='center', fontsize=9.5, color=INK2)
        ax.text(1.02, len(y) - 0.35, '중앙값', transform=ax.get_yaxis_transform(), va='bottom', fontsize=9, color=MUTED)
        ax.set_title(f'{f}\n{desc}', loc='left', fontsize=10.5, color=INK2, pad=8)
    handles = [plt.Rectangle((0, 0), 1, 1, color=c) for c in (GRAY, NAVY)]
    fig.legend(handles, ['정상', '공격'], loc='upper right', bbox_to_anchor=(0.99, 0.985), frameon=False, fontsize=10, ncol=2)
    title(fig, '출발지 시간창 피처 2개의 라벨별 분포 (로그 축)',
          '상자 = 가운데 50%, 선 = 5~95%. 정찰은 포트 수, MQTT 서비스 공격은 flow 수가 정상과 크게 갈린다. '
          '비밀번호 대입과 내부 확산은 이 두 피처로는 정상과 겹친다')
    t = pd.DataFrame(rows, columns=['feature', 'label', 'label_ko', 'flows', 'p5', 'p25', 'median', 'p75', 'p95'])
    log('[EDA3] window features by label\n' + t.drop(columns='label_ko').to_string(index=False))
    save(fig, 'eda3_windows', t)


def fig_timeline(D):
    d = pd.DataFrame({'cap': D.d.cap.values, 'ts': D.d.ts.values, 'va': D.va, 'te': D.te})
    caps = ['Benign', 'Reconnaissance', 'Initial access', 'Exfiltration', 'Lateral movement']
    fig, axes = plt.subplots(len(caps), 1, figsize=(10, 7.4))
    fig.subplots_adjust(left=0.13, right=0.98, top=0.85, bottom=0.07, hspace=1.05)
    rows = []
    for ax, c in zip(axes, caps):
        g = d[d.cap == c]
        t0 = g.ts.min()
        mins = ((g.ts - t0).dt.total_seconds() // 60).astype(int)
        span = int(mins.max()) + 1
        tr = np.bincount(mins[~(g.te.values | g.va.values)], minlength=span)
        va = np.bincount(mins[g.va.values], minlength=span)
        te = np.bincount(mins[g.te.values], minlength=span)
        x = np.arange(span)
        unit, div = ('시간', 60.0) if span > 180 else ('분', 1.0)
        ax.bar(x / div, tr, width=1 / div, color=NAVY, linewidth=0)
        ax.bar(x / div, va, width=1 / div, bottom=tr, color=VALC, linewidth=0)
        ax.bar(x / div, te, width=1 / div, bottom=tr + va, color=ACCENT, linewidth=0)
        ax.set_xlim(0, span / div)
        ax.set_yticks([])
        ax.spines['left'].set_visible(False)
        ax.tick_params(length=0, labelsize=9.5)
        ax.text(-0.01, 0.5, f'{STAGE_KO[c]} 녹화', transform=ax.transAxes, ha='right', va='center',
                fontsize=10.5, color=INK)
        ax.text(1.0, 1.12, f'{t0:%Y-%m-%d} 시작 · {span / div:,.1f}{unit} · {len(g):,} flow · 분당 최대 {int((tr + va + te).max()):,}',
                transform=ax.transAxes, ha='right', va='bottom', fontsize=9, color=MUTED)
        ax.set_xlabel(f'녹화 시작부터 ({unit})', fontsize=8.5, color=MUTED, labelpad=0)
        rows.append((c, str(t0), span, len(g), int(tr.sum()), int(va.sum()), int(te.sum())))
    handles = [plt.Rectangle((0, 0), 1, 1, color=c) for c in (NAVY, VALC, ACCENT)]
    fig.legend(handles, ['학습 (앞 56%)', '검증 (다음 14%)', '평가 (뒤 30%)'], loc='upper right',
               bbox_to_anchor=(0.98, 0.985), frameon=False, fontsize=10, ncol=3)
    title(fig, '녹화별 분당 flow 수와 시간순 분할',
          '(녹화 × 라벨 × 공격 출발지) 묶음마다 시간순으로 학습 56% · 검증 14% · 평가 30%. 설정은 검증으로 고르고 평가는 한 번만 본다')
    t = pd.DataFrame(rows, columns=['capture', 'start', 'minutes', 'flows', 'train', 'valid', 'test'])
    log('[EDA4] captures\n' + t.to_string(index=False))
    save(fig, 'eda4_timeline', t)


def fig_services(D):
    proto, port = D.d['Protocol'].values, D.d['Dst Port'].values
    groups = ['DNS\n(53)', '웹\n(80·443·8080·8443)', 'MQTT\n(1883·8883)', '원격 로그인\n(21·22·23)', '기타 TCP', '기타 UDP']
    svc = np.select([port == 53, np.isin(port, [80, 443, 8080, 8443]), np.isin(port, [1883, 8883]),
                     np.isin(port, [21, 22, 23]), proto == 6], groups[:5], groups[5])
    tab = pd.crosstab(pd.Series(D.ys, name='label'), pd.Series(svc, name='service'))
    tab = tab.reindex(index=[l for l, _ in LABELS], columns=groups, fill_value=0)
    pct = tab.div(tab.sum(axis=1), axis=0) * 100
    li = groups.index('원격 로그인\n(21·22·23)')
    log('[EDA5] destination service mix (row %)\n' + pct.rename(columns=lambda g: g.replace('\n', ' ')).round(2).to_string())
    log(f'[EDA5] benign remote-login flows = {int(tab.loc["Benign"].iloc[li])} of {int(tab.loc["Benign"].sum()):,}')

    fig, ax = plt.subplots(figsize=(10, 4.9))
    fig.subplots_adjust(left=0.27, right=0.99, top=0.70, bottom=0.03)
    ax.imshow(pct.values, cmap=SEQ, vmin=0, vmax=100, aspect='auto')
    for r in range(pct.shape[0]):
        for c in range(pct.shape[1]):
            v, n = pct.values[r, c], tab.values[r, c]
            txt = '0' if n == 0 else ('<0.1' if v < 0.05 else (f'{v:.1f}' if v < 10 else f'{v:.0f}'))
            ax.text(c, r, txt, ha='center', va='center', fontsize=10,
                    color=SURF if v >= 45 else INK, fontweight='bold' if (r == 0 and c == li) else 'normal')
    ax.add_patch(plt.Rectangle((li - 0.5, -0.5), 1, 1, fill=False, edgecolor=ACCENT, linewidth=2.2))
    ax.set_xticks(range(len(groups)), groups, fontsize=9.5)
    ax.xaxis.tick_top()
    ax.set_yticks(range(len(LABELS)), [f'{ko}  ({int(tab.loc[l].sum()):,})' for l, ko in LABELS], fontsize=10)
    ax.tick_params(length=0)
    for sp in ax.spines.values():
        sp.set_visible(False)
    title(fig, '라벨별 목적지 서비스 구성 (각 줄의 flow 비율, %)',
          f'정상 flow {int(tab.loc["Benign"].sum()):,}개 중 원격 로그인(FTP·SSH·Telnet) flow는 0개 → 정상 원격 접속의 오탐은 실습망에서 따로 잰다. 포트는 목적지 기준')
    out = pct.round(3).reset_index()
    out.columns = ['label'] + [g.replace('\n', ' ') for g in groups]
    save(fig, 'eda5_services', out)


def fig_shape(D):
    tcp = D.d['Protocol'].values == 6
    iat0 = D.d['Flow IAT Min'].values == 0
    dur = D.d['Flow Duration'].values.astype(float)
    rows = []
    for l, ko in LABELS:
        m = D.ys == l
        q = np.percentile(dur[m], [5, 25, 50, 75, 95])
        rows.append((l, ko, int((m & tcp).sum()), 100 * (m & tcp & iat0).sum() / max(1, (m & tcp).sum()), *q))
    t = pd.DataFrame(rows, columns=['label', 'label_ko', 'tcp_flows', 'iat0_pct',
                                    'dur_p5_us', 'dur_p25_us', 'dur_median_us', 'dur_p75_us', 'dur_p95_us'])
    log('[EDA6] per-flow shape by label\n' + t.drop(columns='label_ko').round(1).to_string(index=False))

    fig, (a1, a2) = plt.subplots(1, 2, figsize=(11, 4.6), gridspec_kw=dict(width_ratios=[1, 1.15]))
    fig.subplots_adjust(left=0.20, right=0.92, top=0.74, bottom=0.12, wspace=0.10)
    y = np.arange(len(t))[::-1]
    cols = [GRAY if l == 'Benign' else NAVY for l, _ in LABELS]
    a1.barh(y, t.iat0_pct, height=0.46, color=cols)
    for yi, v in zip(y, t.iat0_pct):
        a1.text(v + 2, yi, f'{v:.1f}%', va='center', fontsize=10, color=INK if v >= 99 else INK2,
                fontweight='bold' if v >= 99 else 'normal')
    a1.set_xlim(0, 118)
    a1.set_xticks([0, 50, 100], ['0%', '50%', '100%'])
    a1.xaxis.grid(True)
    a1.set_axisbelow(True)
    a1.set_yticks(y, t.label_ko)
    a1.tick_params(length=0)
    a1.spines['left'].set_visible(False)
    a1.set_title('Flow IAT Min = 0인 비율 (TCP flow 중)\n같은 마이크로초에 찍힌 패킷 쌍이 있는 flow', loc='left', fontsize=10.5, color=INK2, pad=8)

    data = [dur[D.ys == l] + 1 for l, _ in LABELS]          # plotted as v + 1 (us) for the log axis
    bp = a2.boxplot(data, positions=y, orientation='horizontal', whis=(5, 95), showfliers=False, widths=0.46, patch_artist=True,
                    medianprops=dict(color=SURF, linewidth=2), whiskerprops=dict(color=MUTED), capprops=dict(color=MUTED))
    for b, c in zip(bp['boxes'], cols):
        b.set_facecolor(c)
        b.set_edgecolor(c)
    a2.set_xscale('log')
    a2.set_xlim(0.8, 3e8)
    a2.set_xticks([1, 1e3 + 1, 1e6 + 1, 6e7 + 1], ['0', '1ms', '1초', '1분'])
    a2.minorticks_off()
    a2.xaxis.grid(True)
    a2.set_axisbelow(True)
    a2.set_yticks(y, [''] * len(y))
    a2.tick_params(length=0)
    a2.spines['left'].set_visible(False)

    def fmt(us):
        return f'{us / 1e6:.1f}초' if us >= 1e6 else (f'{us / 1e3:.0f}ms' if us >= 1e4 else (f'{us / 1e3:.1f}ms' if us >= 1e3 else f'{us:.0f}µs'))
    for yi, md in zip(y, t.dur_median_us):
        a2.text(1.015, yi, fmt(md), transform=a2.get_yaxis_transform(), va='center', fontsize=9.5, color=INK2)
    a2.text(1.015, len(y) - 0.35, '중앙값', transform=a2.get_yaxis_transform(), va='bottom', fontsize=9, color=MUTED)
    a2.set_title('Flow Duration (flow 길이, 로그 축)\n상자 = 가운데 50%, 선 = 5~95%', loc='left', fontsize=10.5, color=INK2, pad=8)
    handles = [plt.Rectangle((0, 0), 1, 1, color=c) for c in (GRAY, NAVY)]
    fig.legend(handles, ['정상', '공격'], loc='upper right', bbox_to_anchor=(0.99, 0.985), frameon=False, fontsize=10, ncol=2)
    title(fig, 'flow 하나의 모양: 정상과 공격이 갈리는 원 피처 2개 (CICFlowMeter 정의)',
          '간격 0은 비밀번호 대입 flow에서만 100%이고 정상은 3% 안팎. 정상 flow는 대부분 1.5~5.5초로 길고, 공격 flow는 대부분 짧다')
    save(fig, 'eda6_shape', t)


def fig_corr(D):
    G = D.LIGHT + D.WIN
    final = json.load(open(os.path.join(os.path.dirname(__file__), '..', 'c', 'meta.json')))['features']
    order = final + [f for f in G if f not in final]
    rng = np.random.default_rng(0)
    smp = rng.choice(np.where(D.tr)[0], 100000, replace=False)       # same sample as stage 4
    R = pd.DataFrame(D.prep(G)[smp], columns=G).rank().corr().abs().loc[order, order]
    k = len(final)
    sub = R.values[:k, :k]
    iu = np.triu_indices(k, 1)
    n_hi = int((sub[iu] >= 0.9).sum())
    log(f'[EDA7] within final {k}: max|rho|={sub[iu].max():.3f} pairs>=0.9={n_hi}')

    fig, ax = plt.subplots(figsize=(9.6, 9.4))
    fig.subplots_adjust(left=0.20, right=0.93, top=0.885, bottom=0.17)
    im = ax.imshow(R.values, cmap=SEQ, vmin=0, vmax=1)
    rr, cc = np.where((R.values >= 0.9) & ~np.eye(len(order), dtype=bool))
    ax.scatter(cc, rr, s=7, color=SURF, linewidths=0)
    ax.add_patch(plt.Rectangle((-0.5, -0.5), k, k, fill=False, edgecolor=ACCENT, linewidth=2))
    ax.set_xticks(range(len(order)), order, rotation=90, fontsize=8)
    ax.set_yticks(range(len(order)), order, fontsize=8)
    for lab in ax.get_xticklabels()[:k] + ax.get_yticklabels()[:k]:
        lab.set_fontweight('bold')
        lab.set_color(INK)
    ax.tick_params(length=0)
    for sp in ax.spines.values():
        sp.set_visible(False)
    cax = fig.add_axes([0.945, 0.30, 0.015, 0.45])
    cb = fig.colorbar(im, cax=cax, ticks=[0, 0.5, 0.9, 1.0])
    cb.outline.set_visible(False)
    cb.ax.tick_params(length=0, labelsize=9, colors=INK2)
    title(fig, '후보 피처 32개의 순위 상관 |ρ| (Spearman, 학습 구간 10만 flow)',
          f'주황 테두리·굵은 이름 = 최종 {k}개, 흰 점 = |ρ| ≥ 0.9. '
          + (f'최종 {k}개 안에도 0.9 이상 쌍이 {n_hi}개 있다.' if n_hi else f'최종 {k}개 안에는 0.9 이상 쌍이 없다 (최대 |ρ| {sub[iu].max():.2f}).')
          + ('\n상관이 높은 쌍은 하나를 빼도 검증 성적이 그대로라, 후방 제거(s04)에서 둘 중 하나만 남았다' if not n_hi
             else '\n후방 제거(s04)는 검증 성적을 보고 빼므로, 상관이 높아도 둘 다 필요하면 함께 남긴다'), sub_y=0.947)
    out = R.round(4).reset_index().rename(columns={'index': 'feature'})
    save(fig, 'eda7_corr', out)


if __name__ == '__main__':
    D = load(sys.argv[1] if len(sys.argv) > 1 else 'data/MedSec-25.csv', verbose=False)
    fig_relabel(D)
    fig_classes(D)
    fig_windows(D)
    fig_timeline(D)
    fig_services(D)
    fig_shape(D)
    fig_corr(D)
