#!/usr/bin/env python3
"""공격 시각 기록(timelog.csv)을 녹화 시계 기준으로 다시 만든다.

왜: timelog.csv의 시각은 공격자 VM의 시계로 적힌다. PC에 따라 VM 시계가 녹화(pcap) 시계보다 빠르게
가서(12/3 도훈 PC: 약 8%) 단계가 뒤로 갈수록 어긋나고, --clock-offset 하나로는 맞출 수 없다.
어떻게: 공격 트래픽은 주소로 구분된다(공격자 VM이 한쪽 끝이거나, 시각 기록 줄의 두 끝과 같은 flow).
        attack.sh는 단계 사이에 약 1분을 쉬므로 이 flow들은 단계 수만큼의 묶음으로 나뉜다.
        묶음 i의 처음~끝을 i번째 줄의 시작~끝으로 적는다. 줄의 나머지 칸은 그대로 둔다.
        (단계의 시작을 공격자가 카메라에 접속한 순간으로 잡으므로, 확산·유출 때의 공격자 로그인 세션이
         src/lab.py에서 그 단계의 라벨을 받는다. attack.sh가 적는 구간과 같은 뜻이다.)
쓰는 법:
  python3 deploy/scenario/timelog_from_flows.py <flows all.csv> <timelog.csv> [결과 파일]
  결과 파일을 안 주면 timelog.csv 옆에 timelog_pcap.csv로 쓴다. 이 파일은 --clock-offset 없이 쓴다.
맞지 않으면(묶음 수가 단계 수와 다름, 묶음에 그 단계의 flow가 없음, 간격이 시각 기록과 너무 다름)
파일을 쓰지 않고 멈춘다.
"""
import csv, math, os, sys

ATTACKER = '203.0.113.7'
NORMAL = ('정상', 'benign', 'normal')


def stop(msg):
    sys.exit('오류: ' + msg)


def read_timelog(path):
    with open(path, encoding='utf-8-sig', newline='') as f:
        rows = [r for r in csv.reader(f) if r and any(c.strip() for c in r)]
    head = []
    if rows and rows[0][1].strip() in ('시작', 'start'):
        head, rows = [rows[0]], rows[1:]
    for r in rows:
        if len(r) < 6: stop(f'시각 기록 줄의 칸이 6개보다 적다: {r}')
        if r[3].strip().lower() in NORMAL: stop('정상 줄이 섞인 시각 기록은 다루지 않는다 (공격 줄만 있는 파일을 준다)')
        for ip in (r[4], r[5]):
            if '/' in ip or '*' in ip: stop(f'출발지·목적지가 주소 하나가 아닌 줄은 다루지 않는다: {r}')
    if not rows: stop('시각 기록에 공격 줄이 없다')
    if len(set(r[0].strip() for r in rows)) != 1: stop('녹화 이름이 여러 개다. 녹화 하나의 시각 기록만 준다')
    order = sorted(range(len(rows)), key=lambda i: float(rows[i][1]))
    return head, [rows[i] for i in order]


def read_flows(path, pairs):
    out = []
    with open(path, encoding='utf-8-sig', newline='') as f:
        rd = csv.reader(f)
        names = [c.strip() for c in next(rd)]
        try:
            si, di, ti, ui = (names.index(c) for c in ('Src IP', 'Dst IP', 'Timestamp_us', 'Flow Duration'))
        except ValueError:
            stop('flow 파일에 Src IP, Dst IP, Timestamp_us, Flow Duration 칸이 있어야 한다 (추출기가 만든 all.csv)')
        for r in rd:
            if len(r) <= max(si, di, ti, ui): continue
            s, d = r[si].strip(), r[di].strip()
            if ATTACKER in (s, d) or frozenset((s, d)) in pairs:
                t = int(r[ti]) / 1e6
                out.append((t, t + max(0.0, float(r[ui]) / 1e6), s, d))
    out.sort()
    return out


def main():
    if len(sys.argv) not in (3, 4): sys.exit(__doc__)
    flows_path, tl_path = sys.argv[1], sys.argv[2]
    out_path = sys.argv[3] if len(sys.argv) == 4 else os.path.join(os.path.dirname(os.path.abspath(tl_path)), 'timelog_pcap.csv')
    if os.path.abspath(out_path) == os.path.abspath(tl_path): stop('결과 파일이 원본 시각 기록과 같다')
    for path, what in ((flows_path, 'flow 파일'), (tl_path, '시각 기록')):
        if not os.path.isfile(path):
            stop(f'{what}이 없다: {path}\n      녹화가 끝나야 생기는 파일이다. 녹화 창에 "전부 끝"이 나왔는지 확인한다')
    head, rows = read_timelog(tl_path)
    n = len(rows)
    pairs = set(frozenset((r[4].strip(), r[5].strip())) for r in rows)
    fl = read_flows(flows_path, pairs)
    if len(fl) < n: stop(f'공격 flow가 {len(fl)}개뿐이다 (단계 {n}개). 공격이 녹화되지 않았거나 다른 녹화의 flow 파일이다')

    # idle gaps between consecutive attack flows; the n-1 longest gaps separate the stages
    gaps, far = [], fl[0][1]
    for i in range(1, len(fl)):
        gaps.append((fl[i][0] - far, i)); far = max(far, fl[i][1])
    cut = sorted(sorted(gaps, reverse=True)[:n - 1], key=lambda g: g[1])
    rest = [g for g in gaps if g not in cut]
    if len(cut) < n - 1: stop('공격 flow가 단계 수만큼 나뉘지 않는다')
    small, big = min((g[0] for g in cut), default=0.0), max((g[0] for g in rest), default=0.0)
    if n > 1 and (small < 20 or small < 2 * big):
        stop(f'공격 flow가 단계 {n}개로 뚜렷하게 나뉘지 않는다 (단계 사이로 본 가장 짧은 쉼 {max(small, 0):.1f}초, 단계 안의 가장 긴 쉼 {max(big, 0):.1f}초). 빠진 단계가 있는지 확인한다')
    edges = [0] + [g[1] for g in cut] + [len(fl)]
    groups = [fl[edges[i]:edges[i + 1]] for i in range(n)]

    win = []
    for r, g in zip(rows, groups):
        ends = frozenset((r[4].strip(), r[5].strip()))
        own = sum(1 for f in g if frozenset((f[2], f[3])) == ends)
        if own == 0: stop(f'{r[3]} 단계의 묶음에 {r[4]} ↔ {r[5]} flow가 없다. 단계가 빠졌거나 순서가 다르다')
        win.append((math.floor(min(f[0] for f in g)), math.ceil(max(f[1] for f in g)), len(g), own))

    v0, p0 = float(rows[0][1]), win[0][0]
    ratios = []
    print(f'{"단계":<6}{"VM 시계":>10}{"녹화 시계":>10}{"길이":>7}{"flow":>6}{"그 단계 두 끝":>10}')
    for r, w in zip(rows, win):
        dv, dp = float(r[1]) - v0, w[0] - p0
        if dv > 0: ratios.append(dp / dv)
        print(f'{r[3]:<6}{dv:>+11.0f}s{dp:>+11.0f}s{w[1] - w[0]:>7.0f}s{w[2]:>6}{w[3]:>10}')
    if ratios:
        lo, hi = min(ratios), max(ratios)
        if lo < 0.5 or hi > 1.3: stop(f'단계 간격이 시각 기록과 너무 다르다 (비율 {lo:.2f}~{hi:.2f}). 다른 녹화의 파일이 섞였는지 확인한다')
        mid = sorted(ratios)[len(ratios) // 2]
        print(f'단계 간격 비율(녹화/VM): {lo:.3f}~{hi:.3f}  →  VM 시계가 약 {abs(1 / mid - 1) * 100:.0f}% {"빠르다" if mid < 1 else "느리다"}'
              if abs(mid - 1) >= 0.01 else f'단계 간격 비율(녹화/VM): {lo:.3f}~{hi:.3f}  →  두 시계의 속도가 같다')

    with open(out_path, 'w', encoding='utf-8', newline='') as f:
        wr = csv.writer(f, lineterminator='\n')
        for r in head: wr.writerow(r)
        for r, w in zip(rows, win): wr.writerow([r[0], str(w[0]), str(w[1])] + r[3:])
    print(f'저장: {out_path}  (--clock-offset 없이 쓴다)')
    with open(out_path, encoding='utf-8') as f: sys.stdout.write(f.read())


if __name__ == '__main__':
    main()
