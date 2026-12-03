#!/usr/bin/env bash
# 녹화 pcap 정리 (6번): 공유기 탐지기가 실제로 보는 패킷만 남겨 한 파일로 합친다.
#   ./lab_clean_pcap.sh ~/nids-lab/pcap/run_A      ->  run_A/clean/all.pcap  (flow 추출은 이 파일 하나로)
# 녹화 pcap(구역 NIC 5개)에는 공유기가 내보낸 프레임이 송신 한 번 + 멀티캐스트 루프백으로 되돌아온 한 번 남는다.
# 공유기 탐지기(3·9번 추출기 --live-multi)는 구역 NIC마다 "들어온" 패킷만 받으므로(PCAP_D_IN) 패킷마다 한 번,
# 그 패킷이 공유기에 들어온 NIC에서 본다. 그래서 구역마다 공유기 NIC가 출발 MAC인 프레임을 지우고(= 들어온 패킷만)
# 다섯 구역을 시각순으로 합친다. 구역 하나만으로 추출하면 flow의 한 방향만 남으니 반드시 all.pcap을 쓴다.
#
# 메모리: 파일을 통째로 올리지 않는다. 레코드를 하나씩 읽어 묶음(기본 256MB) 단위로 정렬해 임시 파일에 쓰고,
# 마지막에 묶음들을 시각순으로 합친다. 수 GB짜리 녹화도 메모리는 묶음 크기 정도만 쓴다.
# 결과는 예전(전부 메모리에 올려 정렬하던) 방식과 바이트 단위로 같다: 같은 시각은 구역 순서, 구역 안에서는 원래 순서.
#   CLEAN_CHUNK_MB=64 ./lab_clean_pcap.sh ...   # 메모리가 아주 작은 환경에서 묶음을 더 작게
set -euo pipefail
dir=${1:?"녹화 폴더를 인자로 준다: ./lab_clean_pcap.sh ~/nids-lab/pcap/run_A"}
command -v python3 >/dev/null || { echo "python3가 필요하다"; exit 1; }
python3 - "$dir" <<'PY'
import glob, heapq, os, shutil, struct, sys, tempfile
d = sys.argv[1]; out = os.path.join(d, 'clean'); os.makedirs(out, exist_ok=True)
MAC = {'admin': '52:54:00:aa:00:01', 'wan': '52:54:00:aa:00:02', 'cctv': '52:54:00:aa:00:03',
       'clinic': '52:54:00:aa:00:04', 'monitor': '52:54:00:aa:00:05'}
MAGIC = {b'\xd4\xc3\xb2\xa1': ('<', False), b'\xa1\xb2\xc3\xd4': ('>', False),
         b'\x4d\x3c\xb2\xa1': ('<', True), b'\xa1\xb2\x3c\x4d': ('>', True)}
CHUNK = max(1, int(os.environ.get('CLEAN_CHUNK_MB', '256'))) * 1024 * 1024
BUF = 1 << 20

def records(p, e, ns):
    """레코드를 하나씩 내놓는다: (시각 ns, 레코드 헤더 16바이트, 패킷 바이트)."""
    unpack = struct.Struct(e + 'IIII').unpack
    with open(p, 'rb', buffering=BUF) as f:
        f.seek(24)
        while True:
            h = f.read(16)
            if len(h) < 16: return
            s, fr, incl, _orig = unpack(h)
            data = f.read(incl)
            if len(data) < incl: return                     # 공유기를 끄기 전 잘린 마지막 레코드
            yield s * 10**9 + (fr if ns else fr * 1000), h, data

for old in glob.glob(os.path.join(out, 'sort_*')):          # 지난번에 중간에 끊겨 남은 임시 묶음
    shutil.rmtree(old, ignore_errors=True)
tmp = tempfile.mkdtemp(prefix='sort_', dir=out)
PRE = struct.Struct('<QQI')                                  # 임시 묶음의 레코드 앞머리: 시각, 전체 순번, 길이
chunks, buf, held, seq, hdr0 = [], [], 0, 0, None

def flush():
    global held
    if not buf: return
    buf.sort(key=lambda r: (r[0], r[1]))                     # 시각순, 같은 시각은 읽은 순서(구역 순서 → 구역 안 원래 순서)
    path = os.path.join(tmp, '%06d' % len(chunks))
    with open(path, 'wb', buffering=BUF) as f:
        for ts, sq, rec in buf:
            f.write(PRE.pack(ts, sq, len(rec))); f.write(rec)
    chunks.append(path); buf.clear(); held = 0

def chunk_reader(path):
    with open(path, 'rb', buffering=BUF) as f:
        while True:
            h = f.read(PRE.size)
            if len(h) < PRE.size: return
            ts, sq, n = PRE.unpack(h)
            yield ts, sq, f.read(n)

try:
    for z, mac in MAC.items():
        p = os.path.join(d, z + '.pcap')
        if not os.path.exists(p): print(f'  {z}.pcap 없음 - 건너뜀'); continue
        with open(p, 'rb') as f: hdr = f.read(24)
        if len(hdr) < 24: print(f'  {z}.pcap 비어 있음'); continue
        if hdr[:4] not in MAGIC: sys.exit(f'{p}: pcap이 아니다 (pcapng면 editcap -F pcap으로 바꾼다)')
        e, ns = MAGIC[hdr[:4]]
        m = bytes.fromhex(mac.replace(':', ''))
        n = k = 0
        with open(os.path.join(out, z + '.pcap'), 'wb', buffering=BUF) as fo:
            fo.write(hdr)
            for ts, h, data in records(p, e, ns):
                n += 1
                if data[6:12] == m: continue                 # 이더넷 출발 MAC이 공유기 NIC인 프레임 제거
                k += 1
                rec = h + data
                fo.write(rec)
                buf.append((ts, seq, rec)); seq += 1
                held += len(rec) + 200                       # 파이썬 객체 몫을 대략 더해 묶음 크기를 잰다
                if held >= CHUNK: flush()
        print(f'  {z}: {n} -> {k} 패킷 (공유기 {mac} 출발 프레임 {n - k}개 제거)', flush=True)
        hdr0 = hdr0 or hdr
    flush()
    if hdr0:
        total = 0
        with open(os.path.join(out, 'all.pcap'), 'wb', buffering=BUF) as f:
            f.write(hdr0)
            for _ts, _sq, rec in heapq.merge(*[chunk_reader(c) for c in chunks]):
                f.write(rec); total += 1
        print(f'  all: {total} 패킷 -> {out}/all.pcap  (flow 추출은 이 파일로)')
finally:
    shutil.rmtree(tmp, ignore_errors=True)
PY
cp -f "$dir/timelog.csv" "$dir/clean/" 2>/dev/null || true
