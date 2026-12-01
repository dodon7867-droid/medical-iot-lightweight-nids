#!/usr/bin/env bash
# 녹화 pcap 정리 (6번): 공유기 탐지기가 실제로 보는 패킷만 남겨 한 파일로 합친다.
#   ./lab_clean_pcap.sh ~/nids-lab/pcap/run_A      ->  run_A/clean/all.pcap  (flow 추출은 이 파일 하나로)
# 녹화 pcap(구역 NIC 5개)에는 공유기가 내보낸 프레임이 송신 한 번 + 멀티캐스트 루프백으로 되돌아온 한 번 남는다.
# 공유기 탐지기(3·9번 추출기 --live-multi)는 구역 NIC마다 "들어온" 패킷만 받으므로(PCAP_D_IN) 패킷마다 한 번,
# 그 패킷이 공유기에 들어온 NIC에서 본다. 그래서 구역마다 공유기 NIC가 출발 MAC인 프레임을 지우고(= 들어온 패킷만)
# 다섯 구역을 시각순으로 합친다. 구역 하나만으로 추출하면 flow의 한 방향만 남으니 반드시 all.pcap을 쓴다.
set -euo pipefail
dir=${1:?"녹화 폴더를 인자로 준다: ./lab_clean_pcap.sh ~/nids-lab/pcap/run_A"}
command -v python3 >/dev/null || { echo "python3가 필요하다"; exit 1; }
python3 - "$dir" <<'PY'
import os, struct, sys
d = sys.argv[1]; out = os.path.join(d, 'clean'); os.makedirs(out, exist_ok=True)
MAC = {'admin': '52:54:00:aa:00:01', 'wan': '52:54:00:aa:00:02', 'cctv': '52:54:00:aa:00:03',
       'clinic': '52:54:00:aa:00:04', 'monitor': '52:54:00:aa:00:05'}
def read(p):
    b = open(p, 'rb').read()
    if len(b) < 24: return None, []
    magic = b[:4]
    e = {b'\xd4\xc3\xb2\xa1': '<', b'\xa1\xb2\xc3\xd4': '>', b'\x4d\x3c\xb2\xa1': '<', b'\xa1\xb2\x3c\x4d': '>'}.get(magic)
    if e is None: sys.exit(f'{p}: pcap이 아니다 (pcapng면 editcap -F pcap으로 바꾼다)')
    ns = magic in (b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d')
    hdr, recs, i = b[:24], [], 24
    while i + 16 <= len(b):
        s, f, incl, orig = struct.unpack(e + 'IIII', b[i:i + 16])
        data = b[i + 16:i + 16 + incl]
        if len(data) < incl: break                          # 공유기를 끄기 전 잘린 마지막 레코드
        recs.append((s * 10**9 + (f if ns else f * 1000), b[i:i + 16 + incl], data)); i += 16 + incl
    return hdr, recs
hdr0, allr = None, []
for z, mac in MAC.items():
    p = os.path.join(d, z + '.pcap')
    if not os.path.exists(p): print(f'  {z}.pcap 없음 - 건너뜀'); continue
    hdr, recs = read(p)
    if hdr is None: print(f'  {z}.pcap 비어 있음'); continue
    m = bytes.fromhex(mac.replace(':', ''))
    keep = [r for r in recs if r[2][6:12] != m]           # 이더넷 출발 MAC이 공유기 NIC인 프레임 제거
    with open(os.path.join(out, z + '.pcap'), 'wb') as f:
        f.write(hdr); [f.write(r[1]) for r in keep]
    print(f'  {z}: {len(recs)} -> {len(keep)} 패킷 (공유기 {mac} 출발 프레임 {len(recs) - len(keep)}개 제거)')
    hdr0 = hdr0 or hdr; allr += keep
allr.sort(key=lambda r: r[0])                             # 시각순 (같은 시각은 구역 순서 유지)
if hdr0:
    with open(os.path.join(out, 'all.pcap'), 'wb') as f:
        f.write(hdr0); [f.write(r[1]) for r in allr]
    print(f'  all: {len(allr)} 패킷 -> {out}/all.pcap  (flow 추출은 이 파일로)')
PY
cp -f "$dir/timelog.csv" "$dir/clean/" 2>/dev/null || true
