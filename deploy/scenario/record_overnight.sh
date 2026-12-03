#!/usr/bin/env bash
# 6번 녹화를 사람 손 없이 끝까지 돌린다 (밤새 돌리기용).
#   녹화마다: 실습망 새로 켜기(pcap 녹화) -> VM 로그인 -> 스크립트 넣기 -> 관리자·원장/업체·공격 실행
#             -> 공격 시각 4줄을 timelog.csv로 저장 -> 끄기 -> pcap 정리(clean/all.pcap) -> flow 추출
#
# 짧은 시험 (약 10~15분, 자기 전에 꼭):
#   QUICK=1 ./record_overnight.sh
# 밤새 (run_A, run_B 차례로, 약 5시간):
#   nohup ./record_overnight.sh > ~/nids-lab/overnight.log 2>&1 &
#
# 비밀번호는 실행할 때 물어보거나 환경 변수(VM_PW: VM 콘솔 root, SRV_PW: 진료 서버 clinician)로 받는다.
# 파일·로그에는 남기지 않는다(콘솔 기록에서 지운다).
# 실행 위치: deploy/scenario/ (같은 폴더의 attack.sh·normal_*.sh를 VM에 넣는다)
set -uo pipefail
SC=$(cd "$(dirname "$0")" && pwd)
LABSH=$(cd "$SC/../lab" && pwd)
REPO=$(cd "$SC/../.." && pwd)
source "$LABSH/common.sh"
need socat socat
need base64 coreutils

QUICK=${QUICK:-0}
OUT=${OUT:-$HOME/nids-lab/pcap/v2}          # 녹화 폴더 (예전 run_a 녹화와 섞이지 않게 v2)
FLOWS=${FLOWS:-$HOME/nids-flows/v2}         # 추출한 CSV
if [ "$QUICK" = 1 ]; then RUNS=${RUNS:-T}; else RUNS=${RUNS:-A B}; fi

if [ -z "${VM_PW:-}" ]; then read -rsp "VM 콘솔 root 비밀번호: " VM_PW; echo; fi
if [ -z "${SRV_PW:-}" ]; then read -rsp "진료 서버 clinician 비밀번호: " SRV_PW; echo; fi
[ -n "$VM_PW" ] && [ -n "$SRV_PW" ] || die "비밀번호가 비어 있다"

log() { echo "[$(date '+%m-%d %H:%M:%S')] $*"; }
CON=/tmp/nids-overnight; mkdir -p "$CON"
mid=1000

# --- 콘솔 붙이기: VM마다 socat 하나를 붙여 두고, 보낼 줄은 in 파일에 쓰고, 화면은 out 파일에 쌓는다
attach() {
  local n=$1
  : > "$CON/$n.in"; : > "$CON/$n.out"
  ( tail -n +1 -f "$CON/$n.in" | socat - "unix-connect:$RUN/$n.sock" >> "$CON/$n.out" 2>/dev/null ) >/dev/null 2>&1 &
  echo $! > "$CON/$n.attach"
}
send() { printf '%s\n' "$2" >> "$CON/$1.in"; sleep "${3:-0.3}"; }
screen() { tr -d '\r' < "$CON/$1.out"; }
# 표시 문자열: 보내는 글자(M$((1000+5)))와 화면에 찍히는 글자(M1005)가 달라서, 명령 자체가 되찍혀도 헷갈리지 않는다
mark() { mid=$((mid+1)); send "$1" "echo M\$((${mid}+0))K"; MK="M${mid}K"; }   # 서브셸 없이 불러야 번호가 이어진다
seen() { grep -aq -- "$2" "$CON/$1.out"; }   # 파이프 없이 파일에서 바로 찾는다 (pipefail·SIGPIPE 영향 없음)
waitfor() {   # waitfor VM 글자 제한초
  local n=$1 pat=$2 lim=$3 t=0
  while ! seen "$n" "$pat"; do
    sleep 2; t=$((t+2))
    if [ "$t" -ge "$lim" ]; then
      echo "  [$n 화면 마지막 8줄]" >&2; tr -d '\r' < "$CON/$n.out" | tail -8 >&2
      return 1
    fi
  done
  return 0
}

cnt() { grep -ac -- "$2" "$CON/$1.out"; }
waitmore() {   # waitmore VM 글자 이전개수 제한초: 그 글자가 이전보다 더 나올 때까지
  local t=0
  while [ "$(cnt "$1" "$2")" -le "$3" ]; do sleep 1; t=$((t+1)); [ "$t" -ge "$4" ] && return 1; done
}
login() {   # 부팅을 기다렸다가 root로 로그인한다. 프롬프트를 하나씩 확인하고, 어긋나면 최대 5번 다시 한다
  local n=$1 t=0 try c
  until seen "$n" "login:"; do
    send "$n" ""; sleep 5; t=$((t+5)); [ "$t" -ge 300 ] && die "$n: 5분 안에 로그인 화면이 안 뜸"
  done
  sleep 5                                      # 부팅 메시지가 끝나고 getty가 자리를 잡을 때까지
  for try in 1 2 3 4 5; do
    c=$(cnt "$n" "login:"); send "$n" ""       # 새 로그인 프롬프트를 띄운다
    waitmore "$n" "login:" "$c" 15 || continue
    c=$(cnt "$n" "Password:"); send "$n" "root"
    waitmore "$n" "Password:" "$c" 15 || continue
    send "$n" "$VM_PW" 3
    mark "$n"
    if waitfor "$n" "$MK" 20 2>/dev/null; then
      send "$n" "stty -echo 2>/dev/null; export PS1='# '"
      log "  $n 로그인"; return 0
    fi
    log "  $n 로그인 재시도 ($try)"; sleep 3
  done
  die "$n: 로그인 5번 실패 (VM_PW 확인)"
}

push() {   # push VM 로컬파일 VM안경로 [줄너비 줄간격]  (base64로 조각내 보낸다: 시리얼 붙여넣기에서 글자가 빠지지 않게)
  local n=$1 src=$2 dst=$3 w=${4:-300} d=${5:-0.15} line
  send "$n" "rm -f /tmp/push.b64"
  while IFS= read -r line; do send "$n" "echo $line >> /tmp/push.b64" "$d"; done < <(base64 -w "$w" "$src")
  send "$n" "base64 -d /tmp/push.b64 > $dst && chmod +x $dst"
  mark "$n"
  waitfor "$n" "$MK" 60 || die "$n: $dst 넣기 실패"
  send "$n" "sha256sum $dst"
  mark "$n"; waitfor "$n" "$MK" 30
  local want; want=$(sha256sum "$src" | cut -c1-64)
  seen "$n" "$want" || die "$n: $dst 내용이 깨짐 (해시 불일치)"
}

redact() { local f; for f in "$CON"/*.out; do sed -i "s/$(printf '%s' "$VM_PW" | sed 's/[]\/$*.^[]/\\&/g')/***/g; s/$(printf '%s' "$SRV_PW" | sed 's/[]\/$*.^[]/\\&/g')/***/g" "$f"; done; }

# --- 공격자 VM에 telnet·nc 넣기 -------------------------------------------------------------
# 키트의 공격자 VM에는 telnet·nc가 없다(busybox-extras 미설치). 그래서 12/3 run_A에서 확산·유출이 녹화되지 않았다.
# 우분투의 정적 busybox(busybox-static 패키지, 설치하지 않고 내려받아 풀기만 함)를 녹화마다 VM에 넣는다.
# 키트 디스크는 바꾸지 않는다(VM은 snapshot 모드라 끄면 사라진다).
BBS=${BBS:-$HOME/nids-lab/busybox-static.gz}
get_bbs() {
  [ -s "$BBS" ] && return 0
  local t; t=$(mktemp -d)
  ( cd "$t" && apt-get download busybox-static >/dev/null 2>&1 ) || die "busybox-static을 내려받지 못함 (인터넷 확인: apt-get download busybox-static)"
  dpkg-deb -x "$t"/busybox-static_*.deb "$t/x" || die "busybox-static 풀기 실패"
  [ -x "$t/x/usr/bin/busybox" ] || die "busybox-static 안에 usr/bin/busybox가 없음"
  "$t/x/usr/bin/busybox" --list | grep -qx telnet || die "이 busybox에 telnet이 없음"
  gzip -9c "$t/x/usr/bin/busybox" > "$BBS.tmp" && mv "$BBS.tmp" "$BBS"
  rm -rf "$t"
}
arm_attacker() {   # 공격자 VM에 /usr/bin/telnet, /usr/bin/nc 를 만든다 (약 5분)
  local want; want=$(gunzip -c "$BBS" | sha256sum | cut -c1-64)
  push attacker "$BBS" /tmp/bbs.gz 1000 0.2 || return 1
  send attacker "gunzip -c /tmp/bbs.gz > /usr/local/bin/bbs && chmod +x /usr/local/bin/bbs && sha256sum /usr/local/bin/bbs"
  send attacker "for a in telnet nc; do [ -e /usr/bin/\$a ] || [ -e /bin/\$a ] || ln -s /usr/local/bin/bbs /usr/bin/\$a; done; echo T\$(ls /usr/bin/telnet /bin/telnet 2>/dev/null | head -1)T N\$(ls /usr/bin/nc /bin/nc 2>/dev/null | head -1)N"
  mark attacker; waitfor attacker "$MK" 60 || die "attacker: telnet·nc 설치 확인 실패"
  seen attacker "$want" || die "attacker: busybox가 깨짐 (해시 불일치)"
  seen attacker "bin/telnetT" && seen attacker "bin/ncN" || die "attacker: telnet·nc가 /usr/bin·/bin에 없음"
}

check_stages() {   # check_stages flows.csv : 공격 4단계 각각의 flow가 실제로 녹화됐는지
  local f=$1 out
  out=$(awk -F, 'NR>1 {
      a=$1; b=$3; p=($2+0<$4+0)?$2+0:$4+0
      if ((a=="203.0.113.7" && b=="10.0.30.21") || (b=="203.0.113.7" && a=="10.0.30.21")) { if (p==9000) x++; else { r++; if (p==23) g++ } }
      if (((a=="10.0.30.21" && b=="10.0.20.10") || (b=="10.0.30.21" && a=="10.0.20.10")) && p==22) l++
    } END { printf "정찰·대입(공격자↔카메라) %d, 그중 Telnet %d, 확산(카메라↔서버 22) %d, 유출(카메라↔공격자 9000) %d\n", r, g, l, x
            exit (r>0 && g>0 && l>0 && x>0) ? 0 : 1 }' "$f")
  local rc=$?
  log "  공격 flow 확인: $out"
  return $rc
}

cleanup() {
  local f
  for f in "$CON"/*.attach; do [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null; done
  pkill -f "$CON/[a-z]*\.in" 2>/dev/null
  pkill -f "socat - unix-connect:$RUN/" 2>/dev/null
}
trap 'cleanup; redact 2>/dev/null' EXIT

extractor() {
  if [ ! -x /tmp/flow_extractor_fast ]; then
    local mk=${MAKE_PC:-/mnt/c/Users/KDH/Downloads/make_pc_extractor.py}
    python3 "$mk" "$REPO/deploy/extractor/flow_extractor.c" /tmp/fe_fast.c 262144 >/dev/null &&
      cc -O2 /tmp/fe_fast.c -lpcap -lm -o /tmp/flow_extractor_fast || return 1
  fi
}

record() {   # record A|B|T
  local R=$1 dir="$OUT/run_$1" n
  log "=== 녹화 $R 시작 → $dir"
  [ -e "$dir" ] && die "$dir 가 이미 있다. 지우거나 OUT=다른폴더 로 실행"
  "$LABSH/lab_down.sh" >/dev/null 2>&1
  PCAP="$dir" "$LABSH/lab_up.sh" || die "lab_up 실패"
  for n in admin remote attacker; do attach "$n"; done
  for n in admin remote attacker; do login "$n"; done

  push admin    "$SC/normal_admin.sh"  /root/normal_admin.sh
  push remote   "$SC/normal_remote.sh" /root/normal_remote.sh
  push attacker "$SC/attack.sh"        /root/attack.sh
  log "  스크립트 3개 넣음"
  arm_attacker || die "attacker: telnet·nc 넣기 실패"
  log "  공격자 VM에 telnet·nc 넣음"

  # 공유기·카메라가 다 뜰 때까지: 원장 VM(remote)에서 카메라 웹(80)이 열릴 때까지 기다린다.
  # ping은 쓰지 않는다: 방화벽이 외부 → 카메라를 21·23·80만 열어 두어 ICMP가 막힌다.
  local t=0
  until { send remote "curl -s -I -m 3 http://10.0.30.21/ >/dev/null 2>&1 && echo P\$((7+0))K"; sleep 5; seen remote "P7K"; }; do
    t=$((t+5)); [ "$t" -ge 300 ] && die "5분 동안 카메라 웹(10.0.30.21:80)에 닿지 않음 (공유기·카메라 확인)"
  done
  log "  망 연결 확인"

  local AN RN
  if [ "$QUICK" = 1 ]; then AN="N=20"; RN="DOCTOR=2 VENDOR=3 WATCH=1"; else AN=""; RN=""; fi
  local RR=$R; [ "$R" = T ] && RR=A
  send admin "export SRV_PW='$SRV_PW'"
  send admin "$AN RUN=$RR sh /root/normal_admin.sh > /root/admin.log 2>&1; echo D\$((1+0))A"
  send remote "$RN RUN=$RR sh /root/normal_remote.sh > /root/remote.log 2>&1; echo D\$((2+0))R"
  log "  관리자·원장/업체 정상 트래픽 시작"
  waitfor remote "D2R" $((4*3600)) || die "원장/업체 스크립트가 끝났다는 표시(D2R)를 못 받음"
  log "  원장/업체 끝 → 공격 시작"

  send attacker "RUN=$RR sh /root/attack.sh > /root/attack.log 2>&1; echo D\$((3+0))T"
  waitfor attacker "D3T" 1800 || die "공격 스크립트가 30분 안에 안 끝남"
  send attacker "echo; cat /root/timelog_attack.csv; echo E\$((4+0))T"
  waitfor attacker "E4T" 30
  # 첫 줄 앞에는 셸 프롬프트("# ")가 붙어 나오므로 줄 처음이 아니라 줄 안에서 찾는다
  tr -d '\r' < "$CON/attacker.out" | grep -aoE "${RR},[0-9]{9,},[0-9]{9,},.*" | tail -4 > "$CON/timelog_$R.csv"
  [ "$(wc -l < "$CON/timelog_$R.csv")" = 4 ] || die "시각 기록 4줄을 못 읽음 ($CON/attacker.out 확인)"
  log "  공격 끝, 시각 기록 4줄 확보"

  waitfor admin "D1A" $((3*3600)) || log "  (관리자 스크립트가 아직 도는 중이지만 녹화를 닫는다)"
  log "  관리자 끝"
  sleep 30
  cleanup
  "$LABSH/lab_down.sh" >/dev/null 2>&1          # 공유기를 꺼야 pcap이 닫힌다
  cp "$CON/timelog_$R.csv" "$dir/timelog.csv"
  redact; mkdir -p "$dir/console"; cp "$CON"/*.out "$dir/console/" 2>/dev/null
  log "  녹화 닫음. pcap 정리"
  "$LABSH/lab_clean_pcap.sh" "$dir" || die "pcap 정리 실패"
  cp "$dir/timelog.csv" "$dir/clean/timelog.csv"
  ls -lh "$dir"/*.pcap "$dir/clean/all.pcap"

  if extractor; then
    mkdir -p "$FLOWS/run_$R"
    /tmp/flow_extractor_fast "$dir/clean/all.pcap" > "$FLOWS/run_$R/all.csv" || log "  추출 실패"
    log "  flow 추출: $(($(wc -l < "$FLOWS/run_$R/all.csv")-1))개 → $FLOWS/run_$R/all.csv"
    check_stages "$FLOWS/run_$R/all.csv" || die "공격 4단계 중 녹화되지 않은 단계가 있다 (위 숫자 확인). 다음 녹화로 넘어가지 않는다"
  else
    log "  추출기를 못 만들어서 추출은 건너뜀"
  fi
  log "=== 녹화 $R 끝"
}

get_bbs
log "시작 (QUICK=$QUICK, 녹화: $RUNS, 키트: $LAB_DIR)"
for r in $RUNS; do record "$r"; done
log "전부 끝. 결과: $OUT, $FLOWS"
