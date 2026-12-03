#!/bin/sh
# WBS6 외부 정상 트래픽 — 외부 정상 사용자 VM(remote)에서 실행한다.
# 원장 휴대폰 원격 보기(출발지 203.0.113.50) + 설치업체 원격 점검(출발지 203.0.113.80).
# 격리된 가상 실습망 전용. 둘은 출발지 주소를 바꾸며 차례로 돈다.
#
# 실행:  RUN=A  sh normal_remote.sh     (두 번째 녹화는 RUN=B)
# 짧게 시험:  WATCH=1 DOCTOR=2 VENDOR=3  sh normal_remote.sh
# 원격 보기 속도:  RATE=375k (기본, 약 3Mbps)
set -u
RUN=${RUN:-A}
CAM=10.0.30.21; PW=1234
DOCTOR=${DOCTOR:-12}                      # 원장 원격 보기 횟수
VENDOR=${VENDOR:-30}                      # 설치업체 점검 횟수
WATCH=${WATCH:-0}                         # 원장 영상 1회 길이(분). 0이면 1~6분 무작위
SEED=$([ "$RUN" = B ] && echo 2 || echo 1)
awk -v s="$SEED" 'BEGIN{srand(s);for(i=0;i<5000;i++)print int(rand()*100)}' > /tmp/rnd_r
ri=0; rnd(){ ri=$((ri+1)); sed -n "${ri}p" /tmp/rnd_r; }
use_ip(){ ip route replace 10.0.0.0/16 via 203.0.113.1 src "$1"; }   # 이후 연결의 출발지 주소

echo "원장 휴대폰 원격 보기 ${DOCTOR}회 (203.0.113.50)"
use_ip 203.0.113.50
n=0
while [ "$n" -lt "$DOCTOR" ]; do
  n=$((n+1))
  if [ "$WATCH" -gt 0 ]; then len=$(( WATCH * 60 )); else len=$(( 60 + $(rnd) * 3 )); fi   # 1~6분
  # 실제 원격 보기처럼 일정 속도(약 3Mbps)로만 받는다. 1MB 파일을 len초 동안 이어 받을 만큼 URL을 한 번에 넘긴다
  # (curl이 연결을 다시 쓸 수 있으면 접속 하나, 아니어도 약 2.7초에 한 번). 예전 버전은 속도 제한이 없어
  # 1분에 접속 약 700번·녹화 45GB가 나왔다(2026-12-03 수정).
  k=$(( len * 10 / 27 + 1 )); args=""
  j=0; while [ "$j" -lt "$k" ]; do args="$args -o /dev/null http://$CAM/stream.bin"; j=$((j+1)); done
  timeout "$len" curl -s --limit-rate "${RATE:-375k}" $args
  echo "  원장 $n/$DOCTOR (${len}초)"
  sleep $(( 20 + $(rnd) % 40 ))
done

echo "설치업체 원격 점검 ${VENDOR}회 (203.0.113.80)"
use_ip 203.0.113.80
n=0
while [ "$n" -lt "$VENDOR" ]; do
  n=$((n+1))
  if [ $(( $(rnd) % 6 )) -eq 0 ]; then
    lftp -u admin,0000 -e 'bye' "$CAM" >/dev/null 2>&1                 # 비밀번호를 한 번 틀림
  fi
  lftp -u admin,"$PW" -e 'set ftp:passive-mode off; ls; bye' "$CAM" >/dev/null 2>&1
  { sleep 1; echo admin; sleep 1; echo "$PW"; sleep 1; echo 'uptime'; sleep 1; echo exit; } | telnet "$CAM" >/dev/null 2>&1
  [ $((n % 10)) -eq 0 ] && echo "  업체 $n/$VENDOR"
  sleep $(( 15 + $(rnd) % 45 ))
done
use_ip 203.0.113.50                       # 기본 주소로 되돌림
echo "외부 정상 완료."
