#!/bin/sh
# WBS6 정상-관리자 트래픽 — 관리자 PC VM(admin, 10.0.40.10)에서 실행한다.
# 격리된 가상 실습망 전용. 키트에 이미 있는 ssh/scp/telnet/lftp만 쓴다(설치 없음).
#
# 실행:  SRV_PW=<서버 clinician 비밀번호>  RUN=A  sh normal_admin.sh
#        (두 번째 녹화는 RUN=B. 비밀번호는 메신저로 받은 값, 화면·문서에 남기지 않는다)
# 멈춤:  Ctrl+C  (백그라운드 백업도 같이 멈춘다)
set -u
RUN=${RUN:-A}
: "${SRV_PW:?서버 clinician 비밀번호를 넣어라:  SRV_PW=... RUN=A sh normal_admin.sh}"
PW=1234                                  # 카메라 Telnet/FTP (시나리오의 약한 비밀번호)
CAM=10.0.30.21; SRV=10.0.20.10
N=${N:-300}                              # 정상 접속 횟수 (짧게 시험하려면 N=20)
SEED=$([ "$RUN" = B ] && echo 2 || echo 1)
awk -v s="$SEED" 'BEGIN{srand(s);for(i=0;i<20000;i++)print int(rand()*100)}' > /tmp/rnd_a
ri=0; rnd(){ ri=$((ri+1)); sed -n "${ri}p" /tmp/rnd_a; }
# OpenSSH 비밀번호 자동 입력 (sshpass 없이 ASKPASS). tty가 없어야 동작한다.
printf '#!/bin/sh\necho "$PASS"\n' > /tmp/ap; chmod 700 /tmp/ap
sshp(){ p=$1; shift; PASS="$p" SSH_ASKPASS=/tmp/ap SSH_ASKPASS_REQUIRE=force setsid "$@" </dev/null; }
O='-o StrictHostKeyChecking=accept-new -o NumberOfPasswordPrompts=1 -o ConnectTimeout=5'

# 5분 백업(백그라운드, 녹화 내내): 카메라 FTP 로그인
( while true; do
    lftp -u admin,"$PW" -e 'set ftp:passive-mode off; ls; bye' "$CAM" >/dev/null 2>&1
    sleep 300
  done ) &
trap 'kill %1 2>/dev/null' EXIT INT TERM

echo "정상-관리자 트래픽 시작 (RUN=$RUN, $N회). Ctrl+C로 멈춘다."
i=0
while [ "$i" -lt "$N" ]; do
  i=$((i+1))
  case $(( $(rnd) % 5 )) in
    0) sshp "$SRV_PW" ssh $O clinician@"$SRV" 'cat /etc/os-release' >/dev/null 2>&1 ;;         # 설정 보기
    1) sshp "$SRV_PW" scp $O clinician@"$SRV":/etc/os-release /tmp/ >/dev/null 2>&1 ;;          # 파일 받기
    2) lftp -u admin,"$PW" -e 'set ftp:passive-mode off; ls; bye' "$CAM" >/dev/null 2>&1 ;;      # 카메라 FTP
    3) { sleep 1; echo admin; sleep 1; echo "$PW"; sleep 2; echo 'cat /etc/alpine-release'; sleep 1; echo exit; } | telnet "$CAM" >/dev/null 2>&1 ;;  # 카메라 Telnet
    4) sshp wrong ssh $O clinician@"$SRV" true >/dev/null 2>&1; sshp "$SRV_PW" ssh $O clinician@"$SRV" uptime >/dev/null 2>&1 ;;  # 실수 뒤 성공
  esac
  [ $((i % 20)) -eq 0 ] && echo "  $i/$N"
  sleep $(( 10 + $(rnd) % 31 ))          # 10~40초 무작위
done
echo "정상-관리자 $N회 완료."
