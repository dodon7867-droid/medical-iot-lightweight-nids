#!/usr/bin/env bash
# 키트 v2: 실물 카메라(같은 Wi-Fi·휴대폰 핫스팟)를 가상 공유기 뒤에 붙인다.
#   REALCAM=192.168.43.50 ./lab_up.sh   # 1) 공유기를 eth6과 함께 켠다 (주소는 카메라 IP)
#   ./realcam.sh setup                  # 2) 공유기에 주소·경로·방화벽을 넣는다 (공유기 root 비밀번호를 한 번 묻는다)
#   ./realcam.sh check                  # 3) 4단계 자가 점검
# 카메라 IP는 lab_up.sh가 남긴 $RUN/realcam.ip를 쓴다. 다른 주소를 쓰려면: ./realcam.sh setup 192.168.0.23
set -euo pipefail
source "$(dirname "$0")/common.sh"
mode=${1:-}; [ "$mode" = setup ] || [ "$mode" = check ] || die "사용법: ./realcam.sh setup|check [카메라IP]"
CAM=${2:-$(cat "$RUN/realcam.ip" 2>/dev/null || true)}
[ -n "$CAM" ] || die "카메라 IP를 모릅니다. REALCAM=카메라IP ./lab_up.sh 로 켜거나 ./realcam.sh $mode 카메라IP"
alive router || die "공유기가 꺼져 있습니다. REALCAM=$CAM ./lab_up.sh router"
echo "공유기에 $mode (카메라 $CAM) — 공유기 root 비밀번호를 물으면 입력"
ssh -p 2222 -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new root@127.0.0.1 "sh -s -- $mode $CAM" < "$(dirname "$0")/realcam_router.sh"
