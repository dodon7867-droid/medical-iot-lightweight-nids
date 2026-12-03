#!/usr/bin/env bash
# 키트 v2: 실물 카메라(같은 Wi-Fi·휴대폰 핫스팟)를 가상 공유기 뒤에 붙인다.
#   REALCAM=192.168.43.50 ./lab_up.sh   # 1) 공유기를 eth6과 함께 켠다 (주소는 카메라 IP)
#   ./realcam.sh setup                  # 2) 공유기에 주소·경로·방화벽을 넣는다 (공유기 root 비밀번호를 한 번 묻는다)
#   ./realcam.sh check                  # 3) 4단계 자가 점검
# 카메라 IP는 lab_up.sh가 남긴 $RUN/realcam.ip를 쓴다. 다른 주소를 쓰려면: ./realcam.sh setup 192.168.0.23
set -euo pipefail
source "$(dirname "$0")/common.sh"
# Messages are plain ASCII: some terminals show UTF-8 Korean as broken characters.
mode=${1:-}; [ "$mode" = setup ] || [ "$mode" = check ] || { echo "Usage: ./realcam.sh setup|check [camera IP]" >&2; exit 1; }
CAM=${2:-$(cat "$RUN/realcam.ip" 2>/dev/null || true)}
[ -n "$CAM" ] || { echo "Camera IP unknown. Start with REALCAM=<camera IP> ./lab_up.sh, or run ./realcam.sh $mode <camera IP>" >&2; exit 1; }
alive router || { echo "The router is not running. Start it: REALCAM=$CAM ./lab_up.sh router" >&2; exit 1; }
echo "Router $mode for camera $CAM (type the router root password when asked)"
ssh -p 2222 -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new root@127.0.0.1 "sh -s -- $mode $CAM" < "$(dirname "$0")/realcam_router.sh"
