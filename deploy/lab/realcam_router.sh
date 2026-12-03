#!/bin/sh
# 공유기 안에서 실행되는 부분 (realcam.sh가 ssh로 보낸다). 직접 쓸 때: sh realcam_router.sh setup|check 카메라IP
# setup: eth6(실물 카메라 NIC)에 10.0.3.15/24, 카메라 /32 경로, 방화벽 구역 realcam(masq), wan → 카메라 포트 허용.
# check: 4단계 자가 점검.  -snapshot이라 공유기를 다시 켜면 setup부터 다시 한다.
mode=$1; CAM=$2
PORTS='21 23 80 554 8080'          # FTP, Telnet, 웹(80·8080), RTSP
case "$CAM" in *[!0-9.]*|'') echo "카메라 IP가 이상합니다: '$CAM'"; exit 2 ;; esac

if [ "$mode" = setup ]; then
  ip link show eth6 >/dev/null 2>&1 || { echo "eth6이 없습니다. REALCAM=카메라IP ./lab_up.sh 로 공유기를 다시 켜세요."; exit 1; }
  uci -q delete network.realcam; uci -q delete network.realcam_route
  uci set network.realcam=interface
  uci set network.realcam.device='eth6'
  uci set network.realcam.proto='static'
  uci set network.realcam.ipaddr='10.0.3.15'
  uci set network.realcam.netmask='255.255.255.0'
  uci set network.realcam_route=route
  uci set network.realcam_route.interface='realcam'
  uci set network.realcam_route.target="$CAM/32"
  uci set network.realcam_route.gateway='10.0.3.2'
  uci -q delete firewall.realcam_zone; uci -q delete firewall.realcam_in
  uci set firewall.realcam_zone=zone
  uci set firewall.realcam_zone.name='realcam'
  uci add_list firewall.realcam_zone.network='realcam'
  uci set firewall.realcam_zone.input='REJECT'
  uci set firewall.realcam_zone.output='ACCEPT'
  uci set firewall.realcam_zone.forward='REJECT'
  uci set firewall.realcam_zone.masq='1'
  uci set firewall.realcam_in=rule
  uci set firewall.realcam_in.name='realcam-exposed'
  uci set firewall.realcam_in.src='wan'
  uci set firewall.realcam_in.dest='realcam'
  uci set firewall.realcam_in.dest_ip="$CAM"
  uci set firewall.realcam_in.proto='tcp'
  uci set firewall.realcam_in.dest_port="$PORTS"
  uci set firewall.realcam_in.target='ACCEPT'
  uci commit network; uci commit firewall
  /etc/init.d/network reload; sleep 4
  /etc/init.d/firewall reload >/dev/null 2>&1
  echo "설정 완료: eth6 10.0.3.15/24, 카메라 $CAM 경로, wan → 카메라 TCP $PORTS 허용"
  exit 0
fi

[ "$mode" = check ] || { echo "사용법: sh realcam_router.sh setup|check 카메라IP"; exit 2; }
ok=0
step() { if [ "$2" = 0 ]; then echo "  [통과] $1"; else echo "  [실패] $1 — $3"; ok=1; fi; }
ip -4 addr show eth6 2>/dev/null | grep -q 'inet 10.0.3.15/'; step "1. 공유기 eth6 주소 10.0.3.15" $? "REALCAM=카메라IP로 켰는지, ./realcam.sh setup을 했는지 확인"
ip route get "$CAM" 2>/dev/null | grep -q 'via 10.0.3.2 dev eth6'; step "2. 카메라 $CAM 로 가는 경로(eth6)" $? "./realcam.sh setup을 다시 실행"
nft list chain inet fw4 forward_wan 2>/dev/null | grep -q "$CAM"; step "3. 방화벽: 외부(wan) → 카메라 허용 규칙" $? "./realcam.sh setup을 다시 실행"
# 키트 공유기의 nc는 busybox 최소판(-w 없음)이라 4초 뒤 직접 끊는다.
probe() {   # probe 포트 보낼말 -> 받은 첫 줄
  rm -f /tmp/rc.out
  ( printf "$2"; sleep 3 ) | nc "$CAM" "$1" > /tmp/rc.out 2>/dev/null &
  p=$!; sleep 4; kill $p 2>/dev/null
  head -n 1 /tmp/rc.out 2>/dev/null | tr -d '\r'
}
r=$(probe 554 "OPTIONS rtsp://$CAM:554/ RTSP/1.0\r\nCSeq: 1\r\n\r\n")
case "$r" in RTSP/1.0*) step "4. 공유기 → 카메라 RTSP(554) 응답: $r" 0 ;; *) step "4. 공유기 → 카메라 RTSP(554) 응답" 1 "카메라 전원·같은 핫스팟인지, yi-hack에서 RTSP를 켰는지, Windows에서 VLC로 보이는지 확인" ;; esac
for p in 21 23; do
  if [ -n "$(probe $p '')" ]; then echo "  [참고] 카메라 포트 $p 응답 있음"; else echo "  [참고] 카메라 포트 $p 응답 없음 (yi-hack 웹 화면에서 FTP·Telnet을 켜야 대입 시연 가능)"; fi
done
[ $ok = 0 ] && echo "자가 점검 통과. 공격자 VM에서: nc -zv -w 3 $CAM 554" || echo "실패한 단계를 고친 뒤 다시: ./realcam.sh check"
exit $ok
