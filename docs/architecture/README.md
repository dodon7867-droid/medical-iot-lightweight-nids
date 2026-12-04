> Historical snapshot: these five diagrams describe code9de5dfe from2026-12-04. The authentication warning has since been relabeled as an explicit count rule; consult [current model/rule evidence](../MODEL_EVIDENCE.md) and [the current English architecture](../final-presentation/index.html).

# 물리 카메라 NIDS — 구현 구성도

구현 기준: `9de5dfe`, `physical-camera-nids`, 2026-12-04. 설계 예정 기능과 운영 중인 기능을 섞지 않고 현재 코드의 경로를 표현했다.

| 그림 | 용도 |
|---|---|
| 01 전체 구성도 | 정상/시험 사용자, 실제 카메라, 로그·인증 ML·승인 차단의 관계 |
| 02 소프트웨어 아키텍처 | 브라우저, WSL 서비스, OpenWrt 프로세스의 실행 위치 |
| 03 네트워크 토폴로지 | 실제 IP·NIC·포트 포워딩·QEMU NAT와 관리 경로 |
| 04 인증·경보·차단 흐름 | 최초 challenge 제외, 인증 성공, 실패 누적·ML, 운영자 승인, 사전/사후 차단 |
| 05 복구 흐름 | 상태 새로고침, 정상 영상 재연결, 운영자 세션 복구, 서버 재시작 범위 |

각 그림은 PNG(바로 사용), SVG(확대·인쇄), Mermaid `.mmd`(구조 수정)를 제공한다. `build_diagrams.py`가 고정 배치 PNG/SVG와 같은 연결 관계의 Mermaid를 생성한다. 재생성에는 matplotlib와 맑은 고딕이 필요하다. Mermaid의 자동 배치는 PNG와 다를 수 있다.

실선 파랑은 인증·영상 또는 데이터 경로, 청록 점선은 인증 로그/ML, 주황 점선은 운영자 승인 조치, 회색 점선은 관리·상태 경로다. 두 방향 화살표는 요청/응답 또는 영상 반환을 함께 나타낸다.

## 구현과 대조할 때의 핵심

- 카메라 ID/PW 인증과 대시보드 운영자 세션은 별도다. 정상 영상은 저장된 정상 계정으로 인증한다. 시험 영상은 입력한 계정만 사용하며 최초에는 검은 화면이다.
- 브라우저의 시험 입력은 임의 셸이 아니다. 고정된 실제 RTSP 인증 요청을 시험 VM 경로로 실행하고 결과를 표시한다.
- 원래 목적지 `192.168.219.184:554`를 유지한 채 OpenWrt가 인증 gateway `:8554`로 리다이렉트한다. 커널 차단은 NAT 전과 gateway 양방향에 적용한다.
- 실제 카메라가 Digest 응답을 판정한다. 최초 401 challenge와 Authorization 후 401/403 인증 실패를 구분한다. 네트워크 연결 오류를 비밀번호 실패로 세지 않는다.
- 인증 ML은 WSL의 StandardScaler + OneClassSVM이다. 정상 인증 12개 + 조용한 상태 1개를 기준으로 사용한다. 60초 실패 3회 이상 AND 모델 이상 판정을 함께 요구한다. 독립 공격 정확도 검증을 뜻하지 않는다.
- 팀 main K=100 Flow C 모델과 추출기는 OpenWrt에서 실행한다. 인증 로그 ML과 입력·목적을 구분한다.
- 운영자가 IP/TTL 차단을 승인한다. 정상 IP는 보호한다. 새 접속과 이미 인증된 시험 영상 모두 차단할 수 있다. 이미 인증된 세션은 추가 인증 실패만으로 끊지 않고 IP 차단 시 끊는다.
- VM `eth1`의 10.0.70/80 관리 NIC는 호스트→VM 중계 접근용이다. 카메라 요청 출발 IP는 각 VM `eth0`의 10.0.40.10 / 203.0.113.50이다. 이 WAN은 격리된 가상 실습망이다.
- OpenWrt 로그는 `/tmp/medsec-auth/events.jsonl`(약 2MiB 순환, 재부팅 시 소멸)에 생성한다. 비밀번호·Digest Authorization 원문은 기록하지 않는다. SSH로 수집·추출한다.
- 화면 새로고침과 정상 영상 복구는 실패 로그·경보·IP 차단·고정 모델을 유지한다. 서버 재시작은 메모리 시연 상태·세션을 새로 시작한다.

## 코드 근거

| 책임 | 코드 |
|---|---|
| VM/NIC·호스트 포트 | [up.sh](../../deploy/physical-camera/up.sh), [tcp_relay.c](../../deploy/physical-camera/tcp_relay.c) |
| 라우팅·방화벽 기본 | [render_config.py](../../deploy/physical-camera/render_config.py), [network](../../deploy/openwrt/config/network) |
| 인증 관측·중계 | [auth_gateway.c](../../deploy/auth/auth_gateway.c), [setup_rules.sh](../../deploy/auth/setup_rules.sh) |
| 로그 집계·시험 인증 | [auth_session.py](../../deploy/dashboard/auth_session.py), [rtsp_auth.py](../../deploy/auth/rtsp_auth.py) |
| 인증 ML | [auth_model.py](../../deploy/auth/auth_model.py) |
| Flow C 모델 실행 | [command.py](../../deploy/dashboard/command.py), [run_console.sh](../../deploy/integration/run_console.sh) |
| 승인 차단 | [firewall.py](../../deploy/dashboard/firewall.py) |
| 영상·운영자 세션 | [server.py](../../deploy/dashboard/server.py), [video.py](../../deploy/dashboard/video.py) |
| 복구 | [recovery.py](../../deploy/dashboard/recovery.py), [복구 안내](../../deploy/auth/RECOVERY_GUIDE.md) |

## 01  전체 구성도

![01  전체 구성도](01-system-overview.png)

[확대용 SVG](01-system-overview.svg) · [Mermaid 원본](01-system-overview.mmd)

## 02  소프트웨어 아키텍처

![02  소프트웨어 아키텍처](02-component-architecture.png)

[확대용 SVG](02-component-architecture.svg) · [Mermaid 원본](02-component-architecture.mmd)

## 03  네트워크 토폴로지

![03  네트워크 토폴로지](03-network-topology.png)

[확대용 SVG](03-network-topology.svg) · [Mermaid 원본](03-network-topology.mmd)

## 04  인증 → ML 경보 → 승인 차단 흐름

![04  인증 → ML 경보 → 승인 차단 흐름](04-auth-alert-block-flow.png)

[확대용 SVG](04-auth-alert-block-flow.svg) · [Mermaid 원본](04-auth-alert-block-flow.mmd)

## 05  상태 새로고침·운영자·정상 영상 복구

![05  상태 새로고침·운영자·정상 영상 복구](05-recovery-flow.png)

[확대용 SVG](05-recovery-flow.svg) · [Mermaid 원본](05-recovery-flow.mmd)
