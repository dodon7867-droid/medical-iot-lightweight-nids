# 실제 IP 카메라 연동 실험

`physical-camera-nids` 브랜치의 별도 프로필이다. 가상 병원망 키트의 원본 디스크는
그대로 두고 `~/nids-lab/physical-camera/`에 만든 개인 복사본을 사용한다.
실행 중인 원래 실습망을 종료할 필요가 없다.

| 항목 | 기존 실습망 | 카메라 실험 |
|---|---|---|
| 멀티캐스트망 | 230.0.0.1 | 230.0.0.2 |
| PID·콘솔 | /tmp/nidslab | /tmp/nidslab-physical-camera |
| SSH / Web 관리 | 2222 / 8080 | 2223 / 8081, 루프백 바인딩 |
| 이미지 | lab-v1 원본, snapshot | 별도 raw 복사본, 변경 유지 |
| VM | 기존 구성 | router, admin, remote |
| 물리 연결 | 없음 | eth6 → QEMU user NAT → 카메라 |

```mermaid
flowchart LR
    A["admin 10.0.40.10"] --> R["OpenWrt eth0/eth1: 수신자 식별·Flow 수집"]
    B["remote 203.0.113.50"] --> R
    R --> E["eth6 10.0.60.15 → 10.0.60.2"]
    E --> N["QEMU user NAT / WSL"]
    N --> C["실제 카메라 TCP 554"]
```

카메라에 대한 `/32` 경로만 추가한다. 기본 경로와 물리 브리지는 추가하지 않는다.
카메라 구역에는 지정된 두 IP의 TCP 554와 공유기의 연결 점검만 허용한다.
RTSP는 TCP interleaved 모드로 사용한다. 물리 uplink의 QEMU IPv6와 Flow offloading은 끈다.
관리 NIC의 `restrict=on`은 유지한다.

## 실행

WSL Ubuntu의 `medsec` 사용자로 실행한다. 필요 도구:
`qemu-system-x86_64`, `qemu-img`, `debugfs`(e2fsprogs), `socat`, Python 3, OpenSSH client.
KVM 권한은 기존 실습망 설정을 사용한다.

```bash
cd ~/medical-iot-lightweight-nids-physical-camera
export CAMERA_IP=192.168.219.184  # 현재 실험 카메라 주소
bash deploy/physical-camera/up.sh --dry-run
python3 deploy/physical-camera/test_profile.py
python3 deploy/physical-camera/test_prepare_disk.py
bash deploy/physical-camera/up.sh router
bash deploy/physical-camera/apply.sh
bash deploy/physical-camera/up.sh admin remote
bash deploy/physical-camera/validate.sh
# SDK가 설치되어 있다면: 유한 시간 Flow 수집과 모델 입력/플랫폼 정합성 검증
bash deploy/physical-camera/capture.sh 60
bash deploy/physical-camera/check_model.sh
```

첫 실행은 MBR/ext4 키트 디스크를 복사하고 root 파티션을 오프라인으로 처리한다.
`debugfs`는 복사본에서 추출한 파티션에만 접근하며, 기록한 파일을 다시 읽어 검증한다.
공유기 복사본에만 실험용 공개키를 등록하고 기존 비밀번호를 변경하지 않는다.
개인키·이미지·시리얼 로그는 저장소 밖의 `STATE_DIR`에 보관한다.
기존 개인 디스크가 있으면 다시 준비하거나 덮어쓰지 않는다.

카메라 IP를 바꿀 때는 `CAMERA_IP`를 지정해 `apply.sh`를 다시 실행한다.
기존에 준비한 client 디스크의 자동 점검 대상은 처음 준비할 때의 주소이므로,
다른 카메라를 시험할 때는 새 `STATE_DIR`/`RUN`/관리 포트 조합으로 별도 실험을 만든다.

실제 영상 세션에는 카메라의 Digest 인증 계정이 필요하다. 로컬 터미널에서 다음을
실행하면 비밀번호를 화면에 표시하지 않고 저장소 밖의 0600 파일에 보관한다.
이 명령은 카메라의 계정이나 설정을 변경하지 않는다.

```bash
python3 deploy/physical-camera/configure_credentials.py
```

```bash
# 새 공유기에 키 인증 접속
ssh -i ~/nids-lab/physical-camera/id_ed25519 -o IdentitiesOnly=yes \
  -o UserKnownHostsFile=~/nids-lab/physical-camera/known_hosts -p 2223 root@127.0.0.1
# 실험 VM 콘솔 (Ctrl+]로 연결만 종료)
socat -,raw,echo=0,escape=0x1d UNIX-CONNECT:/tmp/nidslab-physical-camera/admin.sock
# 개인 디스크에 변경을 저장하고 정상 종료
bash deploy/physical-camera/down.sh
```

`down.sh`는 이 프로필의 QEMU PID와 명령행을 확인한 뒤 정상 종료만 요청한다.
응답하지 않는 VM을 강제로 종료하거나 디스크를 삭제하지 않는다.
네트워크 원본 설정은 새 공유기 `/root/physical-camera-backup/`에 보관한다.

## 검증 범위와 후속 작업

클라이언트 복사본은 부팅 후 각자 고정 출발지 IP로 유한 횟수의 RTSP OPTIONS를 보낸다.
`STATE_DIR/logs/{admin,remote}.serial.log`에서 `MEDSEC_PROBE_BEGIN`과 RTSP 응답을 확인한다.
이는 네트워크 경유와 RTSP 서버 응답 확인이다. 영상 재생·인증 성공의 증거는 아니다.
원본 키트의 합성 트래픽 시작 스크립트는 개인 복사본에도 남아 있으므로,
실제 카메라 Flow 분석 시 목적지 IP/포트로 구분한다.

수신자별 식별과 차단은 NAT 이전인 공유기 eth0/eth1에서 수행한다.
eth6의 트래픽은 이미 masquerade되어 두 수신자의 원래 주소를 잃는다.
`flow_extractor --live-multi eth0 eth1`로 중복 수집을 피하고, 카메라 IP/554로 결과를 선별한다.
단일 인터페이스 수집과 다중 ingress 수집의 방향 정의는 추출기 README를 따른다.

후속 검증: 인증된 두 RTSP TCP 세션의 실제 영상 수신, 선택 차단 후 정상 세션 유지,
최신 `c/meta.json`의 7개 피처·Flood/Guess/Stage 모델 연동, Alert와 HITL 대응.
일반 RTSP 접속이나 연결 점검을 공격 탐지 성공으로 보고하지 않는다.

`capture.sh`는 `SDK_DIR`의 libpcap 개발 파일로 현재 추출기를 교차 빌드한다.
기본 SDK 위치는 기존 제작 환경의 `~/medsec-lab/tools/openwrt-sdk/` 아래 25.12.6 x86/64 SDK다.
다른 경로는 `export SDK_DIR=/absolute/path/to/sdk`로 지정한다.
CSV·수집 로그·모델 입력·양쪽 추론 결과는 `STATE_DIR/results/`에만 저장한다.
`check_model.sh`는 `c/meta.json`의 현재 순서로 변환하며 모델 피처 수를 하드코딩하지 않는다.
양 플랫폼의 클래스 번호 일치는 입력·ABI 정합성 검증이며, 실시간 탐지·성능 평가가 아니다.

설정 근거: [QEMU user networking](https://www.qemu.org/docs/master/system/invocation.html),
[OpenWrt firewall](https://openwrt.org/docs/guide-user/firewall/firewall_configuration).
