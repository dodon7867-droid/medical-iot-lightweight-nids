# 물리 카메라 로컬 관제


> 현재 인증 관제 흐름은 [인증·OpenWrt 로그·ML·IP 차단 안내](../auth/README.md)를 따른다.
> 시험 영상은 ID/PW 입력 전 검은 화면이며, 기존 아래 두 스트림 자동 시연 설명과 구분한다.
> 실행은 인증 중계 설치 후 `deploy/integration/run_console.sh`를 사용한다.

두 VM을 경유하는 **실제 디코딩 영상**, OpenWrt 네이티브 분석, 운영자 승인 방화벽을 연결한다.
웹 서버는 WSL의 `127.0.0.1:8765`에만 바인딩한다. 클라우드 게시나 실제 의료망 배포 설정은 포함하지 않는다.
모델 비교 결과와 일반화 한계는 [모델 보고서](../../experiments/model_selection/REPORT.md),
측정값은 [VALIDATION.md](VALIDATION.md)에 있다.

```mermaid
flowchart LR
  Camera[실제 카메라 TCP 554] <--> Router[전용 OpenWrt]
  Router <--> Admin[admin VM 10.0.40.10]
  Router <--> Remote[remote VM 203.0.113.50]
  Admin <--> A[Loopback 18554]
  Remote <--> B[Loopback 18555]
  A --> Decode[로컬 PyAV 디코더]
  B --> Decode
  Decode --> UI[로컬 대시보드]
  Router --> Extract[eth0/eth1 ingress + 카메라 post-NAT egress]
  Extract --> Model[7피처 C 모델 · 경고 필터]
  Model --> UI
  UI --> Approval[인증된 운영자 승인 · 사유 · TTL]
  Approval --> FW[nftables 선택적 양방향 차단]
  FW --> Router
```

## 처음 준비

Linux/WSL, QEMU/KVM, 기존 실습 키트, gcc/libpcap, debugfs, SSH, flock,
OpenWrt x86/64 SDK와 libpcap 개발 파일이 필요하다.
기존 실습망과 분리하는 방법은 [물리 카메라 프로필](../physical-camera/README.md)을 따른다.
카메라 주소 기본값은 `192.168.219.184`, TCP 554다. 다른 주소는 모든 준비 단계에 동일한
`CAMERA_IP`를 지정한다. 이미 만들어진 viewer 디스크에는 생성 당시 주소가 들어 있으므로
주소 변경 후 기존 디스크를 그대로 재사용하지 않는다.

```bash
cd ~/medical-iot-lightweight-nids-physical-camera
python3 -m venv ~/nids-lab/console-venv
~/nids-lab/console-venv/bin/pip install -r deploy/dashboard/requirements.txt
export PYTHON=$HOME/nids-lab/console-venv/bin/python
# 필요하면 SDK_DIR, LAB_DIR, STATE_DIR을 절대 경로로 지정
bash deploy/physical-camera/up.sh router
bash deploy/physical-camera/apply.sh
python3 deploy/physical-camera/configure_credentials.py
bash deploy/runtime/build.sh
bash deploy/physical-camera/start_viewers.sh
bash deploy/dashboard/run.sh --demo
```

카메라 자격 증명은 로컬 터미널의 비표시 입력으로 받는다. 기존에 준비된 0600 파일이 있으면
다시 입력할 필요가 없다. 저장소나 명령행 인자에 비밀번호를 넣지 않는다.
`start_viewers.sh`는 **전용 프로필의 admin/remote VM만 재시작**한다. 원본 실습망은 유지한다.
첫 viewer 디스크 생성에는 시간이 걸린다. 중계기는 시작 후 6시간 동안 유효하며 이후 다시 준비/시작한다.

서버는 전면 실행한다. 새 터미널에서 `http://127.0.0.1:8765`를 열면 보기 전용이다.
운영자 권한으로 사용할 때만 로컬 개인 파일 `~/nids-lab/physical-camera/console/launch_url`의
일회용 링크를 같은 브라우저에 연다. 링크를 타인에게 전달하지 않는다.
링크는 한 번 소비되며 서버를 재시작하면 이전 세션이 만료된다.
API 검증은 별도 0600 `console/session_token`을 읽어 `X-Operator-Token`으로 보낸다.
브라우저는 HttpOnly/SameSite 쿠키와 세션별 CSRF 토큰을 함께 사용한다.
다중 사용자 계정·원격 TLS 서비스는 구현 범위 밖이다.

## 조작과 의미

- 기본 분석은 자동 방화벽 조치를 하지 않는다. 경고 카드를 검토하고 사유·TTL을 승인해야 한다.
- `--demo`에서 만든 경고는 명확히 ‘모의’로 표시하며 실제 모델 탐지 수에는 더하지 않는다.
  이 경고에 승인한 차단은 **실제 시험 수신자 영상 연결**에 적용된다.
- 허용 조치는 `203.0.113.50` 또는 `.80` → 지정 카메라 TCP 554뿐이다.
  관리자, 라우터, T1/T2 및 임의 주소·포트는 조치할 수 없다.
- 차단은 별도 `inet medsec_hitl` timeout set과 forward priority -10 규칙에서 양방향 적용한다.
  기존 연결의 fw4 허용보다 먼저 평가하며 기존 fw4/conntrack를 지우지 않는다.
- TTL은 5~600초다. 이미 차단된 연결의 시간을 조용히 연장하지 않고 새 승인을 거부한다.
  해제 후 새 시간을 승인해야 한다. TTL 소멸은 공유기 조회 후 ‘만료·해제’와 활동 기록에 반영한다.
- API body에 IP를 덧붙여도 서버가 보관한 이벤트의 대상을 바꿀 수 없다. 15분 지난 근거로 새 차단을 승인하지 않는다.
- 일시 보류는 방화벽을 바꾸지 않는다. 차단 중인 항목을 보류 상태로 바꾸어 숨길 수 없다.

추출기는 닫힌 Flow를 출력하고 활성 연결을 120초마다 분할한다. 1초 재정렬과 윈도 확정,
streak/group/cooldown이 추가 지연을 만든다. 즉시 패킷 차단형 IDS가 아니다.
실시간 필터는 **판정 도착 시각**을 사용하고 원래 Flow 시작 시각도 보존한다.
`--replay`는 단조 Flow 시각을 사용한다. 배치 경고율을 실시간 경고율로 그대로 대입하지 않는다.
‘반복 연결’ 규칙은 60초 내 SYN을 포함한 유효 Flow 10개를 센다. 인증 실패나 비밀번호 내용을 관측한 결과가 아니다.

수집기 health의 모델 해시·설정 해시·피처 수가 일치한 후 영상 디코더가 연결을 시작한다.
카메라 전용 판정·경고 수와 기타 장비의 문맥 Flow 수는 분리한다. 카메라 반환 패킷은 클라이언트 쪽
post-NAT egress에서 수집하여 원래 두 출발 주소와 양방향 Flow를 복원한다.
명령 파일의 `nat-client-edges` 수집 계약과 카메라·인터페이스가 다르면 시작을 거부한다.
이를 통해 카메라 연결의 SYN을 수집한 뒤 분석한다. Flow가 아직 없으면 수집 중이어도 0으로 표시된다.
영상은 실제 H.264를 디코딩하고 최신 640×360 JPEG만 메모리에 유지한다. 4초 이상 새 프레임이 없으면
마지막 화면 위에 수신 중단을 표시한다. 원본 영상·비밀번호는 웹 API나 로그로 내보내지 않는다.

## 종료와 검증

모델 원본 자료나 실제 카메라를 사용하지 않는 전체 회귀 검증은
`PYTHON=/path/to/study-venv/bin/python bash deploy/dashboard/validate.sh`로 실행한다.
gcc/libpcap/OpenSSL 개발 파일과 debugfs/mke2fs가 필요하다. 단위·경계·sanitizer 검증을
개인 임시 폴더에서 수행하고 전용 카메라 VM을 조작하지 않는다.

양방향 실제 패킷 대조는 대시보드가 종료된 상태에서 별도로 실행한다.
`$PYTHON deploy/physical-camera/validate_nat.py --use-lab-camera`는 두 실제 영상 연결을 만들고,
각 클라이언트 NIC의 독립 tcpdump와 추출기를 대조한다. 개인 PCAP·CSV는 저장소 밖에 저장한다.
수집기 둘과 과도한 버퍼를 동시에 실행하면 128MiB 공유기에 메모리 부족을 일으킬 수 있다.
이 검증기는 중복 실행을 거부하고 단일 추출기와 제한된 참조 버퍼를 사용한다.

서버 터미널의 Ctrl-C는 이 실행의 PID/실행 파일을 대조해 추출기·탐지기를 종료하고
자신이 만든 HITL 테이블을 제거한다. 영상 디코딩은 멈추며 VM은 계속 켜져 있다.
강제 종료·호스트 장애 시에는 커널 TTL이 남은 차단의 복구 상한이다.
전용 VM까지 종료할 때만 `bash deploy/physical-camera/down.sh`를 실행한다.
다른 터미널에서는 `bash deploy/dashboard/stop.sh`로 이 상태 폴더의 서버만 정상 종료할 수 있다.
공유기 root 권한으로 읽고 쓰는 로컬 실습용 구현이므로 운영 의료망의 접근 통제를 대체하지 않는다.

```bash
"$PYTHON" -m pip install -r experiments/model_selection/requirements.txt
"$PYTHON" -m unittest discover -s deploy/dashboard -p test_console.py -v
"$PYTHON" -m unittest discover -s deploy/runtime -p test_detector.py -v
"$PYTHON" -m unittest discover -s experiments/model_selection -p test_export.py -v
python3 deploy/runtime/fuzz_smoke.py
# 읽기 전용 정상 운용 지속 관측 (영상·판정 집계만 개인 폴더에 저장)
python3 deploy/dashboard/soak.py --seconds 1800
# 다음은 실제 시험 수신자의 카메라 연결을 잠시 차단하는 명시적 통합 시험
"$PYTHON" deploy/dashboard/test_live.py --apply-lab-block
# 실제 benign OPTIONS 12연결 → 네이티브 연결 횟수 경고 → 승인 차단 → 영상 복구
"$PYTHON" deploy/dashboard/test_connection_review.py --apply-lab-block
```

`test_console.py`/`test_detector.py`/`test_export.py`는 sklearn/numpy/pandas도 필요하므로
[실험 환경](../../experiments/model_selection/requirements.txt)을 별도 venv에 설치한다.
`test_live.py`는 원격 시험 수신자의 영상만 차단하고 정상 영상 유지·수동 복구·TTL 복구를 검사한다.
실제 공격 탐지 성능 시험으로 해석하지 않는다.
`test_connection_review.py`도 비밀번호를 시도하지 않으며, 정상 모델 판정과 연결 횟수 규칙을 구분해 기록한다.

main `020ef5b`의 WBS 14 통신 학습기는 함께 보존했다. 그 `configs/profile_lab.json`은 원래 가상 실습망의
학습 결과다. 물리 카메라 프로필에는 자동 복사하지 않는다. 실제 카메라 주소가 그 학습기의
`10.0.0.0/16` 밖으로 분류되기 때문에 그대로 적용하면 정상 RTSP도 학습되지 않은 통신이 된다.

`STATE_DIR/results/`에 개인 측정 파일, `console/alerts.jsonl`과 `actions.jsonl`에 로컬 활동을 남긴다.
JSONL은 10MiB를 넘으면 한 개 이전 파일로 순환하며, 재시작 시 최근 활동 100개를 다시 읽는다.
방화벽 조회·조치는 상태 응답 잠금 밖에서 수행하며, 오래된 조회는 새 조치 상태를 덮어쓰지 않는다.
읽기 전송만 최대 한 번 재시도한다. 변경 요청은 재시도하지 않고 결과가 불명확하면
‘적용 확인 필요’로 남겨 공유기에서 다시 확인한다. 10초 넘게 새 조회가 없으면
마지막 확인 상태임을 표시한다. 전송 진단은 개인 `console/firewall_errors.jsonl`에 1MiB 단위로 순환한다.
관제 연결 자체가 끊기면 영상 표시는 마지막 확인 화면으로 바뀌고 새 대응 승인이 비활성화된다.
다시 연결하면 세션 인증도 재확인하며, 서버 재시작으로 만료된 세션은 보기 전용으로 돌아간다.
`CAPTURE_BUFFER_MIB`는 `build.sh`에서 인터페이스별 1~16MiB로 지정할 수 있다. 현재 기본값은
비교 실험 결과에 따라 [VALIDATION.md](VALIDATION.md)에 기록한다. 버퍼 확대로 무손실을 보장하지 않는다.

## 팀 확정 모델 경로

위 기본 경로는 기존 v3 비교 실험용이다. WBS 9 팀 확정 K=100 모델은
`deploy/integration/validate_headers.sh /private/input.bin`으로 빌드한 뒤
`deploy/integration/run_console.sh --demo`로 실행한다. 모델 디렉터리·경고 설정·바이너리를 함께 바꾸며
health 해시가 다르면 영상을 시작하지 않는다. main의 새 2회/1분 설정과 비교 실험의 3회/30분 설정을 혼합하지 않는다.
WBS 8 자동 대응 서비스를 대신 설치하지 않는다. [전체 계약과 남은 차이](../../docs/WBS_ALIGNMENT.md)를 확인한다.
읽기 전용 경로 확인: `python3 deploy/physical-camera/check_path.py` (네 단계 PASS와 VM 경유 RTSP 응답).
