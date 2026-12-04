# 카메라 인증·로그·ML·IP 차단 실습

물리 카메라 작업은 `physical-camera-nids` 브랜치에만 둔다.
정상 사용자 `10.0.40.10`은 개인 파일에 저장된 올바른 계정으로 연결한다.
시험 사용자 `203.0.113.50`은 **처음에는 연결하지 않으며 검은 화면**을 표시한다.
시험 계정은 화면에서 입력한 ID/PW만 사용한다. 정상 계정으로 자동 대체하지 않는다.

## 실제 처리 경로

1. 시험 VM이 원래 카메라 TCP 554로 접속한다. OpenWrt의 전용 NAT 규칙이 공유기 TCP 8554 인증 중계기로 보낸다.
2. 카메라가 실제 RTSP Digest 인증을 판정한다. 중계기는 요청·응답을 그대로 전달하고, 검증된 DESCRIBE 성공 전 PLAY/RTP를 거부한다.
3. OpenWrt가 `/tmp/medsec-auth/events.jsonl`에 출발 IP, 시도 ID, 메서드, RTSP 상태와 결과를 기록한다. 최초 401 challenge는 실패로 세지 않는다. Authorization 헤더·Digest response·비밀번호는 기록하지 않는다.
4. 관제 서버가 SSH로 새 로그를 수집한다. 화면의 **로그 추출**은 운영자 세션에서 OpenWrt 원본을 JSONL로 내려받는다. 파일은 약 2MiB 순환 제한이며 `/tmp`이므로 공유기 재부팅 후 초기화된다. 장기 감사 저장은 별도 구성해야 한다.
5. 실제 정상 인증 12개와 조용한 초기 상태 1개로 StandardScaler + OneClassSVM 기준을 만든다. 60초 실패 수·연속 실패·실패 비율·성공 수·challenge 수·시도 ID 수를 사용한다. 실패 3회 이상이고 모델 예측이 -1일 때 인증 ML ALERT를 생성한다. 단일 카메라 실험용으로, 독립 공격 정확도 평가 결과는 아니다.
6. 운영자가 경고의 **이 IP 차단**을 승인한다. `inet medsec_hitl`의 원래 카메라 목적지 prerouting(-110), gateway input/output(-10), forward(-10) 규칙으로 새로운 연결과 이미 열린 영상을 모두 차단한다. 정상 IP는 조치 대상에서 제외한다. TTL은 5~600초다.

팀 확정 main K=100 Flow 모델은 별도 참고 신호로 계속 실행한다. Flow 피처만으로 인증 실패를 관측했다고 주장하지 않는다. 자동 차단은 하지 않는다.

## 준비와 실행

기존 [물리 카메라 프로필](../physical-camera/README.md), 전용 router/admin/remote VM, 비공개 정상 자격 증명과 [팀 모델 통합 빌드](../integration/README.md)를 먼저 준비한다.

```bash
export PYTHON=$HOME/nids-lab/model-study/venv/bin/python
"$PYTHON" -m pip install -r deploy/dashboard/requirements.txt
bash deploy/auth/install_gateway.sh --install-lab
bash deploy/integration/run_console.sh
```

중계기는 OpenWrt procd 서비스로 설치한다. 설치기는 이 실습용 공유기 SSH 2223만 사용한다. UCI의 기존 `inside`와 `wan` 영역에 지정 클라이언트의 8554 입력만 허용한다. 원본 실습망, 임의 사용자 방화벽이나 conntrack을 비우지 않는다.
VM 중계기는 6시간 후 종료되므로 필요한 경우 전용 `deploy/physical-camera/start_viewers.sh`로 다시 시작한다.

`http://127.0.0.1:8765`를 열고, 개인 파일 `~/nids-lab/physical-camera/console/launch_url`의 일회용 링크로 운영자 열람 세션을 연다. 서버를 재시작하면 링크와 세션이 바뀐다.
카메라 ID/PW와 관제 운영자 세션은 서로 다른 인증이다. 운영자는 정상 영상을 볼 수 있지만 시험 영상은 시험 계정이 카메라 인증에 성공해야 열린다. 시험 쿠키는 HttpOnly/SameSite=Strict이며 IP 차단 시 폐기한다. 인증되지 않은 HTTP 요청에는 기존 JPEG 대신 검은 SVG를 보낸다.

왼쪽 정상/시험 영상 아래에서 로그와 경고를 보고, 오른쪽 터미널 형식 영역의 ID/PW 입력으로 실제 요청을 보낸다. 임의 셸 실행 기능은 없다. 틀린 계정으로 **같은 계정 3회 시험** → ALERT → IP 차단을 시연할 수 있다. 올바른 계정으로 성공한 뒤에도 같은 실패·차단 절차를 통해 이미 열린 시험 영상을 중단할 수 있다. 차단 해제 후에는 ID/PW를 다시 입력한다.

기준 모델은 비공개 `console/auth_baseline.joblib`(0600)에 보관·재사용한다. 경보나 실패 자료로 자동 재학습하지 않는다. 정상 계정·카메라 설정을 바꾼 뒤 재수집이 필요하면 서버 종료 후 이 개인 모델 파일을 별도로 보관하고 다시 시작한다.

## 검증

```bash
cd deploy/auth
"$PYTHON" -m unittest -q test_auth_gateway test_auth_model
cd ../dashboard
"$PYTHON" -m unittest -q test_console
```

실제 카메라·시험 IP의 방화벽을 조작하는 통합 검증은 새 관제 세션에서 별도로 실행한다.

```bash
"$PYTHON" deploy/auth/validate_live.py
```

검증은 초기 검은 화면, 실제 실패 1/3회, ML 경보, 사전 차단, 올바른 계정 허용, 별도 수신기의 사후 차단, 정상 영상 유지, 자격 증명 미노출을 확인한다. 종료 시 자신이 만든 차단을 해제한다. 비공개 결과는 `STATE_DIR/results/auth_acceptance.json`에 남기며 공개 집계는 [검증 결과](results/acceptance.json)에 보관한다.

기존 Flow 수집의 drop/late discard 한계와 과거 관측은 [이전 검증](../dashboard/VALIDATION.md)을 참고한다. 인증 중계 추가 후 과거 무손실 측정을 그대로 재사용하지 않는다. 다중 사용자 서비스, 원격 TLS 인증, 영속 감사 저장과 의료 현장 배포는 추가 검증이 필요하다.

화면 새로고침·정상 영상 재연결·운영자 세션 복구는 [오류 복구 안내](RECOVERY_GUIDE.md)를 따른다.

현재 구현의 [전체 구성도·아키텍처·토폴로지·인증 및 복구 흐름도](../../docs/architecture/README.md)를 함께 참고한다.
