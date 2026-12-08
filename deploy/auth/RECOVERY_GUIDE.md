# 화면·운영자·정상 영상 복구

상태 표시는 1초마다 갱신한다. 오른쪽 위의 **마지막 수신** 시각으로 실제 응답 여부를 확인한다. 응답이 지연되면 8초 후 연결 중단을 표시한다.

| 증상 | 조치 | 결과 |
|---|---|---|
| 수치가 오래됐거나 화면 상태가 의심됨 | 상단 **상태 새로고침** | 진행 중인 오래된 조회를 취소하고 세션·서버 상태·영상을 다시 조회한다. 로그·경보·차단을 지우지 않는다. |
| 정상 영상이 검고 ‘보기 전용’이라고 나옴 | **연결·복구 → 운영자 세션 복구** | 이 PC의 `MedSec_Final/운영자 복구 코드 복사.cmd`를 실행하고 복구 창에 붙여넣는다. 복구 도우미는 코드를 클립보드에만 복사한다. |
| 운영자 세션인데 정상 영상만 멈춤 | 정상 카드의 **정상 영상 다시 연결** | 저장된 계정으로 실제 인증을 확인하고 정상 수신기만 재시작한다. 시험 영상 인증·실패 로그·ML 기준·IP 차단을 유지한다. |
| 카메라 ID/PW를 바꾸었거나 정상 계정 오류 | **연결·복구 → 정상 카메라 계정 수정** | 실제 카메라 인증 성공 후에만 개인 계정 파일을 0600으로 교체하고 영상을 연결한다. 잘못 입력하면 기존 계정과 수신기는 유지한다. |
| 관제 서버 응답 없음·화면 접속 불가 | `MedSec_Final/관제 서버 시작.cmd` 실행 | 서버를 전면 실행한다. 실행 창은 열어 둔다. 이미 실행 중이면 중복 실행하지 않는다. |
| 정상 영상 연결 오류가 계속됨 | 카메라 전원·네트워크, 전용 router/admin/remote VM 확인 | 아래 실습 환경 복구 절차를 따른다. VM 중계기는 시작 후 6시간 동안만 유효하다. |
| 예전 운영자 링크가 만료됨 | 오류 페이지에서 **관제 화면으로 이동해 세션 복구** | 새 복구 코드로 운영자 세션을 다시 연다. |

**새로고침과 정상 영상 재연결은 초기화 기능이 아니다.** IP 차단을 해제할 때는 경고 카드에서 운영자가 별도로 승인한다. 시험 영상은 시험 계정 인증 또는 차단 해제만으로 자동 열리지 않으며 필요한 경우 ID/PW를 다시 입력한다.

## 운영자 복구 코드

운영자 복구 코드는 카메라 인증과 별도의 로컬 운영자 자격 증명이다. 서버 시작 시 비공개 `STATE_DIR/console/recovery_code`에 새로 만들며, 복구에 성공하면 코드와 운영자 브라우저 세션·CSRF 토큰·일회용 링크를 교체한다. 기존 운영자 탭은 다시 인증해야 한다. 시험 사용자 쿠키와 카메라 연결은 바꾸지 않는다.

코드는 API 상태·로그·저장소에 노출하지 않는다. 복구 요청은 같은 출처의 화면 토큰이 필요하며, 잘못된 코드는 분당 5회로 제한한다. 도우미는 Windows 사용자 자신의 WSL 개인 파일을 읽는다. `Copy-OperatorRecovery.ps1 -CheckOnly`는 클립보드를 바꾸지 않고 서버와 개인 코드의 존재만 검사한다.

## 서버·VM이 종료된 경우

서버 시작 도우미는 **이미 준비된 실습 VM**을 사용한다. 재부팅으로 VM까지 꺼졌으면 WSL의 전용 저장소에서 다음 순서로 준비한다. 기존 물리 카메라 프로필과 팀 모델 빌드가 남아 있다는 조건이다.

```bash
cd ~/medical-iot-lightweight-nids-physical-camera
bash deploy/physical-camera/up.sh router
bash deploy/physical-camera/apply.sh
bash deploy/physical-camera/start_viewers.sh
bash deploy/auth/install_gateway.sh --install-lab
bash deploy/integration/run_console.sh
```

전체 실습 환경 복구는 수신 VM과 중계기를 재시작하므로 일시적으로 두 영상이 끊긴다. 서버를 종료·재시작하면 메모리상의 시연 카운터·경고·세션이 새로 시작하고, 서버가 만든 임시 차단도 정리한다. 실행 중인 환경에서 단순 표시 오류를 해결할 때는 먼저 화면의 새로고침 또는 정상 영상 재연결을 사용한다. OpenWrt 원본 인증 로그는 공유기 `/tmp`에 남아 있지만 공유기를 재부팅하면 사라지므로 필요한 로그는 미리 추출한다.

정상 계정 변경 후 인증 ML 기준을 재수집할 필요가 있으면 [인증 안내](README.md)의 개인 기준 모델 보관·재학습 절차를 따른다. 계정 수정만으로 기준 모델을 자동 재학습하지 않는다.

## 검증

- `deploy/dashboard/test_recovery.py`: 복구 코드 검증·회전·시도 제한, 이전 쿠키 폐기, 영상 복구 권한, 잘못된 계정 보존, 시험 수신기·차단·경고 유지, 느린 요청 중 상태 응답 검증.
- `node deploy/dashboard/test_recovery_ui.cjs`: 강제 새로고침의 이전 조회 취소, 오래된 세션 응답 무시, 요청 제한 시간 검증.
- `deploy/auth/validate_recovery.py`: 실제 카메라에서 차단 유지 중 재연결·계정 수정·세션 복구를 검증한다. 개인 결과는 `STATE_DIR/results/recovery_acceptance.json`에 보관한다.

초기 버전은 JavaScript 문법·요청 취소와 실제 HTTP/카메라 동작으로 검증했다. 2026-12-09에는 통합 게이트웨이의 운영자 화면에서 정상 실제 영상, 인증 전 시험 화면, 정상 IP 차단 보호 상태를 추가 시각 검수했다.

## Overnight viewer relay expiry

Viewer relays are bounded to six hours. QEMU guests may remain alive after the relay processes stop. A console restart now checks both RTSP relays after acquiring the console ownership lock. If the camera still returns an authentication challenge, the checkout is the physical-camera branch, and all three dedicated VM PIDs are verified, it restarts the two viewer guests and waits for their authentication challenges. Healthy viewers are untouched. Camera credentials are never sent by this preflight; password checks remain at the normal authentication gateway.

If expiry occurs while the console is already open, stop and restart the owned console via `deploy/integration/run_console.sh`, then reopen the newly issued private operator link. A camera/network failure is reported without blindly restarting VMs. The normal-reconnect button only reconnects its decoder; it does not restart guests. Log and model evidence is not cleared by this recovery procedure.
