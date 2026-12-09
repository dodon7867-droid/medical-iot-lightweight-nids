# 최종 발표와 시연 환경 안내

## Current demonstration controls

The physical authentication count rule has been removed from event generation and the monitor. Failure counts remain audit/model features, and the laboratory request-rate limit remains a resource bound; neither is an alert rule. If the qualified authentication model is unavailable, no count-rule fallback creates an alert.

Slide six now offers **Camera access** and **Repeat ML scenarios** in the same page. Switching preserves the scenario workspace. Select 03/06 (Stage), 04 (Flood) or 05 (Guess), then press Enter or **Run again**. Each explicit run re-infers saved feature rows using the native C detector inside the disposable OpenWrt VM and records a distinct REPLAY run. Repeat 04 to compare two executions. Inspect the event evidence or the recorded-trend appendix. This is genuine model execution on saved inputs, not a fresh physical-camera attack or a new accuracy evaluation. Old connection-count example 02 is retired from the visible workflow; device-profile policy examples remain separate.

The real camera authentication model remains available under Camera access. It consumes current RTSP audit episodes and supports operator-approved selective response. The separate virtual KIT's team response policy has not been rewritten as an ML model.


발표용 HTML의 8장 흐름과 종이 배색을 유지하면서 실물 카메라 시연을 같은 영어 화면에 연결했다. 발표의 핵심은 **의심 접근을 근거에 따라 제한하면서 정상 모니터링을 유지하는 운영 서비스**다. 모델 성능 순위만을 결론으로 삼지 않는다.

## 먼저 열어 볼 곳

준비된 노트북에서 통합 서버를 시작한 뒤 다음 주소를 연다.

| 목적 | 주소 |
|---|---|
| 시작 화면 | `http://127.0.0.1:8883/` |
| 발표 1장부터 | `http://127.0.0.1:8883/nids-presentation.html?environment=physical#slide-1` |
| 같은 디자인의 실물 모니터 | `http://127.0.0.1:8883/live-console` |
| 가상 KIT 대시보드 | `http://127.0.0.1:8883/nids-presentation.html?environment=virtual#slide-6` |
| 실제 가상망 요청 발생 | `http://127.0.0.1:8883/virtual-probe` |
| 상세 운영·복구용 기존 한국어 화면 | `http://127.0.0.1:8883/camera-console` |
| 브라우저용 안내 | `http://127.0.0.1:8883/guide` |

`127.0.0.1`은 이 노트북 자신이다. 팀원 PC나 교수님 PC에서 이 주소를 열어도 우리 노트북으로 연결되지 않는다. 외부에서 볼 최종 녹화 영상은 별도의 공유 URL을 고정해서 발표자료에 추가해야 한다.

## 세 가지 사용 수준

### 발표 내용만 검토

저장소를 받은 뒤 Python 3으로 다음을 실행한다. VM과 카메라 없이도 정적인 발표 내용과 최종 평가 표를 볼 수 있다. 실제 서비스가 없으면 모니터는 연결 불가로 표시하며 영상을 꾸며 내지 않는다.

```bash
python presentation/doctor.py --profile slides
python presentation/start_integration.py
```

Windows에서는 `presentation/통합 대시보드 시작.cmd`를 사용할 수 있다. 시작기는 통합 웹 서버만 띄운다. VM, 카메라 계정, SDK를 설치하는 명령이 아니다.

### 준비된 노트북에서 시연

1. 노트북과 카메라를 같은 허용된 Wi-Fi에 연결한다. 카메라 주소가 달라지면 먼저 Windows와 WSL에서 실제 RTSP 401 응답을 확인한다.
2. WSL의 `physical-camera-nids` 체크아웃에서 카메라 주소를 적용한다. 이 과정은 전용 관제와 사용자 VM을 재시작할 수 있다. 집·핫스팟의 이전 프로필은 보존한다.

```bash
cd ~/medical-iot-lightweight-nids-physical-camera
read -r -p 'Current camera IPv4: ' CAMERA_IP
python3 deploy/physical-camera/network_switch.py --camera-ip "$CAMERA_IP"
# 인증 요구 응답이 확인됐을 때만 적용
python3 deploy/physical-camera/network_switch.py --camera-ip "$CAMERA_IP" --apply
bash deploy/integration/run_console.sh
```

3. 관제는 WSL의 루프백 8765, 통합 화면은 8883을 사용한다. 새 관제 시작 시 발급된 **비공개 운영자 링크**를 통합 주소로 열거나, 기존 `운영자 복구 코드 복사.cmd`와 화면의 `Connection & recovery`를 사용한다.
4. 정상 영상이 실제로 움직이고 시험 영상은 인증 대기인지 확인한다. 보기 전용 상태에서는 정상 영상과 승인 버튼이 잠긴다.
5. 아래 시연 순서를 실행한다. 오래된 경보와 새 시도는 시각과 출처로 구분한다. 상태 새로고침은 로그·차단을 지우지 않는다.

### 새 PC에 환경 구성

복제만으로 전체 실물 시연이 실행되지는 않는다. WSL/Linux, QEMU, 팀의 VM 이미지, OpenWrt SDK, 빌드 결과, 영상 디코더와 사설 계정 설정이 필요하다. [영문 재현 절차](REPRODUCTION.md)의 준비 목록을 먼저 확인한다. VM 이미지는 팀의 승인된 공유 경로에서 받으며 저장소에 개인 디스크와 키를 올리지 않는다.

## 환경을 혼동하지 않기

| 구분 | 실물 경로 | 가상 KIT 경로 |
|---|---|---|
| 장치 | 실제 RTSP 카메라 1대 | KIT 카메라 VM의 HTTP fixture |
| 사용자 | 정상·시험 사용자 VM | 별도의 정상·시험 VM |
| 로그 | 카메라의 실제 RTSP 응답을 OpenWrt가 기록 | KIT 탐지·연결·프로파일 이벤트 |
| ML | 기존 3개 Flow 모델 + 별도 9특징 인증 모델 | 기존 Flow 모델의 실제 패킷 관측 또는 저장 특징 재추론 |
| 주요 조치 | 신선한 인증 ML 경보를 검토한 운영자의 시험 IP 차단 | WBS16 단계·등급·프로파일 정책 |
| 카메라 출발 Off-profile | 이번 실물 시연의 공격 시나리오가 아님 | 카메라 격리로 이어질 수 있음 |
| 영상 설명 | 실제 디코딩된 영상 | HTTP 수신 성공은 영상 재생이 아님 |

실물 방화벽은 노트북 안에서 OpenWrt를 **경유하도록 구성한 VM 경로**를 제어한다. 같은 Wi-Fi의 모든 다른 장치 트래픽을 노트북이 자동 통제하는 구조는 아니다. 실제 운영망에서는 대상 통신이 방화벽을 지나도록 토폴로지를 구성해야 한다.

## 시연 순서

1. 정상 영상 수신, 시험 검은 화면, 활성 차단 상태를 확인한다. 이전 시연의 시험 영상이 남아 있으면 `Connection & recovery` → `End trial viewing session`으로 시험 세션만 종료한다. 로그·정상 영상·IP 차단은 유지된다. 잘못된 새 인증이 별도로 성공했던 RTSP 세션까지 종료시키는 것은 아니다.
2. 시험 입력칸에 의도적으로 잘못된 계정을 넣고 `Try this account 6×`를 누른다. 서버의 기존 제한을 지키는 **3회씩 두 배치**다. 자동으로 반복 공격하지 않는다.
3. OpenWrt 로그의 `Authentication rejected`를 확인한다. 첫 401 challenge는 비밀번호 실패가 아니다.
4. 10초 idle 구간이 끝난 뒤 `Authentication ML alert`와 `OpenWrt native C`, 실제 점수·임계값·실패 특징을 확인한다. 횟수 규칙 경고는 생성하지 않는다.
5. 화면의 lab cooldown이 끝나면 올바른 계정으로 `Attempt access`를 누른다. 경보가 존재해도 올바른 인증은 영상 접근을 허용한다. 아직 운영자가 차단하지 않았기 때문이다.
6. 새 ML 경보를 검토하고 `Approve trial IP block` → 사유 확인 → 승인한다. 실제 방화벽 확인을 기다린다. 시험 영상이 멈추는 동안 정상 프레임은 계속 증가해야 한다.
7. `Release trial IP`를 승인하고 다시 올바른 계정으로 인증한다. 시험 영상이 돌아오는 것을 확인한다.

영상·계정·복구 코드가 보이는 준비 과정은 녹화 전 처리한다. 카메라 ID도 기본 마스킹한다. 모니터는 계정과 비밀번호를 URL이나 브라우저 저장소에 보관하지 않는다.

## 왜 조건문만으로 만든 시연이 아닌가

* 인증 실패 횟수 규칙 경고는 제거했다. 실패 횟수는 로그와 ML 특징으로만 사용하며 기록 재생으로 실물 차단 승인을 활성화하지 않는다.
* 인증 모델은 실제 카메라 인증 결과를 구간으로 모아 9개 특징을 만들고, OpenWrt의 C 로지스틱 모델에서 점수를 얻는다. 특징 집계와 영상 디코딩은 노트북에서 실행한다.
* 모델은 자동으로 차단하지 않는다. 정상 사용자 보호와 승인·TTL·커널 재확인을 통과한 조치만 수행한다.
* 기존 Flow 모델이 비밀번호 시도를 lateral movement로 분류할 수 있는 문제를 일반적으로 해결했다고 주장하지 않는다. 트래픽 패턴과 인증 의미를 분리한 것이 이번 확장의 핵심이다.
* 작은 통제 실험의 holdout과 기능 시험은 실제 공격 정확도나 병원 현장 성능의 증거가 아니다. 9특징 모델이 횟수 기반 기준모델보다 우월하다는 결론도 내리지 않았다.

## 오류와 복구

| 증상 | 확인할 것 |
|---|---|
| 정상 영상도 검은 화면 | 운영자 세션 → 카메라 전원/IP → VM 경로 → `Reconnect normal viewer` |
| 시험 영상을 처음의 검은 화면으로 돌리기 | 운영자 상태에서 `Connection & recovery` → `End trial viewing session`; 진행 중인 인증은 먼저 끝나야 함 |
| 시험 영상이 계속 검은 화면 | 실제 카메라 계정, 인증 로그, 활성 시험 IP 차단 여부 |
| 경보는 있지만 승인 비활성 | 운영자 세션, 신선한 `auth_model` 경보인지, 정상 IP 보호·조치 범위 |
| 모델 결과가 바로 안 나옴 | 마지막 요청 뒤 10초 idle과 OpenWrt 처리·로그 전달 시간 |
| 승인 응답이 지연됨 | 재클릭하지 말고 상태를 새로고침하여 실제 커널 상태부터 확인 |
| VM은 살아 있는데 영상 중계가 멈춤 | 중계의 6시간 기한 확인. 소유한 관제를 재시작하면 준비 점검이 복구를 시도함 |
| 핫스팟에서 노트북이 다른 Wi-Fi로 돌아감 | 실제 SSID 유지, 호환성 모드의 보안 방식과 저장 프로필 일치 여부 |
| 가상 시나리오는 뜨지만 실제 공격이 없음 | 저장 특징 재추론인지 확인. `/virtual-probe`의 고정된 실제 요청과 구분 |

## 발표 분담과 남은 결정

WBS 9·11·17의 통합·실물 검증·도표를 WBS 12·19 발표자료와 연결하는 전달본이다. WBS 13 최종 Run B, WBS 15 KIT 통합시험, 실물 확장 시험은 서로 다른 근거다. WBS 16 정책 설명을 맞추고, WBS 18 녹화 경로를 팀에서 확정해야 한다.

권장 핵심 시연은 실물 인증·ML·선택 차단 한 경로다. 가상 KIT의 확산·유출과 기록 트렌드는 별도 근거·부록으로 둔다. 최종 녹화 URL, 학교 실제 장소 리허설, 이해관계자 의견과 운영비 검증은 남아 있다. 팀원에게 메시지는 자동 전송하지 않았다.
