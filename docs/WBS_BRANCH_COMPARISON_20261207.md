# WBS9·11 branch comparison — 2026-12-07 KST

공유 프로젝트 폴더의 **lab_8_profile/lab_8_profile.zip**(31,748bytes, 2026-12-05 05:18:45UTC)을 확인해 적용했다. SHA-256: `18d5393b64354098fdb011bc765eca0a4f810532f7d4df9f39b8d05988078947`. D:\Downloads의 24,482bytes ZIP은 이전 판이었다. 앞서 얻은 구버전 시험 결과는 별도 historical_old_zip.json에 보존했다. lab_8_v2.zip은 사용하지 않았다.

최신 확인 main은7f7fbd9다. 기존 로컬 main 작업 폴더를 바꾸지 않고 origin/main에서 공통 통합 브랜치를 만들었다. 두 브랜치의 확정 C 헤더·c/meta.json·alert_config 바이트는 main과 같다.

| 구분 | main에 반영할 공통 작업 | 실물 카메라 전용 작업 |
|---|---|---|
| 브랜치 | codex/wbs9-response-integration (검토용, main 직접 변경 없음) | physical-camera-nids |
| WBS9 | 고정 C 모델 → detector --response-jsonl → 최신 8번 responder. 7번 필터는 controller에서 한 번 | 실제 Flow ML 표시와 auth_rule 분리, 인증·운영자 승인 경로 유지 |
| 환경 | 가상 KIT camera10.0.30.21, 내부10.0/16, WAN eth1/CCTV eth2 | 실제 YI 카메라, eth6와 RTSP NAT/인증 중계 |
| 대응 | 관찰 기본값. 자동 등급 대응은 명시한 격리 시험에서만 실행 | 승인된 시험 IP/TTL 차단; 정상 사용자 영상 유지 |
| WBS11 | 가상 카메라의 FTP/Telnet 노출은 실습 구성 | 정상 영상 수신 중21/23 세 번 검사, 모두 연결 거부 |
| 격리 | 그룹230.0.0.3, SSH2224/HTTP8082, 원본을 복제한 네 VM | 기존 그룹230.0.0.2, SSH2223/HTTP8081, 별도 디스크 |

## 최신 공유본 실제 결과

- 계약/실행기 단위 검사14개 통과. 실제 OpenWrt 필터12개 조건 통과: 정상 초기화, 행동 변경 시 연속성, 출발지 분리,60초/61초 경계, 날짜·시간대 등.
- 실제 KIT 통합9개 검사 통과. 첫 공격 후보는 차단하지 않고, 위조 _qualified로 우회되지 않으며, Benign 뒤 연속 횟수가 초기화된다.
- 연속 조건을 채운 명시적 integration_fixture에 대해 시험 VM 연결 차단 / 관리자 연결 유지 / 수동 해제 후 시험 연결 복구를 확인했다. 이 입력은 ML 탐지 성과가 아니다.
- 라이브 패킷의 Flow 판정 **33개**가 controller에 모두 전달됐다(거부0개). Benign19개, 나머지는 모델 위험 분류였다. 해당 짧은 진단의 자동 조치 증가는 **0회**, 출발지별 시각 역전 관측은0건이다. 정상 TCP 점검과 VM 배경 통신으로 얻은 관측이며 독립 공격 정확도나 대표 오탐률은 아니다.
- 별도 기본 관찰 모드 검사에서도 ML 출력21개가 나왔지만 controller 입력 증가0·자동 조치0·잔여 hold0이었다.
- 설치된 controller/filter/setup/profile 파일과 native 실행 파일의 해시를 소스/SDK 빌드와 대조했다. 설정 마이그레이션 백업과 원본 KIT 전체 체크섬 일치도 확인했다.
- 구버전 진단에서는 정상 연결 점검 중 가상 카메라 자동 격리1회가 있었다. 이는 구버전 결과이며 최신 공유본 시험 결과와 섞지 않는다. 두 짧은 진단은 조건이 달라 개선율로 비교하지 않는다. 관찰 기본값은 독립 효과가 아직 검증되지 않은 모델을 바로 운영 조치에 쓰지 않도록 유지했다.

## 실물 카메라 WBS11

재부팅 후 전용 VM과 인증 서버를 복구했다. 정상 영상 프레임이 증가하는 동안 FTP21/Telnet23은 세 번 모두 명시적 연결 거부였고 웹80·RTSP554는 연결 가능했다. 카메라 펌웨어·Wi-Fi·계정·서비스 설정은 변경하지 않았다. HTTP 설정 조회는401이어서 저장된 서비스 플래그나 내부 daemon 프로세스까지 확인한 것은 아니다. 인터넷 노출, 카메라 전원 재시작 뒤 상태, 학교 핫스팟은 미검증이다.

## 그대로 서로 적용하면 안 되는 이유

8번 설치기는 자동 대응·명세 서비스를 시작한다. 그 정책은 KIT eth1/eth2 및10.0/16에 의존한다. 실물 카메라는 eth6, RTSP NAT와 로컬 인증 중계의 input/output 경로를 쓰므로 카메라 IP 추가만으로 같은 관측·차단이 되지 않는다. 카메라 전체 격리는 정상 시청도 중단시킬 수 있어 실물 카메라의 운영자 승인 경로를 유지한다. 반대로 실제 카메라 주소·계정·영상 UI·수동 방화벽 규칙을 공통 main 구성에 넣지 않는다.

## 완료 범위와 남은 판단

최신 공유본에는 alert_filter.uc, 최종 연속2회/60초/최소1건/빈 허용 목록, login_ports 설정과 업그레이드 기능이 있다. main 설정과의 preflight는 이제 통과한다. 이전 문서의 필터 부재·설정 불일치는 구버전 지적이며 현재 장애로 남겨 두지 않는다.

WBS9의 실제 입력 연결과 위 수용 검사는 확인했지만, 전체 run A/B 동일성·독립 공격 효과·장시간 자원·모든 시간 역전 상황을 증명하지 않는다. live 생산기는 출력 순서를 보존하며, 모든 미래 Flow가 출발지별 시각 순서로 종료된다는 보장은 없다. 시각 역전이 생기면 최신 controller의 clamp 동작 때문에 batch와 완전 일치한다고 주장하지 않는다. 팀 단발 RunB는 열거나 재평가하지 않았다. Off-profile은 알림이며 WBS16 새 단계 누적/수위표는 아직 별도 작업이다.

## 근거와 재현

- 공통 브랜치 deploy/integration/README.md: 빌드·복제 KIT 준비·시험·관찰/대응 명령
- 공통 deploy/integration/results/kit_acceptance_20261207.json, filter_contract.json, historical_old_zip.json
- 실물 브랜치 deploy/integration/results/v6/camera_services.json, vm_execution_proof.json
- 공통 소스: https://github.com/dodon7867-droid/medical-iot-lightweight-nids/tree/codex/wbs9-response-integration
- 실물 소스: https://github.com/dodon7867-droid/medical-iot-lightweight-nids/tree/physical-camera-nids
- 펌웨어 기본 서비스 설명: https://github.com/alienatedsec/yi-hack-v5 (기본값과 현재 설치 상태는 구분)

인증 정보·SSH 키·영상·원시 캡처는 Git에 올리지 않았다. main에 직접 push하거나 물리 카메라 브랜치를 병합하지 않았다.
