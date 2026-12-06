> 2026-12-07 update: this is a historical 2026-12-04 snapshot. See [current branch comparison and actual KIT integration](WBS_BRANCH_COMPARISON_20261207.md). A newer shared ZIP with the final WBS7 filter has now been obtained and tested; earlier local-ZIP gaps are historical.

# WBS 2.0/2.1 alignment — 2026-12-04

물리 카메라 작업 브랜치는 **physical-camera-nids**다. main에는 직접 커밋·push·PR 병합하지 않는다.
main의 확정 결과는 이 브랜치로 가져오며 실험 후보와 팀 확정 모델을 구분한다.

## 기준 자료와 담당

- 로컬 `2차 기획 작업 안내 (Copy).html`의 최신 카드와 전달받은 `lab_8_profile.zip`을 확인했다.
- WBS 파일 이름은 2.0이지만 본문은 2.1 번호 체계다. 번호 대응 탭의 옛 담당과 현재 일정표를 혼동하지 않는다.
- 민우: 9 탐지기 통합, 11 실물 카메라 검증, 17 결과 그림·노트북.
- 해찬: 12 영어 발표 HTML와 관제 대시보드, 19 최종 산출물.
- 건식: 8 등급별 대응, 16 단계 누적, 18 녹화. 도훈: 13 최종 모델, 14 명세층, 15 통합 시험.
- 기존 번호 10/11/13/14/15/16/17/19/20은 각각 새 번호 13/15/17/18/19/11/10/14/16에 대응한다.

## 확정 모델과 실험의 분리

팀 확정 모델은 main `6806f8d`에서 재학습된 K=100의 `c/models/tree_*.h`다.
최종 확인 main `7f7fbd9`의 노트북 후보는 확정 헤더를 자동 교체하지 않는다.
`deploy/integration/models`는 이 헤더를 수정하지 않고 연결하는 class-only ABI다.
확률 -1은 제공되지 않음을 뜻하며 보정 확률로 해석하지 않는다.
`deploy/runtime/models`의 v3는 별도 비교 실험이며 팀 확정 모델로 바꿔 부르지 않는다.

공식 경고 설정은 `configs/alert_config.json`: 연속 2회, 출발지+행동, 1분, 최소 1건, 허용 목록 없음.
기존 실험의 3회/30분은 `deploy/runtime/alert_config.json`에 따로 고정했다.

## 9번 입력 계약

`detector --response-jsonl`은 stdout에 `ts,src,dst,dport,proto,label,why`만 출력한다.
정상 Benign도 보존하고 같은 초·역순 시각도 입력 순서대로 한 Flow에 행동 하나를 한 번만 전달한다.
stage > flood > guess 우선순위를 유지하고 Reconnaissance를 Recon, 두 guessing 라벨을 Login guess로 바꾼다.
이 모드에서는 7번 필터와 연결 횟수 규칙을 적용하지 않는다. 대응 모듈이 한 번만 처리해야 한다.
stderr는 진단 로그이며 `why`는 실제 float32 입력 숫자 최대 8개다.

검증된 대응 모듈에서만 `추출기 | detector --response-jsonl | /opt/nids-response/responder`로 연결한다.
현재 전달 ZIP에는 profile 층은 있지만 `alert_filter.uc`가 없고 config의 alert_grouping은 비활성이다.
또 기기표에는 가상 카메라 10.0.30.21만 있고 물리 카메라 192.168.219.184는 없다.
README에 설명된 후속 필터 판과 실제 ZIP이 다르므로 `preflight_response.py`는 이 차이를 실패로 보고한다.
이 설치기는 실행하지 않았다. 설치 대상 SSH 2222 기본값도 물리 프로필 2223과 다르다.
물리 카메라는 10.0/16 밖이어서 controller의 internal() 가정도 추가로 맞춰야 한다.
독립 로컬 HITL 콘솔은 승인한 remote→camera TCP554만 조치하며 이 자동 대응 모듈의 완성본을 뜻하지 않는다.

## 11번과 Plan A/B

실제 카메라의 RTSP/H264 수신과 두 VM→공유기→카메라 경로를 확인했다.
카메라의 현재 펌웨어 버전을 확인하지 않고 재설치하지 않는다. 이미 RTSP가 동작한다.
물리 시험은 분리 브랜치·VM·디스크에서만 하며 원본 실습망을 바꾸지 않는다.
RTSP 연결 횟수는 인증 실패 횟수가 아니며 정상 OPTIONS burst를 비밀번호 공격 성공으로 부르지 않는다.
새로운 통합·영상 연속성 시험의 실패도 남긴다. Plan A 최종 확정이나 팀 완료 상태를 대신 선언하지 않는다.

## HTML 전달 계약

영어 발표 HTML의 전체 제작 담당은 해찬이다. 이 브랜치는 확정 헤더의 자원 자료와 표·그림,
JSONL 입력 및 대응 모듈 이벤트 계약을 제공한다. 기존 한국어 실습 콘솔과 발표 자료를 혼동하지 않는다.
발표 자료는 plan B로 열리고 live 스위치로 전환한다. 영상은 별도 VLC, 실시간 기록은 relay로 전달한다.
Plan B에는 실제 녹화·events.jsonl·recStart/recEnd 두 시각이 필요하다. 예시 기록을 실제 탐지 성과로 쓰지 않는다.
Off-profile은 명세 밖이라는 알림이며 곧바로 공격 단계나 차단으로 바꾸지 않는다.
정상 관리 Telnet도 명세 밖일 수 있다. 결과 TBD는 run B와 통합 결과가 오기 전까지 비워 둔다.

## 남은 자료와 결정

run A/B v2 Flow의 드라이브 위치를 추가로 확인했다. run B 본문은 열거나 평가하지 않았다.
최종 평가 담당과 단발 평가 약속을 보존하며 옛 clock-offset을 적용하지 않는다.
필터가 합쳐진 실제 대응 모듈, 최종 대응 수위, 물리 IP/등급/명세 매핑을 확인한 뒤 자동 대응 연동을 검증한다.
캡처에 나온 카톡 보고는 자동 전송하지 않는다. 공유할 수 있는 근거 파일을 준비한다.
