MedSec 통합 시연본 (2026-12-08)

기존 원본은 original/nids-dashboard에 보존했습니다. integrated/nids-dashboard만 수정했습니다.
현재 PC 시작: 통합 대시보드 시작.cmd
통합 포털 http://127.0.0.1:8883/
실물 전체 http://127.0.0.1:8883/camera-console
실물 발표 http://127.0.0.1:8883/nids-presentation.html?environment=physical#slide-6
가상 발표 http://127.0.0.1:8883/nids-presentation.html?mode=live#slide-6
피드백 http://127.0.0.1:8883/guide 또는 발표_피드백_및_통합결과.html

1. 물리 서버8765와 기존 실물 3VM을 유지합니다. 통합8883 / 가상중계8884 / 새 가상4VM SSH31982~31984.
2. 물리 화면은 운영자 세션이 필요합니다. 새 브라우저는 기존 운영자 복구 코드 복사.cmd와 연결·복구 메뉴를 사용합니다.
3. 기존7개 시나리오 버튼은 저장 특징값 재생입니다. [REPLAY] 표시와 원본시각/IP를 확인하세요.
4. /virtual-probe는 고정된 시험VM→가상카메라 실제 요청을 보냅니다. 12회 TCP연결은 비밀번호 시험이 아닙니다.
5. 실제 ML 출력은 observe. 독립 프로파일/연결 정책은 활성. WBS16 단일단계 반복은 알림만이 정상입니다.
6. 실물 추가 인증모델은 10초 idle 후 OpenWrt C에서 추론합니다. 경보와 차단은 별개이고 운영자 승인 후 적용합니다.
7. 녹화 중 ID 마스킹을 확인하세요. 통합 다운로드는 ID 마스킹, 원본8765 다운로드는 로컬 운영자 전용입니다.
8. VM이미지·비밀계정·SSH키·세션토큰은 이 ZIP에 없습니다. 학교 환경과 공식 run B 결과는 main 822c259에서 수령 확인했습니다. 남은 과제는 결과 해석·발표 반영·원본 영상/로그 인수입니다.
9. 재부팅 후 가상망은 snapshot을 다시 구성해야 합니다. lab/dashboard_lab.py down→up, lab/setup_live.py, 가상 중계 순서입니다.
10. 전체 피드백/5분구성/담당과 남은 일은 integration-guide.html 참조. main으로 물리 코드를 병합하지 않습니다.
