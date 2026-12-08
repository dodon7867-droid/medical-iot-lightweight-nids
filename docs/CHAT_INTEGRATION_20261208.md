# 추가 카톡 반영 및 브랜치 검증 (2026-12-08)

| 항목 | 공용 통합 브랜치 | 실물 카메라 브랜치 |
|---|---|---|
| 대상 | codex/wbs9-response-integration | physical-camera-nids |
| WBS9 GRO 보완 | 83556b7 포함, gro_ctl 복사·실행 검증 | 원본 C 보존 + GRO/GSO/TSO 해제·readback guard |
| WBS16 | 건식님 1d3945d 정책 통합, KIT 네 VM에서 검증 | 자동 격리 모듈 설치 안 함, 운영자 승인 HITL 유지 |
| 카메라 Off-profile | 3등급 가상 카메라 즉시 격리·해제 확인 | 실제 카메라의 별도 주소/eth6/프록시 구조이므로 자동 이식 대상 아님 |
| 외부 확산/유출 | 알림만, 내부 단계 누적 제외 확인 | 범용 Flow 출력은 RTSP 미검증 진단으로 표시 |
| 연속 2회 미달 | events.jsonl 보존, notify:false, qualified:false 확인 | 인증 규칙과 학습 인증 경보 출처·카운터 구분 |
| ML | 기존 main 세 C 헤드, 공격 정확도 별도 | 추가 RTSP 인증 LR, OpenWrt native C 추론 |

main 브랜치는 병합·수정하지 않았다. c/models 및 c/meta.json 원본도 동일하다.
공용 통합과 실물 변경은 각각 기존 draft PR3/PR2에 남긴다.

## 실제 확인

공용 KIT 통합 10개 검사와 카톡 정책/네트워크 5개 검사를 통과했다.
31개 실제 Flow 입력을 거절 없이 처리했고 해당 짧은 구간의 자동 조치는 0건이었다.
별도 observe 실행은 19개 판정을 출력했으며 controller 입력·자동 조치 증가는 없었다.
정책 검사는 명시적인 fixture 입력을 사용했으며 ML 공격 정확도 실험이 아니다.
카메라 격리는 가상 카메라의 응답도 막아 KIT 관리자·외부의 카메라 접속이 모두
중단됐고, 해제 뒤 둘 다 복구됐다. 이를 실물 시연의 정상 영상 보호 정책과 혼동하면 안 된다.

실물에서는 GRO만 꺼도 Pkt Len Max=32768이 관측됐다. 송신 GSO/TSO도 해제한
새 수집에서는 해당 TCP payload 길이 특징이 1448 이하로 내려왔다.
readback이 모두 off가 아니면 수집을 거부한다. 카메라 펌웨어나 노트북 NIC는 변경하지 않았다.
작은 관측 표본이며 전체 packet-loss/CPU 성능의 개선을 측정한 결과가 아니다.
기존 Flow 모델의 정상 영상 Exfiltration 오분류는 남아 있다. 입력 분할 교정만으로
RTSP 분류 정확도가 검증된 것으로 표현하지 않는다.

RTSP 인증 전용 모델의 최초 holdout은 정상 경보 오탐0/6, 추측 탐지5/6,
불확실3/12였다. 정상 중2건과 공격 중1건이 불확실이었다. 횟수만 학습한 LR과
동일한 혼동 행렬이므로 추가9피처의 우월성은 미입증이다. 현재 설정에서도 오타 후 성공은
typical, 잘못된 비밀번호6회는 guessing_pattern으로 다시 확인했고 정상 영상은 유지됐다.
기존 holdout을 다시 학습하거나 기준값을 바꾸지 않았다.

## 근거

- 공용: deploy/integration/results/kit_acceptance_wbs16_20261208.json
- 공용: deploy/integration/results/wbs16_policy_acceptance_20261208.json
- 실물: docs/results/physical_offload_20261208.json
- 실물: experiments/rtsp_auth_v5/results/report.json, live_smoke.json

실물 dashboard 회귀48개와 공용 preflight 회귀6개를 통과했다.
공용 정책 변경의 전체 33/8개 upstream 검사 묶음을 재수행한 것으로 주장하지 않는다.
기존 capture drop3.24%는 이전 측정값이며 이번 offload 변경 뒤 재측정하지 않았다.
학교 핫스팟 실증, 신규 카메라·환경의 탐지 정확도, 전체 CPU/drop 검증은 남아 있다.
