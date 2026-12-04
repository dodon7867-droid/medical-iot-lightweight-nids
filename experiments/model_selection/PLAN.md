## Material Passport

- Origin Skill: experiment-agent
- Origin Mode: run
- Origin Date: 2026-12-04T00:40:00+09:00
- Verification Status: UNVERIFIED
- Version Label: model_study_v1

## 비교 실험 사전 기준

사용자는 2026-12-07 07:00 KST까지 프로젝트 범위의 실험·코드 변경·검증을 승인했다.
원격 main 기준은 ed55813, 원본 CSV SHA256은
8e9d838eb0a06f1a1c08f5d4a36b07fb9c11af7e81b6c8bf9dc59bceea3cfa94다.

원래 main의 전처리·라벨 재정의와 56/14/30 분할을 공통 사용한다.
기존 분할은 capture/label/attacker별 시간순이며 새로운 장비·세션의 독립 검증을
보장하지 않는다. 학습/검증 시간 중첩, 같은 초 경계, 중복 피처 벡터 비율도 기록한다.
공개 테스트 세트는 기존 main에서 이미 보고됐으므로 새로운 미공개 테스트라고 부르지 않는다.

후보는 7개와 32개 피처 각각에서 DT(depth 4/6/10, leaf 5 또는 20),
RF(16·32 trees), ExtraTrees(16·32 trees), log1p+표준화 LogisticRegression이다.
세 탐지기는 기존 flood/guess/stage 정의와 최종 가중치를 유지하고, 각 후보를 train에만 fit한다.
소수 클래스 표본 수와 재현율의 Wilson 95% 구간을 함께 보고한다.

모델 선택은 validation에서만 한다. 기준 DT7 depth10/leaf5 대비 flood 재현율을 유지하고,
guess/stage 재현율 손실 0.5%p 이하, 각 공격 클래스 탐지 재현율 손실 2%p 이하,
stage macro-F1 손실 1%p 이하를 허용한다. 각 탐지기의 후보를 조합해 정상 flow의
union FPR을 최소화한다. 최저 FPR의 0.05%p 이내면 더 작은 배포 모델을 선호한다.
모델 정적 저장공간 추정 상한은 512 KiB이며 최종 C 빌드와 실제 OpenWrt에서 다시 검증한다.

선택 후에만 train+validation으로 다시 fit하고 공개 test를 평가한다.
Python/C의 입력 float32·분기·숲의 평균 leaf probability를 보존하고 예측 일치를 확인한다.
실제 카메라 정상 트래픽은 외부 운용 오탐 검증으로 구분한다. 공격 데이터로 오인하거나
모델 자동 차단을 활성화하지 않는다. Run A/B는 확보 여부를 명시한다.

원본·모델 pickle·개인 Flow는 ~/nids-lab/model-study/에 보관하고 공개 저장소에는
코드, 설정, 집계 성능·배포 모델만 반영한다. 환경은 Python3.10, numpy2.2.6,
pandas2.3.3, sklearn1.7.2로 원래 main의 Python3.12 핀과 다름을 기록한다.
각 실행은 로그·PID·시간 제한으로 모니터링하며 이미 끝난 후보는 재실행하지 않는다.

## 기록된 프로토콜 변경

위 원래 v1 계획은 보존한다. v1 공개 test 악화 이후 v2는 개발 70% 안의 세 expanding fold를
사용하도록 변경했다. test가 이미 노출된 뒤의 적응적 개발이므로 독립 확증 실험으로 부르지 않는다.
각 변경 시점의 선택 lock과 부정적 결과는 results/v1, results/v2에 보존했다.

2026-12-04 04:06 KST의 v3 lock은 양방향 수집을 통과한 정상 camera-A에서
v2 Guess의 오탐을 진단한 뒤 작성했다. Guess만 원래 k7 DT10으로 되돌리고 나머지 head는 유지한다.
기존 개발 fold의 공격·크기 gate를 유지하고 공개 test 평가 전에 후보를 고정했다.
camera-A는 이 선택에 사용된 개발 자료이며 독립 평가가 아니다.

camera-B는 이후에 새로 시작하는 1,800초 정상 운용 구간이다. 사전 기준은 카메라 Flow ≥20,
새 필터 경고 0, 구간 중 재연결 0, 제어 상태 오류 0이다. 오류가 나면 엄격한 수용은 실패로 남긴다.
준비 단계의 연결 재시도와 구간 내 재연결은 분리한다. 이 자료로 모델을 다시 조정하지 않는다.
원래 RunB 공격 holdout과 구분하며 공격 정확도 검증으로 쓰지 않는다.
선택 lock, acceptance JSON, 원래 관찰 report를 함께 보존하고 공개된 기준을 사후 완화하지 않는다.
