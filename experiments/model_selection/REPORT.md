# 모델 비교와 실험용 배포 결과

## Material Passport

- Origin Skill: experiment-agent (ARS-Codex)
- Origin Mode: run
- Origin Date: 2026-12-04 KST
- Verification Status: 계산·C 일치·OpenWrt 실행 검증 완료; camera-B 재부팅 중단, 독립 공격 일반화 미검증
- Version Label: model_study_v3

기준 main은 `ed558134339f3b040e3189030dc677e5df36f4a2`다. 이 비교의 선택 모델은
**Flood ExtraTrees16, Guess DT10, Stage DT10(모두 7피처)**이며,
공통 입력 스키마는 7개다. 별도 `deploy/runtime/models/`에 배포하고 기존 `c/models/`는 유지한다.
선택 기준은 개발 구간의 오탐·공격 재현율·크기다. 새로운 장비/공격의 최선 모델이라는 주장은 하지 않는다.

마지막 원격 확인에서 추가된 `020ef5bb7009646fda1d2b91d29c7148e035a863`(WBS 14 통신 프로파일 학습기)도
브랜치에 병합했다. 네 개 변경 파일은 README·s09·기존 실습 프로파일·집계 로그이며 모델 학습 공통 전처리는 바뀌지 않았다.
기존 `10.0.0.0/16` 안팎을 구분하는 학습 프로파일은 이 물리 카메라의 `192.168.219.184` 경로를
학습한 자료가 아니므로 물리 프로필 방화벽에 자동 적용하지 않았다.
`s09_profile.py --model`은 기존 pickle 인터페이스를 대상으로 하며, 이 실험의 head별 모델을 담은
joblib 묶음과 바로 교환할 수 없다. 피처 수가 같아도 별도의 독립 자료로 연결부를 검증해야 한다.

## 데이터와 분할

사용자가 이미 보유한 MedSec-25 CSV의 SHA256은
`8e9d838eb0a06f1a1c08f5d4a36b07fb9c11af7e81b6c8bf9dc59bceea3cfa94`로 원래 README와 일치했다.
원래 main의 전처리·공격자 기준 재라벨링·음수 시간 제거·비유한 값 -1 처리·과거 윈도 피처를 사용했다.
원본 CSV, 개별 Flow, 모델 pickle은 공개 저장소에 넣지 않았다.

| 구간 | 행 수 | 정상 행 수 |
|---|---:|---:|
| Train | 309,289 | 24,196 |
| Validation | 77,320 | 6,049 |
| Public test | 165,682 | 12,958 |

기존 56/14/30 분할은 **capture/label/attacker 그룹 내부의 시간순**이다.
그룹을 합치면 일부 capture의 검증 시간이 다른 그룹 학습 시간보다 앞서므로 전체 시간 순서의 독립 검증이 아니다.
학습과 검증 피처 벡터 중복 비율도 k7 0.687%, k32 0.290%였다.
정확한 정의·클래스별 표본·시간 중첩은 [data_audit.json](results/v1/data_audit.json)에 있다.
동일 초 안의 윈도 집계 역시 실제 패킷 도착 순서와 완전히 같다고 가정할 수 없다.

Python 3.10.12 / numpy 2.2.6 / pandas 2.3.3 / scikit-learn 1.7.2 환경이다.
main의 Python 3.12 핀과 차이가 있어 버전 영향을 완전히 배제하지 않는다.
공개 test는 main에서 이미 보고됐고, 아래 v1 실패 뒤 개발 프로토콜을 바꿨다.
따라서 아래 수치를 새 미공개 test의 확증 성능으로 사용하면 안 된다.

## 후보와 선택 절차

7피처와 추출 가능한 32피처 각각에 DT4/6/10(leaf5), DT10(leaf20),
RF16(depth10/leaf5), RF32(depth12/leaf5), ExtraTrees16(depth10/leaf20),
ExtraTrees32(depth12/leaf5), signed-log1p + StandardScaler + LogisticRegression(C1, max_iter400)를 학습했다.
총 18개 후보 묶음마다 Flood/Guess/Stage 세 head를 비교했다. random_state=0,
Flood/Guess balanced, Stage benign×10 가중치를 유지했다.
Logistic Stage는 일부 fold에서 400회 미수렴 경고가 발생했으며 해당 결과와 경고를 그대로 보존했다.
선택된 세 head에는 이 경고가 없다. 탐색은 이 유한한 후보 범위에 한정한다.

기준 k7 DT10 대비 Flood 공격 재현율 유지, Guess/Stage 손실 ≤0.5%p,
각 공격 클래스 탐지 재현율 손실 ≤2%p, Stage macro-F1 손실 ≤1%p를 먼저 검사했다.
정적 크기 추정+16KiB 여유분 ≤512KiB의 조합 중 정상 union FPR을 최소화하고,
최저 FPR의 0.05%p 이내에서 작은 조합을 선호했다. 모든 선택은 refit/test 계산 전에 JSON에 고정했다.

**v1 실패도 보존했다.** 원래 단일 validation에서 고른 Flood k32 DT4 / Guess k32 DT4 /
Stage k7 DT10은 공개 test에서 정상 오탐 **521/12,958 = 4.021%**로 main의 1.94%보다 나빴다.
이 모델은 배포하지 않았다. 이 진단 이후 v2의 개발 검증 절차를 변경했다.

v2는 원래 개발 70% 안에서 그룹 내 rank 기준 expanding fold
`<.28 → [.28,.42)`, `<.42 → [.42,.56)`, `<.56 → [.56,.70)`를 사용했다.
모든 fold에서 재현율 기준을 통과한 216개 head 조합 중 **최악 fold FPR** 기준으로 선택했다.
이 추가 검증은 그룹 간 시간 중첩 문제 자체를 해결하지는 않는다.

| 개발 fold | 기준 k7 DT10 union FPR | v2 | v3 |
|---|---:|---:|---:|
| early | 0.479% | 0.430% | 0.430% |
| middle | 0.711% | 0.546% | 0.595% |
| late | 0.099% | 0.149% | 0.149% |

개발 지표 전체는 [comparison.csv](results/v1/comparison.csv),
[rolling_metrics.json](results/v2/rolling_metrics.json),
선택 시점·후보·해시는 [selection.lock.json](results/v2/selection.lock.json)에 있다.
v2 선택 후 train+validation으로 refit하고 공개 test를 계산했다.

### 실제 정상 카메라 진단 후 v3로 변경

처음의 ingress 전용 수집은 SNAT 뒤 카메라 응답을 누락했다. 양방향 수집을 독립 PCAP과 대조해
수정한 뒤에야 실제 입력으로 모델을 평가했다. 이전 부분 관측을 정상 오탐률 근거로 사용하지 않는다.
개발용 camera-A의 완전한 두 Flow에서 v2 Guess는 둘 다 SSH guess로 오탐했다.
특히 IAT 최솟값 0을 쓰는 얕은 분기와 정상 영상의 특성이 겹쳤다.
이는 공격의 증거가 아니다. 30분 후속 v2 관찰에서도 정상 30 Flow 모두 raw flag였고 필터 후 경고 1개였다.

v3는 Flood/Stage를 유지하고 Guess만 원래 k7 DT10으로 되돌리는 **한 번의 제한된 fallback**이다.
Train+validation으로 refit한 Guess가 camera-A 둘을 Benign으로 분류했고, 기존 세 개발 fold의
공격 재현율·크기 gate를 모두 유지했다. 공개 test 예측 없이 선택을 고정한 뒤 test를 계산했다.
camera-A는 개발에 사용했으므로 독립 평가 자료가 아니다. Stage는 여전히 A의 1/2 Flow를 Exfiltration으로 오탐했다.

[v3 고정 기록](results/v3/selection.lock.json)에 새 camera-B 기준도 먼저 저장했다:
새 1,800초 구간, 카메라 Flow ≥20, 새 필터 경고 0, 측정 중 재연결 0, 제어/수집 상태 오류 0.
camera-B는 **시간을 분리한 동일 장비의 정상 운용 수용 검사**이며 원래 공격 RunB와 다르다.
결과가 나쁘면 이 구간으로 다시 모델을 조정하지 않는다. 최종 결과는 [통합 검증](../../deploy/dashboard/VALIDATION.md)에 있다.

## 공개 test 결과와 한계

| Head | Macro-F1 | 공격 탐지 재현율 | 정상 오탐 |
|---|---:|---:|---:|
| Flood | 0.99978 | 100% | 8/12,958 (0.0617%) |
| Guess | 0.99794 | 100% | 1/12,958 (0.00772%) |
| Stage | 0.95749 | 99.782% | 77/12,958 (0.5942%) |
| 세 head union | — | head별 평가 | **84/12,958 (0.6482%)** |

기존 main에 보고된 union FPR은 252/12,958 ≈1.94%다. 이는 같은 공개 자료의 비교이며
새로운 실제 공격 검증이 아니다. 정상만으로 구성된 카메라 운용 시험은 아래 운영 검증으로 따로 구분한다.

| 공격 클래스 | 탐지/표본 | 탐지 재현율 | Wilson 95% 구간 |
|---|---:|---:|---:|
| MQTT attack | 28,649/28,649 | 100% | 99.987–100% |
| Server SSH guess | 122/122 | 100% | 96.947–100% |
| Device PW guess | 520/520 | 100% | 99.267–100% |
| Exfiltration | 5,623/5,637 | 99.752% | 99.584–99.852% |
| Lateral movement | 287/313 | **91.693%** | 88.107–94.268% |
| Reconnaissance | 117,253/117,483 | 99.804% | 99.777–99.828% |

탐지는 ‘정상 이외 라벨’이며 정확한 공격 종류의 분류 재현율과 다르다.
예를 들어 Lateral movement의 정확한 종류 재현율은 88.818%다.
Wilson 구간은 행 독립 가정의 기술 통계이며 같은 세션 내부 상관을 보정하지 않았다.
독립 RunA/B 공격 자료는 현재 접근 가능한 로컬/연결 저장소에서 확보하지 못했다.
희귀 클래스와 새로운 카메라의 공격 일반화 검증은 남은 과제다.

## C 및 실제 장비 검증

float32 행 연속 입력, double 임계값의 `<=`, 숲의 평균 leaf 확률을 보존한 자체 exporter를 사용했다.
비순수 leaf·임계값 경계·피처 재배열·로지스틱 변환·Pandas 메모리 순서를 회귀 검사했다.
동일 공개 test의 고정 무작위 10,000행 ×3head에서 Python/host C **30,000/30,000**,
실제 OpenWrt C **30,000/30,000**의 클래스가 일치했다.
이는 ABI/추론 정합성 검증으로, 독립 정확도 검증은 아니다.
배포 v3 모델 해시와 장비 예측 결과 해시는 [artifact_hashes.json](results/v3/artifact_hashes.json),
[c_agreement_openwrt.json](results/v3/c_agreement_openwrt.json)에 있다.
v2 결과·해시는 변경 전 후보의 역사 기록으로 보존한다.

탐지기 `.text+.data`는 약 34KiB, BSS는 약 590KiB다. 전체 모델 크기 추정만으로
실제 프로세스 메모리·libpcap 비용을 대신하지 않고 [통합 검증](../../deploy/dashboard/VALIDATION.md)에 별도 보고했다.
네이티브 health 메시지의 모델 C SHA256·경고 설정 해시·피처 수가 대시보드와 일치해야 영상을 시작한다.

실제 카메라 정상 운용에서도 Stage가 일부 RTSP Flow를 Exfiltration으로 분류했다.
짧은 정상 관측에서 필터 후 경고가 0개여도 실제 공격 재현율이나 장기 오탐률을 증명하지 않는다.
모든 탐지는 검토 자료로만 전달하고 방화벽은 명시적인 운영자 승인으로만 조치한다.

## 재현

저장소 루트에서 별도 venv와 원본 CSV를 준비한다. CSV 경로만 로컬 파일로 지정한다.

```bash
python -m venv .venv-study
.venv-study/bin/pip install -r experiments/model_selection/requirements.txt
.venv-study/bin/python experiments/model_selection/compare_models.py --help
.venv-study/bin/python experiments/model_selection/compare_models.py /private/MedSec-25.csv /private/run-v1
.venv-study/bin/python experiments/model_selection/finalize.py /private/run-v1
.venv-study/bin/python experiments/model_selection/rolling_compare.py /private/run-v1 /private/run-v2
.venv-study/bin/python experiments/model_selection/finalize.py /private/run-v2
.venv-study/bin/python experiments/model_selection/fallback_camera.py /private/run-v1 /private/run-v2 /private/run-v3 --camera-a /private/camera-A-flows.csv --camera-ip 192.168.219.184
.venv-study/bin/python experiments/model_selection/finalize.py /private/run-v3
.venv-study/bin/python -m unittest discover -s experiments/model_selection -p test_export.py -v
```

이 순서는 v1 부정적 결과와 이후 프로토콜 변경을 재현한다. `camera-A`는 양방향 패킷 대조를 통과한
개인 정상 개발 CSV이며 저장소에 배포하지 않는다. 공개 fallback 스크립트의 별도 재현에서
배포 C SHA256이 동일함을 확인했다. 새 데이터에 대한 독립 검증 계획은
그 데이터를 열어보기 전에 별도로 고정해야 한다. 로컬 출력 폴더는 저장소 밖에 둔다.

## 최종 main 갱신 검토

최종 원격 확인은 `7f7fbd9758e71f9dfffc33465e3bb353ddad3dc4`다.
`6806f8d`의 lab-A K=100 재학습과 `7f7fbd9`의 모델 선택 노트북을 병합했다.
새 main 로그의 공개 test union FPR은 K=100에서 3.00%, 노트북의 후속 선택은 2.76%다.
이 보고서의 1.94% 기준은 최초 main의 MedSec-only 모델이며 최신 main 점수라고 부르지 않는다.
노트북은 lab-A 정상 구간에 맞춰 더 작은 DT를 선택했지만 해당 선택의 C 재배포는 아직 안 했다고 명시한다.
lab-A 원본 Flow가 이 작업 환경에 없어 그 모델을 재학습하거나 물리 카메라 v3보다 낫다고 판정하지 않았다.
RunB 공격 자료도 열지 않았다. 각 도메인의 숫자를 독립 일반화 순위로 합치지 않는다.
main의 `c/models/` 및 경고 설정을 보존하고 물리 콘솔의 모델·경고 설정은 별도 경로로 고정했다.
