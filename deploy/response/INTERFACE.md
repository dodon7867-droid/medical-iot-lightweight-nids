# WBS 8·16 판정 입력과 이벤트 출력 형식

9번 탐지기 연결과 12번 대시보드 기록 읽기에 쓰는 문서다. 8번 최종본 위에 16번 수위표와 요청 세 항목을 반영했다. 전체 정책·기본값·범위는 [lab_16_README.md](lab_16_README.md)를 따른다. 9번 연결 명령은 `deploy/integration/README.md`에서 확인했다.

## 9번에서 보내는 입력

판정 하나를 JSON 한 줄로 보낸다. stdout에는 JSON만, 진단 메시지는 stderr에 쓴다.

```json
{"ts":1796278805,"src":"203.0.113.7","dst":"10.0.30.21","dport":23,"proto":6,"label":"Login guess","why":{"w60_flows":30,"w60_dports":2}}
```

| 필드 | 형식과 의미 |
|---|---|
| ts | epoch **초 정수** 또는 시간대가 있는 ISO 문자열. 밀리초·마이크로초 정수는 보내지 않는다. 예: `2026-12-05T04:00:00Z`, `2026-12-05T13:00:00+09:00`. 소수 초 문자열은 최대 9자리이며 알림 창은 초 단위다. |
| src, dst | flow의 출발지·목적지 IPv4. 판정 이름에 따라 주소를 뒤집지 않는다. |
| dport | 해당 flow의 목적지 포트 정수, 0~65535. |
| proto | 프로토콜 번호. TCP 6, UDP 17. 기존 합본처럼 생략도 받으며, 허용 목록이 없는 현재 필터에는 영향을 주지 않는다. |
| label | `Benign`, `Recon`, `Service flood`, `Login guess`, `Lateral movement`, `Exfiltration`. |
| why | 실제 숫자 피처 객체. 최대 8개, 이름은 최대 48자. 생략 시 빈 객체로 기록한다. |

최종 C 모델의 원래 행동 이름도 받는다. `Reconnaissance → Recon`, `MQTT attack → Service flood`, `Device PW guess / Server SSH guess → Login guess`로 바꾼 뒤 묶는다. `src/s08_alert_filters.py`의 이름 변환과 같다. 한 flow에서 여러 트리가 공격으로 판정하면 7번 기준처럼 **stage → flood → guess 우선순위로 하나만** 보내야 한다. 피처 7개와 순서는 저장소 `c/meta.json`을 따른다.

**정상 Benign 행도 반드시 보낸다.** 같은 출발지의 정상 행이 연속 공격 횟수를 초기화한다. 같은 출발지의 판정은 ts 순서대로 보내고, 같은 초에서는 원래 순서를 유지한다. 한 flow를 중복 전송하지 않는다. 늦게 들어온 행의 알림 창 시각은 해당 출발지의 마지막 시각보다 뒤로 가지 않도록 처리하므로, 순서를 어기면 7번 일치를 보장하지 않는다.

입력의 `tier`, `action`, `kernel`, `_qualified` 등으로 정책을 지정할 수 없다. 줄 길이 상한은 4,096바이트다.

```sh
flow_extractor --live-multi ... | detector --response-jsonl | /opt/nids-response/responder
```

위 명령의 인터페이스 인수와 실행 경로는 `deploy/integration/run_response_pipeline.sh`를 따른다. 7번 필터는 **controller에서 한 번 적용**하므로, 9번은 Benign을 포함해 필터링 전의 모든 flow 판정을 넘긴다.

## 알림 설정과 WBS 16 대응 정책

`config.json`의 `alert_grouping`을 읽는다. 확정값은 출발지별 공격 연속 **2회**, 출발지+행동별 **60초**, 묶음 최소 **1건**, 허용 목록 **없음**이다. 첫 공격 후보만으로 모델 조치를 실행하지 않는다. 정상 행은 연속 횟수를 초기화하며, 행동이 바뀌어도 출발지의 공격 연속 횟수는 이어진다. 같은 행동의 재알림은 마지막 알림으로부터 **60초 초과**일 때 가능하다.

한 단계만 반복되면 알림만 한다. 같은 출발지에서 서로 다른 공격 단계가 누적되고 모델 연속 조건도 충족하면 출발지를 시간 제한 자동 차단한다. 도착 순서는 별도 요건으로 두지 않는다. 커널 대입 관측도 대입 한 단계 반복만으로 차단하지 않는다. `Login guess`와 `Service flood`는 같은 초기 침투 단계다. 외부 출발 `Lateral movement`·`Exfiltration`은 알림만 하고 단계 누적에 넣지 않는다. 내부 3등급 카메라 출발 `Off-profile`은 모델 연속 조건과 별개로 즉시 격리한다. 그 외 Off-profile, 1등급·차단 금지 기기는 알림만 한다. 기존 8번 단일 단계 반복 차단 기준은 이 수위표로 대체한다.

연속 2회 미달과 재알림 억제 중의 유효한 공격 판정도 events.jsonl에 남긴다. 기록만 하는 행은 `action:alert`, `notify:false`이며 자동 조치를 의미하지 않는다. config.json의 `stage_accumulation.policy`는 `observed_stages`다. 원문에 없는 누적 만료 창은 두지 않았다. 상세한 초기화·우선순위는 lab_16_README.md를 따른다.

## 12번에서 읽는 출력

공유기의 `/tmp/nids/events.jsonl`을 읽는다. 최근 500줄을 보존하며 한 줄이 사건 하나다.

| 필드 | 의미 |
|---|---|
| ts | 모델 입력 시각을 보존한다. epoch 입력, 커널 관측·해제는 UTC ISO 문자열로 기록한다. |
| src, dst, dport | 원래 판정의 출발지·목적지·목적지 포트. |
| tier | 관련 기기의 등급 1~3. Off-profile의 관련 기기가 없으면 0일 수 있다. |
| label, stage | 행동 이름과 표시 단계. 아래 특수 알림도 함께 처리한다. |
| action | `alert`, `block`, `quarantine`, `unblock`. |
| until | 차단·격리 만료 예정 시각 UTC ISO 문자열. 알림·해제는 빈 문자열. |
| why | 실제 숫자 근거. syslog 한도 때문에 뒤쪽 항목이 생략될 수 있다. |
| notify | false이면 알림 억제 또는 연속 미달의 기록용 행. 휴대폰 알림 수신기는 false 행을 보내지 않는다. true이면 기존 알림/조치 전달 대상. |
| qualified | 모델의 연속 조건 충족 여부. Off-profile·커널·노출 관측은 별도 근거이므로 true. |
| msg, advice | 한국어 설명과 권장 조치. |

`Recon / 정찰`, `Login guess / 초기 침투`, `Service flood / 초기 침투`, `Lateral movement / 내부 확산`, `Exfiltration / 유출`로 표시한다. 모델 판정 시각과 조치 만료 시각의 기준은 다를 수 있다. 차단 시간·2등급 반복 창·분당 상한은 공유기 수신 시점의 단조 시계를 사용하며, 녹화 재생 속도로 시간을 측정하지 않는다.

`Off-profile / 명세 밖`은 내부 3등급 카메라 출발이면 `quarantine`, 그 외에는 `alert`다. 모델의 확산 확정 판정으로 이름을 바꾸지 않는다. `Exposure / 노출 / alert`는 외부 관리 포트 연결 관측이다. 커널 횟수 규칙은 `Login guess`와 `why.login_connections_in_60s_bucket`에 실제 계수를 기록한다. 인증 실패 횟수는 아니다.

로그 JSON은 900바이트 이내로 숫자 근거를 줄이며, 동일한 완전한 JSON을 로컬 파일과 `logger -t nids`로 남긴다. 관리자 PC 원격 수신은 `enable-remote-log.sh`와 UDP 514 수신기가 필요하다.

## 전달받은 명세 층

`profile_setup.uc`, `profile.uc`, `nids-profile.init`, `profile.json`은 제공된 합본의 파일을 그대로 사용한다. `profile.json`의 명세 7개를 nftables `inet nids_profile`에 올리고, 방화벽이 통과시킨 새 TCP·UDP 연결 중 명세 밖 연결을 2초마다 확인한다. 같은 출발지·목적지 쌍은 10분에 한 번, 전체는 분당 20건까지 inbox로 보낸다. 이 알림은 모델 연속 횟수·묶음 상태에 포함하지 않는다.

FTP 제어 연결에 최근 5분 안에 300바이트 넘게 보낸 쌍의 active FTP 데이터 연결 예외도 그대로 유지했다. 관리 PC→카메라 Telnet은 기존 명세에 없어 알림이 날 수 있다. 명세를 수동으로 추가하거나 다시 학습하지 않았다.

## 포트 554 설정

`config.json`의 `login_ports` 기본값은 `[21,22,23]`이다. 필요할 때 `[21,22,23,554]`로 바꾸고 `/etc/init.d/nids-response restart`를 실행한다. 규칙은 해당 TCP 포트의 **새 연결**을 세어 60초 버킷에서 10회를 초과하면 처리한다. 기본 임계값·주기는 바꾸지 않았다. 실물 카메라 주소는 기기표와 경로가 먼저 준비돼 있어야 하며, 실물 연결 시험은 11번에서 진행한다.
