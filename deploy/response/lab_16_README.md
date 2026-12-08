# WBS 16 단계 누적 대응 및 수위표

## 범위와 기준 자료

WBS 16의 단계 누적 상태기계와 대응 수위표를 구현하고, 카메라 출발 Off-profile 격리·외부 출발 확산/유출 알림·연속 조건 미달 판정 기록을 반영했다.


## 적용한 수위표

위쪽의 예외를 먼저 적용한다. 알림과 기록은 아래에서 구분한다.

| 관측 조건 | 실제 대응 |
|---|---|
| 차단 금지 출발지 또는 1등급 출발지 | 알림만. 차단·격리 없음 |
| **내부 3등급 카메라에서 출발한 Off-profile** | **즉시 카메라 격리**. 모델 연속 2회 조건과 분리 |
| 그 외 Off-profile | 알림만. 모델 연속 횟수와 단계 누적에 넣지 않음 |
| **외부 출발지의 Lateral movement / Exfiltration 판정** | **알림만**. 이 판정은 단계 누적 근거로 쓰지 않음 |
| 1등급 대상 모델·커널 판정 | 알림만. 차단 없음 |
| **연속 2회 미달 모델 공격 판정** | **events.jsonl에 기록**, 자동 차단·격리 없음. `notify:false`, `qualified:false` |
| 같은 공격 단계만 반복 | 알림만. 반복 횟수만으로 차단하지 않음 |
| 같은 출발지에서 서로 다른 공격 단계가 누적됨 | 모델 연속 조건 충족 시 출발지 시간 제한 자동 차단. 커널 관측도 단독 대입 단계만으로 차단하지 않음 |
| 대응 분당 상한·보유 목록 상한 또는 nft 적용 실패 | 차단·격리 성공으로 기록하지 않고 알림 기록 |
| 시간 만료 / release.sh 수동 해제 | 차단·격리 해제 및 해당 출발지의 단계·모델 연속 상태 초기화 |

`Off-profile`은 확산 확정 판정으로 이름을 바꾸지 않는다. 카메라 출발 Off-profile의 stage는 계속 `명세 밖`, action만 `quarantine`이 된다. 목적지가 1등급이어도 해당 카메라는 격리 대상으로 등록하되, 기존 방화벽의 1등급 목적지 보호 규칙이 우선하므로 그 통신은 유지한다.

격리는 카메라의 구역 간 응답 패킷도 막으므로 관리자·외부에서 그 카메라로 접속하던 통신도 끊길 수 있다. 카메라와 무관한 관리자→외부 서비스 통신은 유지되는지 별도로 검사했다.

## 상태와 설정

`stage_policy.uc`가 출발지별로 관측한 단계의 집합을 관리한다. 단계는 `Recon`, 초기 침투(`Login guess` 또는 `Service flood`), `Lateral movement`, `Exfiltration`의 네 종류다. Login guess와 Service flood는 기존 이벤트 형식처럼 같은 초기 침투 단계이므로 둘만 바뀌어도 두 단계로 세지 않는다. 같은 단계의 반복도 집합 크기를 늘리지 않는다. flow 종료 시각 때문에 판정 도착 순서가 바뀔 수 있으므로, 도착 순서나 연속한 단계 번호를 별도 차단 요건으로 추가하지 않았다.

유효한 모델 공격 후보를 누적하되, 모델 조치는 기존 7번 필터의 연속 2회 충족 후에만 허용한다. 첫 후보를 기록만 하고, 다음 후보에서 서로 다른 두 단계와 연속 조건이 모두 성립하면 차단할 수 있다. Benign은 모델 연속 횟수만 초기화하며, 중간 정상 통신 때문에 누적 공격 이력이 사라지지는 않는다. 같은 출발지의 모델·커널 관측은 같은 단계 집합에 넣는다. 차단/격리 해제·재부팅으로 이력을 초기화한다. Off-profile·Exposure와 외부 출발 확산·유출 판정은 단계 집합에 더하지 않는다.

```json
"stage_accumulation": {
  "policy": "observed_stages"
}
```

WBS의 시간 제한은 차단/격리의 만료에 적용한다. 원문에 없는 누적 이력 만료 시간을 추가하지 않았다. 상태는 출발지당 최대 네 단계, 출발지는 기존 `max_state_entries` 한도로 관리한다. 상한에 도달하면 가장 오래 사용하지 않은 누적 상태를 교체한다. 차단/격리 만료는 기존처럼 공유기 단조 시계를 사용하고, 기록의 입력 시각이나 재생 속도로 계산하지 않는다.

기존 `block_seconds=1800`, 재탐지 2배 연장·최대 7200초, 분당 조치 5회, 보유 상태 4096개, 로그 최근 500줄, 알림 60초 묶음·연속 2회·허용 목록 없음은 유지한다. 기존 2등급의 단일 단계 반복 차단 기준은 16번 수위표로 대체한다. `tier2_hits`와 `tier2_window_seconds`는 구버전 설정 호환용으로 남지만 16번의 차단 조건에 쓰지 않는다. WBS 16에서 정한 출발지 차단이 내부 출발지에도 실제 적용되도록 blocklist 규칙의 eth1 한정을 제거했다. 카메라 Off-profile 격리는 기존 quarantine 경로를 쓴다.

같은 부팅 중 daemon 재시작 시 단계 상태를 복원한다. 정책 설정이 다르면 이전 단계 상태를 재사용하지 않는다. 이전에 이미 적용된 시간 제한 차단은 설치로 임의 해제하지 않는다. 필요하면 `release.sh all`로 해제한다.

## 설치·로그·해제

```sh
bash deploy/response/install.sh root@127.0.0.1 2222
```

설치기는 `stage_policy.uc`도 함께 복사하고 `upgrade-config.uc`로 실제 `/opt/nids-response/config.json`에 `observed_stages` 정책을 반영한다. 기존 설정은 `config.pre-wbs16.json`에 한 번 백업하며, 별도로 지정한 차단 시간과 login_ports는 유지한다. 기본 실습망용 설치 명령이다.

```sh
cat /tmp/nids/events.jsonl
/opt/nids-response/release.sh 203.0.113.7
/opt/nids-response/release.sh 10.0.30.21
/opt/nids-response/release.sh all
```

모델 알림 억제 중에도 공격 판정 기록은 보존한다. `action:alert` 중 `notify:false`는 기록용 행으로 휴대폰 알림을 보내지 않는다. 수신 측은 이 필드를 확인해야 한다. 기존 필드와 logger 기록은 유지하며, 새 휴대폰 알림 서비스나 대시보드는 제작하지 않았다. `qualified`는 모델 연속 조건 충족 여부이고, Off-profile·커널 관측은 별도 근거이므로 true다. 정상 Benign은 연속 상태 갱신용으로 받고 공격 사건 로그에는 남기지 않는다.

## 검증과 범위

Drive 제출용 ZIP을 풀고 그 폴더에서 다음 명령을 실행한다. 실제 OpenWrt `ucode`와 `nftables`를 사용하는 복제 KIT에서 검사한다. 결과는 `wbs16_verification.json`에 저장한다. 네 VM의 이름·디스크·전용 SSH 2226을 확인한 뒤에만 시험한다. 사설 키·VM 디스크는 제출하지 않는다.

```sh
python3 검증/prepare_wbs16_kit.py --apply --kit-dir /home/hw2/nids-lab/lab-v1 --state /home/hw2/nids-lab/wbs16
python3 검증/verify_wbs16.py --state /home/hw2/nids-lab/wbs16
python3 검증/verify_wbs16_network.py --state /home/hw2/nids-lab/wbs16 --kit-dir /home/hw2/nids-lab/lab-v1
```

검증 결과는 정책·상태·설치 설정 33개(`wbs16_verification.json`), 실제 통신 차단·복구 및 원본 이미지 보존 8개(`wbs16_network_verification.json`), 기존 연결 사전검사 6개 모두 통과다. 네트워크 입력은 명시적인 시험 판정이며, ML 공격 탐지 정확도 측정이라고 주장하지 않는다.

