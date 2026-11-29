# WBS 3 검증 결과 및 피처 정의

기준은 의료 IoT 경량 NIDS 프로젝트 WBS 3번, 작업 안내 3번 카드, 기획서 05장·E6입니다. 2026년 11월 29일 기준 정상 합성 트래픽을 사용한 기능 구현 및 초기 안정성 검증 결과입니다. WBS 6번 최종 캡처가 전달되면 같은 절차로 재검증합니다.

## 정의 조사표

참조 구현은 Java CICFlowMeter `98a5ebad0df579cc8b43eedd3421b3ae87699901`의 [FlowGenerator.java](https://github.com/ahlashkari/CICFlowMeter/blob/98a5ebad0df579cc8b43eedd3421b3ae87699901/src/main/java/cic/cs/unb/ca/jnetpcap/FlowGenerator.java), [BasicFlow.java](https://github.com/ahlashkari/CICFlowMeter/blob/98a5ebad0df579cc8b43eedd3421b3ae87699901/src/main/java/cic/cs/unb/ca/jnetpcap/BasicFlow.java), [Cmd.java](https://github.com/ahlashkari/CICFlowMeter/blob/98a5ebad0df579cc8b43eedd3421b3ae87699901/src/main/java/cic/cs/unb/ca/ifm/Cmd.java)입니다. MedSec-25 생성에 사용한 정확한 참조 커밋은 확인되지 않았습니다.

| 항목 | 구현 및 검증 기준 |
|---|---|
| Flow 키·방향 | 프로토콜·양쪽 주소·포트, 첫 관측 방향을 정방향으로 지정. 역방향도 같은 Flow로 집계 |
| 종료 규칙 | 참조 코드의 FIN/RST 및 120초 최대 지속시간을 검토. 실시간 모드는 5초 무활동 종료 정책을 별도 적용. 참조 FIN 정책과 모든 경계 패킷에서 완전 동일함은 미확인 |
| Duration·IAT | 패킷 캡처 타임스탬프의 차이를 µs로 계산. IAT는 전체 및 방향별 인접 패킷 간격 |
| 길이·헤더 | IPv4 전체 길이 및 IP/TCP·UDP 헤더 길이로 L4 데이터 길이 산출. 방향별 헤더 합은 TCP 옵션 포함 L4 헤더 길이. 데이터 본문 내용은 해석하지 않음 |
| 평균 길이 | 방향별 평균은 해당 방향의 바이트/패킷 수. 전체 Pkt Len Mean은 참조 BasicFlow.firstPacket의 첫 패킷 길이 통계 중복 반영 방식을 따른 실험용 호환 정의 |
| 속도 | 전체 데이터 바이트 및 패킷 수를 지속시간(초)으로 나눔. 0 duration의 비유한 값은 모델 입력 전처리에서 -1로 치환 |
| 출발지 시간창 | 출발지별 시작 초 s를 기준으로 (s−10,s], (s−60,s]의 모든 시작, 60초 내 목적지 포트·IP의 고유 개수. 같은 초 및 자기 자신 포함. 1초 정렬 지연을 사용 |
| 단일 패킷 Flow | 특성 출력에서 제외. 실시간 창은 관측 시작을 포함하고 오프라인 창은 출력 Flow 집합 기반이어서 추가 보완·경계 사례 검증 필요 |

## 피처 비교표

로컬 정상 HTTP 2개 Flow, 정상 TCP/UDP 6개 Flow, 병원망 정상 PCAP 80개 Flow에서 비교 스크립트의 PASS(불일치 0)를 확인했습니다. Java와 비교된 항목은 28개이며, 시간창 4개는 Python 참고 구현과 비교했습니다. 다음 표는 병원망 정상 PCAP의 비교 스크립트 터미널 결과를 기준으로 요약한 값입니다. 최종 배치 버전의 실시간/오프라인 동일 입력 결과는 별도의 23개 Flow 실험이며 보존 CSV에서 재검증했습니다.

| 후보 Feature | 병원망 정상 PCAP (참조 또는 창) | 배치 버전 동일 입력 |
|---|---:|---:|
| Flow Duration | 80/80 | 23/23 |
| Tot Fwd Pkts | 80/80 | 23/23 |
| Tot Bwd Pkts | 80/80 | 23/23 |
| TotLen Fwd Pkts | 80/80 | 23/23 |
| TotLen Bwd Pkts | 80/80 | 23/23 |
| Fwd Pkt Len Max | 80/80 | 23/23 |
| Fwd Pkt Len Min | 80/80 | 23/23 |
| Fwd Pkt Len Mean | 80/80 | 23/23 |
| Bwd Pkt Len Max | 80/80 | 23/23 |
| Bwd Pkt Len Min | 80/80 | 23/23 |
| Bwd Pkt Len Mean | 80/80 | 23/23 |
| Pkt Len Min | 80/80 | 23/23 |
| Pkt Len Max | 80/80 | 23/23 |
| Pkt Len Mean | 80/80 | 23/23 |
| Flow Byts/s | 80/80 | 23/23 |
| Flow Pkts/s | 80/80 | 23/23 |
| Flow IAT Mean | 80/80 | 23/23 |
| Flow IAT Max | 80/80 | 23/23 |
| Flow IAT Min | 80/80 | 23/23 |
| Fwd IAT Min | 80/80 | 23/23 |
| Bwd IAT Min | 80/80 | 23/23 |
| Fwd Header Len | 80/80 | 23/23 |
| Bwd Header Len | 80/80 | 23/23 |
| FIN Flag Cnt | 80/80 | 23/23 |
| SYN Flag Cnt | 80/80 | 23/23 |
| RST Flag Cnt | 80/80 | 23/23 |
| PSH Flag Cnt | 80/80 | 23/23 |
| ACK Flag Cnt | 80/80 | 23/23 |
| w10_flows | 80/80 | 23/23 |
| w60_flows | 80/80 | 23/23 |
| w60_dports | 80/80 | 23/23 |
| w60_dsts | 80/80 | 23/23 |
| **합계** | **2,560/2,560** | **736/736** |

앞 열은 오프라인 CICFlowMeter·Python 비교, 뒤 열은 최종 C 프로그램의 동일 입력에 대한 실시간/오프라인 비교입니다. 80개 Flow의 원본 CSV는 본 PR에 포함되지 않아 터미널 기록에 의존합니다. 23개 Flow 비교는 보존된 두 CSV의 행 전체가 일치하는 것을 확인했습니다.

## 성능과 모델 입력 검증

| 시험 | 처리 패킷 | 커널 드롭 | 비고 |
|---|---:|---:|---|
| 5개 인터페이스, 기존 수집, audit 포함 | 28,764 | 11,499 | 정렬 버퍼 최고 1,265/16,384 |
| audit 비활성화 | 6,846 | 1,776 | RSS 12,304 KiB |
| 버퍼 3 MiB 및 커널 egress 제외 | 7,458 | 1,096 | RSS 17,428 KiB |
| 배치 수집 | 5,526 | 0 | 정렬 버퍼 최고 385/16,384 |
| 자원 측정 약 62초 | 3,552 | 0 | RSS 17,136 KiB, Sample 3~6 평균 CPU 0.30% |
| 5분 연속 정상 트래픽 | 16,921 | 0 | 121 Flow, 지연·파싱 제외 0, 버퍼 최고 370/16,384 |

부하가 동일하게 통제된 반복 실험은 아니므로 인과적 성능 향상 폭을 단정할 수 없습니다. 5분 실험의 실제 관측 구간은 eth0·eth2·eth4이고 eth1·eth3는 수집 핸들 초기화만 확인했습니다. 5분 동안의 메모리 시계열은 별도 증적 미보존 상태입니다.

12개 피처 입력을 생성한 121개 Flow에서 결측/비유한 값 치환 및 음수 시간 제외는 0건이었습니다. float32 입력 5,808바이트, WSL 및 OpenWrt의 세 모델 클래스 번호 363개가 모두 일치했습니다. 이 결과는 모델 입력·플랫폼 정합성을 확인한 것이며 실제 탐지 성능의 측정은 WBS 10번에서 완료합니다.

## 남은 검증 및 사용 범위

- WBS 6번 최종 PCAP 전체를 전달받아 동일 입력 대조, 피처별 일치율 및 Flow 매칭률을 다시 산출.
- 5분 이상 RSS/HWM 시계열과 실제 구역별 수집 범위, CPU/전달 성능 및 반복 부하 시험 확인.
- FIN/RST 및 타임아웃 경계, 단일 패킷과 시간창 정책을 팀 학습 파이프라인과 확정하고 회귀 테스트.
- Ethernet IPv4 TCP/UDP 범위 외의 캡처는 별도 지원 검토. VM 네트워크 offloading으로 관측 길이가 MTU보다 클 수 있어 기준 환경을 통일.
- 고정 active table, history, 정렬 큐의 자원 한도 및 실패 보고를 운영 요구사항과 검토. 오프라인 모드는 결과 보관량에 비례해 메모리 증가.
- 실시간 모델 선택, 대응 모듈 연계, 최종 모델 교체 및 탐지기 종료 시 통신 지속 검증은 WBS 9·10·11의 연계 항목.
