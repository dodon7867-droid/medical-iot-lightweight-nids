# OpenWrt Flow Extractor (WBS 3)

공유기에서 TCP/UDP IPv4 flow를 수동 수집하여 모델 후보 32개(기존 28개와 출발지 시간창 4개)를 CSV로 출력합니다. 오프라인 PCAP과 실시간 단일·다중 인터페이스 모드를 지원합니다. `c/meta.json`으로 모델 입력을 만드는 도구와 검증용 C 추론 프로그램을 제공합니다.

## 파일 구성

| 파일 | 역할 |
|---|---|
| `flow_extractor.c` | QEMU OpenWrt에서 교차 컴파일 및 실행한 최종 배치 수집 구현 |
| `Makefile` | 호스트 및 OpenWrt용 빌드 |
| `compare_features.py` | Java CICFlowMeter의 28개 피처 대조 및 시간창 4개 검증 |
| `window_features.py` | 초 단위 출발지 시간창 계산 참고 구현 |
| `to_model_input.py` | `c/meta.json` 순서로 CSV를 little-endian float32 바이너리로 변환 |
| `model_input_check.c` | 세 C 트리의 오프라인 입력 검증용 프로그램 |
| `VALIDATION.md` | 정의 조사표, 검증 결과, 후속 작업 |
| `regression_check.py` | 정상 합성 PCAP을 생성하여 경계 조건과 오프라인/재생을 자동 대조 |
| `diagnose_matching.py` | 동일 5-tuple의 참조 시각 오프셋과 매칭률 진단 |

## 1. 호스트 빌드

Ubuntu/WSL의 저장소 루트에서 실행합니다. 검증 환경은 Ubuntu 22.04, GCC 11.4, libpcap 1.10.1입니다.

```bash
sudo apt install build-essential libpcap-dev python3
make -C deploy/extractor
```

## 2. OpenWrt SDK 빌드

실제 VM에서 `ubus call system board`로 대상 버전과 아키텍처를 확인합니다. 기존 실습 이미지에서 사용한 SDK는 25.12.6 x86/64, GCC 14.3.0, musl입니다. [OpenWrt 다운로드](https://downloads.openwrt.org/)의 해당 릴리스·타깃 SDK를 받고 공식 SHA256 목록과 대조한 뒤 일반 사용자로 압축을 해제합니다. SDK 설치 경로에 공백을 피합니다.

SDK에서 libpcap의 개발 헤더와 타깃 라이브러리가 아직 준비되지 않았다면 다음을 실행합니다.

```bash
export SDK_DIR=/absolute/path/to/openwrt-sdk-25.12.6-x86-64_gcc-14.3.0_musl.Linux-x86_64
cd "$SDK_DIR"
./scripts/feeds update base
./scripts/feeds install libpcap
make defconfig
make package/feeds/base/libpcap/compile V=s
```

저장소 루트로 돌아와 빌드합니다. 기존 호스트 바이너리와 타깃 바이너리를 혼용하지 않도록 `-B`를 사용합니다.

```bash
export STAGING_DIR="$SDK_DIR/staging_dir/target-x86_64_musl"
CC="$SDK_DIR/staging_dir/toolchain-x86_64_gcc-14.3.0_musl/bin/x86_64-openwrt-linux-musl-gcc"
make -B -C deploy/extractor CC="$CC" \
  CFLAGS='-Os -Wall -Wextra' \
  CPPFLAGS="-I$STAGING_DIR/usr/include" \
  LDFLAGS="-L$STAGING_DIR/usr/lib"
cp deploy/extractor/flow_extractor /tmp/flow_extractor_openwrt
file /tmp/flow_extractor_openwrt
readelf -l /tmp/flow_extractor_openwrt | grep interpreter
readelf -d /tmp/flow_extractor_openwrt | grep NEEDED
```

OpenWrt에 `libpcap1`이 설치되어 있는지 확인합니다. QEMU 실습망은 기존 `deploy/lab/README.md`에 따라 먼저 실행합니다. 호스트 WSL에서 제공된 로컬 관리 포트를 통해 바이너리를 복사합니다.

```bash
scp -O -P 2222 /tmp/flow_extractor_openwrt root@127.0.0.1:/tmp/
ssh -p 2222 root@127.0.0.1
```

## 3. 실행 방법

### 오프라인 PCAP (WSL 또는 OpenWrt)

```bash
./deploy/extractor/flow_extractor input.pcap > flows.csv
```

호스트에서 실행할 때는 1절의 호스트 컴파일 바이너리를 사용합니다. Ethernet(DLT_EN10MB) 캡처의 IPv4 TCP/UDP가 지원됩니다. 순서가 역전된 타임스탬프는 확인이 필요합니다.

### 실시간 처리 로직의 오프라인 재생

```bash
./deploy/extractor/flow_extractor --replay input.pcap > replay.csv
python3 deploy/extractor/regression_check.py deploy/extractor/flow_extractor /tmp/medsec_boundary
```

PCAP 재생은 실시간의 제한된 상태 테이블·시간창 확정 규칙을 패킷의 캡처 시각으로 실행합니다. 정상 합성 PCAP의 출력은 일반 오프라인 모드와 동일해야 합니다. 패킷을 네트워크에 송신하지 않습니다.

### OpenWrt 실시간 수집

공유기 콘솔에서 실행합니다. 병원망 키트의 인터페이스 이름은 `ip -f inet addr show`로 확인합니다. 예시에서는 관리용 eth5를 제외한 다섯 구역을 수집합니다. 출력과 오류 로그를 구분하며 Ctrl+C로 종료합니다.

```bash
chmod +x /tmp/flow_extractor_openwrt
/tmp/flow_extractor_openwrt --live-multi eth0 eth1 eth2 eth3 eth4 \
  > /tmp/flows.csv 2> /tmp/flows.log
```

실시간 단일 인터페이스 시험은 `--live eth2`를 사용합니다. 단일 모드는 해당 링크의 양방향을 관측하고, 다중 모드는 인터페이스별 수신 방향만 사용합니다. `drop`, `late`, `skipped`, `queue_peak`, `emitted`, `Timeout direction evictions`를 확인합니다. 120초 최대 지속시간과 FIN/RST 종료 기준을 적용합니다. 시간창은 출력 자격이 확정된 Flow만 계산하며, 같은 초와 이전 창의 시작 기록이 확정될 때까지 일부 출력이 지연될 수 있습니다. 최대 지속시간 정책 및 종료 시 남은 결과의 flush를 모니터링하고, WBS 9 통합 시 출력 지연을 고려합니다. `/tmp`는 휘발성 공간이므로 결과를 호스트로 옮깁니다. 수집 CSV에는 IP/포트 키가 있으므로 실습망 외의 원본 로그를 공개 저장소에 넣지 않습니다.

### 동일 입력 검증

합성 실습 트래픽에서만 짧게 `--audit-pcap`을 사용합니다. 캡처 사본에는 256바이트 스냅샷 내 데이터가 포함될 수 있으므로 지속 수집에는 사용하지 않습니다. OpenWrt `/tmp`의 여유 용량을 확인합니다.

```bash
/tmp/flow_extractor_openwrt --live-multi eth0 eth1 eth2 eth3 eth4 \
  --audit-pcap /tmp/audit.pcap > /tmp/live.csv
# Ctrl+C 후 같은 패킷 및 타임스탬프로 재처리
/tmp/flow_extractor_openwrt /tmp/audit.pcap > /tmp/offline.csv
```

호스트로 두 CSV를 복사한 뒤 양쪽에 헤더 이외의 행이 존재하는지 확인하고 순서 차이를 제거하여 비교합니다. 드롭 및 제외 카운트는 별도로 기록합니다.

```bash
test "$(wc -l < live.csv)" -gt 1 && \
diff -u <(LC_ALL=C sort live.csv) <(LC_ALL=C sort offline.csv)
```

## 4. Java CICFlowMeter 설치 및 피처 비교

검증에 사용한 참조 커밋은 `98a5ebad0df579cc8b43eedd3421b3ae87699901`입니다. Ubuntu 22.04에서 OpenJDK 8, Maven 3.6.3, Gradle wrapper 4.2로 빌드했습니다. Java와 오래된 라이브러리는 오프라인 검증용 로컬 작업 환경에만 설치합니다.

```bash
sudo apt install openjdk-8-jdk maven git
export JAVA_HOME=/usr/lib/jvm/java-8-openjdk-amd64
export PATH="$JAVA_HOME/bin:$PATH"
export TZ=UTC
export JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }-Duser.timezone=UTC"
git clone https://github.com/ahlashkari/CICFlowMeter.git
cd CICFlowMeter
git checkout 98a5ebad0df579cc8b43eedd3421b3ae87699901
cd jnetpcap/linux/jnetpcap-1.4.r1425
mvn install:install-file -Dfile=jnetpcap.jar -DgroupId=org.jnetpcap \
  -DartifactId=jnetpcap -Dversion=1.4.1 -Dpackaging=jar
cd ../../..
chmod +x gradlew
./gradlew installDist
cd build/install/CICFlowMeter/bin
mkdir -p /absolute/path/to/output
./cfm /absolute/path/to/input.pcap /absolute/path/to/output
```

저장소 루트에서 동일 PCAP을 추출기에 넣은 CSV와 CICFlowMeter 결과를 비교합니다. Java와 Python의 타임존은 UTC로 동일하게 맞추고 참조 CSV를 새로 생성합니다. 과거 CSV와 매칭되지 않을 경우 `diagnose_matching.py`로 시간대와 키 차이를 확인합니다. 참조 CSV의 Timestamp는 초 단위이므로 5-tuple과 초 단위 시작 시각으로 그룹화하고, 중복 그룹은 발생 순서로 대응합니다. 모든 flow 수가 일치해야 하며 정수형 값은 정확히, 연속형은 상대·절대 허용오차 `1e-6`로 비교합니다. 시간창은 Python 참고 구현으로 대조합니다.

```bash
python3 deploy/extractor/compare_features.py flows.csv input.pcap_Flow.csv
```

## 5. 모델 입력 및 검증용 추론

CSV 38개 컬럼 중 6개 식별 메타데이터와 32개 후보 피처가 들어 있습니다. `c/meta.json`의 피처 순서로 읽고, 음수 시간 행 제외 및 비유한 값 `-1` 치환을 `src/common.py`의 학습 전처리와 맞춥니다. 바이너리의 각 행은 현재 모델 기준 little-endian float32 7개(28바이트)입니다(`c/meta.json`의 피처 수).

```bash
python3 deploy/extractor/to_model_input.py flows.csv c/meta.json input7.csv input7.bin
gcc -O2 -I c/models deploy/extractor/model_input_check.c -o /tmp/model_input_check
/tmp/model_input_check input7.bin > predictions.csv
```

위 C 프로그램은 세 모델의 오프라인 입력·ABI 확인용입니다. `c/meta.json`의 클래스 목록으로 반환 클래스 번호를 해석할 수 있습니다. 모델의 입력 피처 수가 변경되면 검증 프로그램의 배열 크기를 함께 갱신합니다. 세 트리를 모든 flow에 돌려 행동 이름을 대응 모듈에 넘기는 실시간 연결은 WBS 9번에서 수행합니다.

## 6. 검증 상태 및 제약

수정본의 경계 조건, 정상 병원망 PCAP, OpenWrt 동일 입력과 301초 정상 부하의 실시간 안정성을 확인했습니다. 30개 메모리·CPU 시계열을 확보했습니다. 다섯 구간의 정상 통신 수집과 동일 입력 대조도 확인했습니다. WBS 6번에서 전달할 최종 PCAP의 CICFlowMeter 대조는 남았습니다. E6의 전달 지연·처리량 및 높은 부하 시험은 통합 시험과 연계합니다. 자세한 수치, 피처 정의와 남은 항목은 [VALIDATION.md](VALIDATION.md)를 참조합니다.
