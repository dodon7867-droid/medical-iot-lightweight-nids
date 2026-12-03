# 실제 카메라 연결·Flow 수집 1차 검증

검증일: 2026-12-03 (KST). 기준 코드: 원격 main `ed55813`에서 분기한
`physical-camera-nids`. Ubuntu의 별도 디스크 복사본으로 OpenWrt 25.12.6 x86/64,
1 vCPU·128 MiB와 Alpine 수신자 VM 2대(각 192 MiB)를 실행했다.

| 검증 | 결과 |
|---|---|
| 카메라 전용 eth6 MAC | 52:54:00:aa:00:07 확인 |
| 경로 | 카메라 `/32`만 10.0.60.2 경유, 기본 경로 없음 |
| 방화벽 | `fw4 check` 통과, 카메라 TCP 554 허용 수신자 2개 |
| 공유기 → 실제 카메라 | RTSP OPTIONS 200 OK |
| admin 10.0.40.10 → 카메라 | RTSP OPTIONS 6회 200 OK |
| remote 203.0.113.50 → 카메라 | RTSP OPTIONS 6회 200 OK |
| 동일 150초 eth0/eth1 수집 | 160 packets, 전체 35 flows |
| 실제 카메라 Flow | admin 6 + remote 6 = 12개, 원래 IP로 구분 |
| 캡처 상태 | eth0 observed/recv 124/124, eth1 36/36; drop·ifdrop·late·skipped = 0 |
| 모델 입력 | 12행 × 7개 float32 = 336 bytes, 제외·비유한 치환 0 |
| C 모델 플랫폼 대조 | WSL/OpenWrt의 Flood·Guess·Stage 클래스 번호 36/36 일치 |
| 프로필 테스트 | 6개 통과, Bash 문법·Python 컴파일 검사 통과 |
| 오프라인 디스크 준비 | 폐기용 MBR/ext4 이미지로 router/client 준비, 원본 보존·덮어쓰기 거부 검증 통과 |
| 원본 디스크 | router/admin/remote 3개 SHA256 일치 |
| 원래 작업 폴더 | main HEAD 580025b 유지, 작업 파일 변경 없음 |

수집과 함께 두 클라이언트를 정상 재부팅하여 유한 점검이 동일 구간에 들어오게 했다.
첫 60초 수집은 점검 시작 시각이 달라 remote Flow 1개만 포착했으므로,
양쪽 수신자 식별의 근거로 사용하지 않았다.

실험 증적은 저장소 밖 `~/nids-lab/physical-camera/`에 보관한다.
동일 구간 결과는 `results/20261203T145153Z-physical-flow.KLbEMo/`의
`flows.csv`, `flows.log`, `summary.json`, `model/agreement.json`과 양 플랫폼 예측 CSV다.
로그·디스크·키·인증 정보는 커밋하지 않는다.

이 결과는 정상적인 RTSP OPTIONS와 모델 입력·플랫폼 정합성 검증이다.
인증 없는 DESCRIBE는 401 Unauthorized와 Digest challenge를 반환했다.
인증된 PLAY/RTP 수신, 실제 영상 재생, 선택적 차단과 정상 세션 유지,
실시간 AI Alert/HITL 통합, 탐지 성능·장시간 자원 평가는 후속 검증이다.
추론 빌드에는 기존 생성 모델 헤더의 unused-parameter 경고가 있으며 빌드는 성공했다.

후속 결과: 2026-12-04의 인증된 H.264 수신·선택 차단·복구는
[MEDIA_VALIDATION.md](MEDIA_VALIDATION.md)를 참조한다.
