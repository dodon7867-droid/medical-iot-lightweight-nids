# 인증된 H.264 수신과 선택적 차단·복구 검증

검증일: **2026-12-04 KST**. 실제 YI 카메라, OpenWrt 전용 실험 공유기,
`admin=10.0.40.10`, `remote=203.0.113.50`을 사용했다.
RTSP Digest(MD5) 인증 후 DESCRIBE/SETUP/PLAY 200 OK,
TCP interleaved RTP/H.264와 IDR NAL 수신을 확인했다.

| 구간 | admin 수신 payload 증가 | remote 수신 payload 증가 |
|---|---:|---:|
| 기준 관측 6초 | 572,234 bytes | 580,047 bytes |
| 차단·4초 대기 후 10초 관측 | **1,011,349 bytes** | **0 bytes** |
| 차단 해제 후 복구 확인 구간 | 177,776 bytes | 97,145 bytes |

정상 admin은 세션 수 1개를 유지했고 차단 관측 구간에 재접속이 없었다.
remote는 차단 후 두 번째 세션으로 재접속하여 수신을 복구했다.
공유기의 임시 차단 테이블은 제거됐으며 별도 조회로 부재를 확인했다.
해당 규칙의 드롭 카운터는 remote→camera 13 packets/660 bytes,
camera→remote 103 packets/73,757 bytes였다.

복구 판정 시점의 누적 카운터:

| 수신자 | RTP packets | RTP payload bytes | H.264 NAL units | IDR NAL units | 세션 수 |
|---|---:|---:|---:|---:|---:|
| admin | 2,179 | 2,502,419 | 570 | 19 | 1 |
| remote | 760 | 872,252 | 195 | 7 | 2 |

수신기는 RTP v2 헤더와 SDP에서 협상한 H.264 payload type을 확인한다.
단일 NAL, STAP-A, FU-A 시작 조각의 NAL type을 집계한다.
NAL 개수와 IDR 개수는 디코딩 프레임 수와 다르다.
카메라는 PLAY 응답보다 앞서 RTCP를 보낼 수 있어 해당 순서를 처리했다.

증적은 저장소 밖 `~/nids-lab/physical-camera/results/media-20261203T151354Z/`의
`media_summary.json`, `media_events.json`, `blocked_nft.json` 및 개인 시리얼 로그에 있다.
계정·원본 영상·개인 디스크·개인키는 커밋하지 않는다.

검증 범위: 인증된 실제 영상 데이터 수신, OpenWrt 경유, 수신자별 선택 차단,
정상 수신자 세션 유지, 차단 해제 후 수신 복구.
화면 디코딩·가시적 영상 품질, 실제 위협 탐지 성능, 자동 차단,
대시보드·관리자 승인 연동, 장시간 성능 평가는 이 시험에 포함하지 않았다.

회귀 검사는 모의 카메라의 qop=auth Digest 인증, PLAY 이전 RTCP,
RTP/H.264 수신, 잘못된 비밀번호 중단을 확인한다.
오프라인 디스크 준비 검사는 작은 MBR/ext4 이미지와 추가 비공개 파일을 사용해
원본 보존·파일 readback·기존 대상 덮어쓰기 거부를 확인한다.
프로필 6개, 디스크 준비 1개, RTSP 수신기 2개로 총 9개 검사를 통과했다.
원본 router/admin/remote 디스크 3개의 SHA256도 유지됐다.

프로토콜 근거: [RFC 2326 §10.12](https://www.rfc-editor.org/rfc/rfc2326.html#section-10.12),
[RFC 7616 Digest](https://www.rfc-editor.org/rfc/rfc7616.html).
