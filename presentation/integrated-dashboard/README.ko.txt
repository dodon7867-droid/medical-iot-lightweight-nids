발표/시연 통합 진입점

루트 docs/TEAM_GUIDE_KO.md: 팀 인수인계와 준비된 노트북 운영
루트 docs/REPRODUCTION.md: 새 PC의 전제조건과 구동 순서
루트 docs/PRESENTATION_STRATEGY.md: 275초 발표 + 25초 여유, 사회적 가치/기술 근거/한계
루트 docs/ARCHITECTURE.md: 물리/가상 분리 구성도와 차단 의사결정

python presentation/doctor.py --profile slides
python presentation/start_integration.py
http://127.0.0.1:8883/ 에서 발표자료/실물 모니터/가상 KIT/안내 선택

기존 VM/카메라 로컬 설정은 배포 ZIP에 포함하지 않습니다. 전체 재현은 별도 VM 이미지/빌드/계정이 필요합니다.
main 동결 모델/Run B를 변경하거나 물리 카메라 브랜치를 main에 병합하지 않습니다.
