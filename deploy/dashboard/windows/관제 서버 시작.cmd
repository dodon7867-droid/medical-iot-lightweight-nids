@echo off
chcp 65001 >nul
echo 관제 서버를 시작합니다. 실행 중에는 이 창을 열어 두세요.
echo 종료할 때는 Ctrl+C를 누르세요.
wsl.exe -d Ubuntu -u medsec -- bash /home/medsec/medical-iot-lightweight-nids-physical-camera/deploy/integration/run_console.sh
echo 서버가 종료되었거나 이미 실행 중입니다.
echo 연결 오류가 표시되면 전용 실습 VM과 카메라 전원을 확인하세요.
pause
