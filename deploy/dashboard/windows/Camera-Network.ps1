param([string]$CameraIP,[switch]$Apply)
$ErrorActionPreference='Stop'
if (-not $CameraIP) { $CameraIP=Read-Host '카메라 앱이나 웹 화면에서 확인한 새 IPv4 주소를 입력하세요' }
$cameraAddress=$null
if (-not [Net.IPAddress]::TryParse($CameraIP,[ref]$cameraAddress) -or $cameraAddress.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) { throw '올바른 IPv4 주소가 필요합니다.' }
$client=[Net.Sockets.TcpClient]::new()
try {
    $connection=$client.ConnectAsync($CameraIP,554)
    if (-not $connection.Wait(4000) -or -not $client.Connected) { throw 'Windows TCP 연결 실패' }
} catch { throw '노트북에서 카메라 TCP 554에 접근할 수 없습니다. 같은 핫스팟·카메라 IP·RTSP·기기 간 통신을 확인하세요.' }
finally { $client.Dispose() }
$arguments=@('-d','Ubuntu','-u','medsec','--','python3','/home/medsec/medical-iot-lightweight-nids-physical-camera/deploy/physical-camera/network_switch.py','--camera-ip',$CameraIP)
if ($Apply) { Write-Output '전용 VM의 카메라 경로와 인증 중계를 변경합니다. 영상 연결과 시연 서버가 재시작됩니다.'; $arguments+='--apply' }
& wsl.exe @arguments
if ($LASTEXITCODE -ne 0) { throw 'WSL/VM 경로 확인을 완료하지 못했습니다. 기존 설정과 출력 내용을 확인하세요.' }
if ($Apply) {
    Write-Output '새 경로를 적용했습니다. 관제 서버를 시작합니다. 이 창을 열어 두세요.'
    & wsl.exe -d Ubuntu -u medsec -- bash /home/medsec/medical-iot-lightweight-nids-physical-camera/deploy/integration/run_console.sh
} else { Write-Output '읽기 전용 점검을 완료했습니다. 실제 주소 변경에는 「카메라 새 IP 적용.cmd」를 사용하세요.' }
