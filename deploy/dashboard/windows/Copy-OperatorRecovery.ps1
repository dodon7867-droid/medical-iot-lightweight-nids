param([switch]$CheckOnly)
$ErrorActionPreference = 'Stop'
$operatorRecoveryCode = $null
try {
    $null = Invoke-RestMethod -Uri 'http://127.0.0.1:8765/api/bootstrap' -TimeoutSec 8
    $operatorRecoveryCode = (& wsl.exe -d Ubuntu -u medsec -- cat /home/medsec/nids-lab/physical-camera/console/recovery_code 2>$null | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $operatorRecoveryCode -notmatch '^[A-Za-z0-9_-]{32,128}$') { throw 'Recovery code unavailable' }
    if ($CheckOnly) {
        Write-Output 'Recovery helper: server and private code available. Clipboard unchanged.'
    } else {
        Set-Clipboard -Value $operatorRecoveryCode
        Write-Output '운영자 복구 코드를 복사했습니다.'
        Write-Output '관제 화면 → 연결·복구 → 운영자 세션 복구 → 붙여넣기(Ctrl+V)를 진행하세요.'
        Write-Output '코드는 사용 후 변경됩니다. 다른 사람에게 공유하지 마세요.'
    }
} catch {
    Write-Output '복구 코드를 준비할 수 없습니다. 관제 서버 시작.cmd로 서버를 실행한 뒤 다시 시도하세요.'
    if ($CheckOnly) { exit 1 }
} finally { $operatorRecoveryCode = $null }
if (-not $CheckOnly) { $null = Read-Host 'Enter를 누르면 닫힙니다' }
