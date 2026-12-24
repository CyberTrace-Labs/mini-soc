 
$ErrorActionPreference = "Stop"
 
Set-Location $PSScriptRoot
 
$python = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
 
if (-not (Test-Path $python)) {
    throw "Virtual environment not found."
}
 
Clear-Host
 
Write-Host "====================================" -ForegroundColor Cyan
Write-Host "       CYBER TRACE - MINI SOC" -ForegroundColor Cyan
Write-Host "====================================" -ForegroundColor Cyan
 
$env:SECRET_KEY = (& $python -c "import secrets; print(secrets.token_hex(32))")
 
$worker = $null
 
try {
    Write-Host "[+] Starting SOC Automation..." -ForegroundColor Green
 
    $worker = Start-Process `
        -FilePath $python `
        -ArgumentList "soc-engine/soc_worker.py" `
        -WorkingDirectory $PSScriptRoot `
        -NoNewWindow `
        -PassThru
 
    Start-Sleep -Seconds 2
 
    if ($worker.HasExited) {
        throw "SOC Automation failed to start."
    }
 
    Write-Host "[+] Starting Flask Server..." -ForegroundColor Green
    Write-Host "[+] URL: http://127.0.0.1:5000" -ForegroundColor Cyan
 
    & $python -m flask --app web-app/app.py run --host 127.0.0.1 --port 5000 --no-reload
}
finally {
    if ($worker -and -not $worker.HasExited) {
        Stop-Process -Id $worker.Id
    }
 
    Remove-Item Env:SECRET_KEY -ErrorAction SilentlyContinue
 
    Write-Host "CYBER TRACE stopped." -ForegroundColor Yellow
}
 