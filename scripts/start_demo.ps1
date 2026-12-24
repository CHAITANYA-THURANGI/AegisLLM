param(
    [switch]$Tunnel
)

$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)

if (-not (Test-Path "frontend\dist\index.html")) {
    Write-Host "Building React frontend dist bundle..." -ForegroundColor Cyan
    Push-Location "frontend"
    npm run build
    Pop-Location
}

Write-Host "Starting AegisLLM FastAPI + UI Server on http://127.0.0.1:8000 ..." -ForegroundColor Green
if ($Tunnel) {
    $job = Start-Job -ScriptBlock {
        param($repoDir)
        Set-Location $repoDir
        python -m uvicorn aegisllm.proxy_app:app --host 127.0.0.1 --port 8000
    } -ArgumentList (Get-Location).Path
    Start-Sleep -Seconds 3
    Write-Host "Opening Cloudflare Quick Tunnel (Ctrl+C stops tunnel and server)..." -ForegroundColor Cyan
    try {
        cloudflared tunnel --url http://127.0.0.1:8000
    } finally {
        Stop-Job $job -ErrorAction SilentlyContinue
        Remove-Job $job -ErrorAction SilentlyContinue
    }
} else {
    python -m uvicorn aegisllm.proxy_app:app --host 127.0.0.1 --port 8000
}
