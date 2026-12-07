# PrismGuard One-Click Launcher (Windows PowerShell)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

Write-Host "[PrismGuard] Checking Python 3.12 virtual environment..." -ForegroundColor Cyan
if (-not (Test-Path ".venv\Scripts\python.exe")) {
    if (Get-Command uv -ErrorAction SilentlyContinue) {
        uv venv --python 3.12 .venv
        uv pip install --python .venv\Scripts\python.exe -e ".\backend"
    } else {
        python -m venv .venv
        .\.venv\Scripts\pip.exe install -e ".\backend"
    }
}

$Port = if ($env:PRISM_PORT) { $env:PRISM_PORT } else { "8080" }
Write-Host "[PrismGuard] Starting single-port gateway & console on http://127.0.0.1:$Port ..." -ForegroundColor Green
Write-Host "[PrismGuard] OpenAI-compatible base_url: http://127.0.0.1:$Port/v1" -ForegroundColor Yellow
.\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port $Port
