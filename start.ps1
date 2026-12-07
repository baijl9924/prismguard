# PrismGuard One-Click Launcher (Windows PowerShell)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

Write-Host "[PrismGuard] Checking Python (>=3.11) virtual environment..." -ForegroundColor Cyan
if (-not (Test-Path ".venv\Scripts\python.exe")) {
    $PyCmd = $null
    foreach ($cand in @("python", "py")) {
        if (Get-Command $cand -ErrorAction SilentlyContinue) {
            try {
                & $cand -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)"
                if ($LASTEXITCODE -eq 0) {
                    $PyCmd = $cand
                    break
                }
            } catch {}
        }
    }

    if (Get-Command uv -ErrorAction SilentlyContinue) {
        if ($PyCmd) {
            uv venv --python $PyCmd .venv
        } else {
            uv venv .venv
        }
        uv pip install --python .venv\Scripts\python.exe -e ".\backend"
    } else {
        if (-not $PyCmd) {
            Write-Error "[PrismGuard] Python >= 3.11 is required and was not found in PATH."
            exit 1
        }
        & $PyCmd -m venv .venv
        .\.venv\Scripts\python.exe -m pip install --upgrade pip
        .\.venv\Scripts\pip.exe install -e ".\backend"
    }
}

# Auto-build frontend console if dist/index.html is missing and npm is available
if (-not (Test-Path "frontend\dist\index.html") -and (Get-Command npm -ErrorAction SilentlyContinue)) {
    Write-Host "[PrismGuard] frontend\dist\index.html missing; building Web Console..." -ForegroundColor Cyan
    Push-Location "frontend"
    try {
        if (Test-Path "package-lock.json") {
            npm ci
        } else {
            npm install
        }
        npm run build
    } finally {
        Pop-Location
    }
}

$HostAddr = if ($env:PRISM_HOST) { $env:PRISM_HOST } else { "127.0.0.1" }
$Port = if ($env:PRISM_PORT) { $env:PRISM_PORT } else { "8080" }
Write-Host "[PrismGuard] Starting single-port gateway & console on http://${HostAddr}:${Port} ..." -ForegroundColor Green
Write-Host "[PrismGuard] OpenAI-compatible base_url: http://${HostAddr}:${Port}/v1" -ForegroundColor Yellow
.\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host $HostAddr --port $Port
