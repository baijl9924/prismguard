# PrismGuard One-Click Launcher (Windows PowerShell — V4.0 Hardened)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

# 1. Safely load .env without overriding already-set environment variables
if (Test-Path ".env") {
    Get-Content ".env" -Encoding UTF8 | ForEach-Object {
        $line = $_.Trim()
        if ([string]::IsNullOrWhiteSpace($line) -or $line.StartsWith("#")) { return }
        $idx = $line.IndexOf("=")
        if ($idx -gt 0) {
            $k = $line.Substring(0, $idx).Trim()
            $v = $line.Substring($idx + 1).Trim()
            if ($k -match '^[A-Za-z_][A-Za-z0-9_]*$') {
                if (($v.StartsWith('"') -and $v.EndsWith('"')) -or ($v.StartsWith("'") -and $v.EndsWith("'"))) {
                    if ($v.Length -ge 2) { $v = $v.Substring(1, $v.Length - 2) }
                }
                if (-not (Test-Path "Env:$k")) {
                    Set-Item -Path "Env:$k" -Value $v
                }
            }
        }
    }
}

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
        uv pip install --python .venv\Scripts\python.exe -e ".\backend[en-ner]"
    } else {
        if (-not $PyCmd) {
            Write-Error "[PrismGuard] Python >= 3.11 is required and was not found in PATH."
            exit 1
        }
        & $PyCmd -m venv .venv
        .\.venv\Scripts\python.exe -m pip install --upgrade pip
        .\.venv\Scripts\pip.exe install -e ".\backend[en-ner]"
    }
}

# 2. Verify core backend dependencies (including pypdf, Pillow & EN NER stack)
& .\.venv\Scripts\python.exe -c "import fastapi, uvicorn, onnxruntime, tokenizers, cryptography, defusedxml, pypdf, PIL, presidio_analyzer, spacy, en_core_web_sm" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "[PrismGuard] Installing/updating missing backend dependencies..." -ForegroundColor Yellow
    if (Get-Command uv -ErrorAction SilentlyContinue) {
        uv pip install --python .venv\Scripts\python.exe -e ".\backend[en-ner]"
    } else {
        .\.venv\Scripts\pip.exe install -e ".\backend[en-ner]"
    }
}

# 3. Verify offline int8 ONNX model artifacts exist
if (-not (Test-Path "models\bge-small-zh-v1.5-int8\model_quantized.onnx") -or -not (Test-Path "models\bge-small-zh-v1.5-int8\tokenizer.json")) {
    Write-Error "[PrismGuard] Offline L2 ONNX model missing under models\bge-small-zh-v1.5-int8\."
    exit 1
}

# 4. Auto-build frontend console if dist/index.html is missing and npm is available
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
$Port = if ($env:PRISM_PORT) { [int]$env:PRISM_PORT } else { 8080 }
$Workers = if ($env:PRISM_WORKERS) { [int]$env:PRISM_WORKERS } else { 1 }

# 5. Check whether target port is already occupied
$ProbeHost = if ($HostAddr -in @("0.0.0.0", "::")) { "127.0.0.1" } else { $HostAddr }
$PortOccupied = $false
try {
    $TcpClient = New-Object System.Net.Sockets.TcpClient
    $AsyncResult = $TcpClient.BeginConnect($ProbeHost, $Port, $null, $null)
    if ($AsyncResult.AsyncWaitHandle.WaitOne(400, $false)) {
        $TcpClient.EndConnect($AsyncResult)
        $PortOccupied = $true
    }
    $TcpClient.Close()
} catch {}
if ($PortOccupied) {
    Write-Error "[PrismGuard] Port $Port is already in use on $HostAddr. Set PRISM_PORT=<free_port> or stop the existing process."
    exit 1
}

# 6. Security warning for non-loopback bindings
if ($HostAddr -notin @("127.0.0.1", "localhost", "::1")) {
    if ([string]::IsNullOrWhiteSpace($env:PRISM_ADMIN_TOKEN)) {
        Write-Warning "[PrismGuard] Binding to non-loopback host ($HostAddr) with empty PRISM_ADMIN_TOKEN! Non-loopback admin/MCP requests will fail-closed (HTTP 401)."
    }
    if ([string]::IsNullOrWhiteSpace($env:PRISM_ALLOWED_ORIGINS)) {
        Write-Host "[PrismGuard] TIP: Behind a reverse proxy or custom domain, set PRISM_ALLOWED_ORIGINS and PRISM_TRUSTED_PROXIES in .env." -ForegroundColor Yellow
    }
}

Write-Host "[PrismGuard] Starting single-port gateway & console on http://${HostAddr}:${Port} (workers=$Workers) ..." -ForegroundColor Green
Write-Host "[PrismGuard] OpenAI-compatible base_url: http://${HostAddr}:${Port}/v1" -ForegroundColor Yellow

$UvicornArgs = @(
    "-m", "uvicorn", "app.main:app",
    "--app-dir", "backend",
    "--host", $HostAddr,
    "--port", "$Port",
    "--timeout-graceful-shutdown", "30"
)
if (-not [string]::IsNullOrWhiteSpace($env:PRISM_TRUSTED_PROXIES)) {
    $UvicornArgs += @("--proxy-headers", "--forwarded-allow-ips", $env:PRISM_TRUSTED_PROXIES)
}
if ($Workers -gt 1) {
    $UvicornArgs += @("--workers", "$Workers")
}

& .\.venv\Scripts\python.exe @UvicornArgs
