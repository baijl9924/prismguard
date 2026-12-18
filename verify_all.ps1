# PrismGuard V4.5 — Single-Command Offline Judge Verification Suite (Windows PowerShell)
# Runs:
#   [1/4] Backend Pytest Suite (backend/tests)
#   [2/4] Frontend Vitest Suite (frontend/ npm test)
#   [3/4] Enterprise Zero-Magic-Word Regression (80) + V4.0 Algorithmic Audit Smoke Check (RootGuard / FPE / Conformal)
#   [4/4] Independent PV Blind (n=120) SHA-256 + Real Cloud LLM Proof Zero-Leak Audit

$ErrorActionPreference = "Continue"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$env:PYTHONUTF8 = "1"
$env:PYTHONIOENCODING = "utf-8"

# Locate Python interpreter (.venv preferred, fallback to PATH python/py)
$PythonBin = $null
if (Test-Path (Join-Path $Root ".venv\Scripts\python.exe")) {
    $PythonBin = (Resolve-Path (Join-Path $Root ".venv\Scripts\python.exe")).Path
} else {
    foreach ($cand in @("python", "python3", "py")) {
        if (Get-Command $cand -ErrorAction SilentlyContinue) {
            $PythonBin = $cand
            break
        }
    }
}

if (-not $PythonBin) {
    Write-Host "[ERROR] Python >= 3.11 interpreter not found (.venv\Scripts\python.exe or PATH)." -ForegroundColor Red
    exit 1
}

Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host "  PrismGuard V4.5 — Offline Judge Reproducibility Verification Suite" -ForegroundColor Cyan
Write-Host "  Python: $PythonBin" -ForegroundColor DarkCyan
Write-Host "========================================================================" -ForegroundColor Cyan

$Results = @()
$AnyFailed = $false

# ----------------------------------------------------------------------------
# [1/4] Backend Pytest Suite
# ----------------------------------------------------------------------------
Write-Host ""
Write-Host "[1/4] Running Backend Pytest Suite (pytest -q backend/tests) ..." -ForegroundColor Yellow
$Sw1 = [System.Diagnostics.Stopwatch]::StartNew()
$OldPyPath = $env:PYTHONPATH
$env:PYTHONPATH = (Join-Path $Root "backend")
$PytestOut = & $PythonBin -m pytest -q backend/tests 2>&1
$PytestCode = $LASTEXITCODE
$env:PYTHONPATH = $OldPyPath
$Sw1.Stop()

$PytestOut | ForEach-Object { Write-Host $_ }
$PytestSummaryLine = ($PytestOut | ForEach-Object { "$_" } | Where-Object { $_ -match '\d+\s+passed' } | Select-Object -Last 1)
if (-not $PytestSummaryLine) { $PytestSummaryLine = "exit=$PytestCode" }
$Status1 = if ($PytestCode -eq 0) { "PASS" } else { $AnyFailed = $true; "FAIL" }
$Results += [PSCustomObject]@{
    Stage    = "1. Backend Pytest"
    Status   = $Status1
    Duration = ("{0:N1}s" -f $Sw1.Elapsed.TotalSeconds)
    Detail   = $PytestSummaryLine.Trim()
}

# ----------------------------------------------------------------------------
# [2/4] Frontend Vitest Suite
# ----------------------------------------------------------------------------
Write-Host ""
Write-Host "[2/4] Running Frontend Vitest Suite (frontend: npm test) ..." -ForegroundColor Yellow
$Sw2 = [System.Diagnostics.Stopwatch]::StartNew()
$NpmCmd = Get-Command npm -ErrorAction SilentlyContinue
if (-not $NpmCmd) {
    $Sw2.Stop()
    Write-Host "[FAIL] npm not found in PATH." -ForegroundColor Red
    $AnyFailed = $true
    $Results += [PSCustomObject]@{
        Stage    = "2. Frontend Vitest"
        Status   = "FAIL"
        Duration = ("{0:N1}s" -f $Sw2.Elapsed.TotalSeconds)
        Detail   = "npm not found in PATH"
    }
} else {
    Push-Location (Join-Path $Root "frontend")
    try {
        $VitestOut = & npm test 2>&1
        $VitestCode = $LASTEXITCODE
    } finally {
        Pop-Location
    }
    $Sw2.Stop()
    $VitestOut | ForEach-Object { Write-Host $_ }
    $VitestSummaryLine = ($VitestOut | ForEach-Object { ("$_" -replace '\x1b\[[0-9;]*[A-Za-z]', '') } | Where-Object { $_ -match 'Tests\s+\d+\s+passed' } | Select-Object -Last 1)
    if (-not $VitestSummaryLine) { $VitestSummaryLine = "exit=$VitestCode" }
    $Status2 = if ($VitestCode -eq 0) { "PASS" } else { $AnyFailed = $true; "FAIL" }
    $Results += [PSCustomObject]@{
        Stage    = "2. Frontend Vitest"
        Status   = $Status2
        Duration = ("{0:N1}s" -f $Sw2.Elapsed.TotalSeconds)
        Detail   = ($VitestSummaryLine.Trim() -replace '\s+', ' ')
    }
}

# ----------------------------------------------------------------------------
# [3/4] OOD 80 + V4.0 Algorithmic Audit Smoke Check
# ----------------------------------------------------------------------------
Write-Host ""
Write-Host "[3/4] Running Enterprise Zero-Magic-Word Regression (80) + V4.0 Algorithmic Audit Smoke Check ..." -ForegroundColor Yellow
$Sw3 = [System.Diagnostics.Stopwatch]::StartNew()

$AuditScript = @'
import gc
import json
import sys
import tempfile
from pathlib import Path

root = Path.cwd()
sys.path.insert(0, str(root / "backend"))
sys.path.insert(0, str(root))

from app.engine.decision import PolicyDecisionEngine
from app.engine.kb_store import KnowledgeBaseStore
from app.engine.l1_scanner import L1Scanner
from app.engine.l2_semantic import L2SemanticEngine
from benchmarks.suites.v40_audits import (
    run_conformal_calibration_audit,
    run_fpe_fidelity_audit,
    run_ood_v40_zero_tuning_eval,
    run_rootguard_cross_session_audit,
)

with tempfile.TemporaryDirectory(prefix="prism_verify_", ignore_cleanup_errors=True) as td:
    kb = KnowledgeBaseStore(db_path=Path(td) / "kb.db")
    l1 = L1Scanner(kb)
    l2 = L2SemanticEngine(kb)
    eng = PolicyDecisionEngine(l1, l2)

    ood = run_ood_v40_zero_tuning_eval(eng, kb)
    rg = run_rootguard_cross_session_audit(l1)
    fpe = run_fpe_fidelity_audit(l1)
    conf = run_conformal_calibration_audit(l2)

    if hasattr(kb, "close"):
        kb.close()
    del eng, l2, l1, kb
    gc.collect()

strict = ood["prismguard_strict"]
smart = ood["prismguard_smart_cloak"]
rg_v40 = rg["with_rootguard_v40"]
fpe_p95 = fpe["per_op_latency_ms"]["p95"]
conf_n = conf.get("calibration_corpus_n", 0)
conf_05 = next((c for c in conf.get("calibration_curve", []) if abs(float(c.get("alpha", 0)) - 0.05) < 1e-6), {})

print(f"  OOD-80 Strict F1      : {strict['f1']*100:.2f}% (Recall={strict['recall']*100:.1f}%, FPR={strict['false_positive_rate']*100:.2f}%, P95={strict['latency_ms']['p95']:.2f}ms)")
print(f"  OOD-80 Smart 3-Class  : {smart['three_class_accuracy']*100:.2f}% (P95={smart['latency_ms']['p95']:.2f}ms)")
print(f"  RootGuard 200-Session : defense_verified={rg['defense_verified']} (post_escalation_leaks={rg_v40['exact_numeric_bytes_leaked_after_escalation']}B, hmac_zero_plaintext={rg_v40['zero_plaintext_hmac_ledger_verified']})")
print(f"  Preempt FF1 FPE (100) : format={fpe['format_preservation_rate']*100:.1f}%, roundtrip={fpe['lossless_roundtrip_rate']*100:.1f}%, unlink={fpe['cross_session_unlinkability_unique_of_20']}/20, P95={fpe_p95:.4f}ms")
print(f"  Split Conformal       : available={conf['available']}, cal_n={conf_n}, alpha=0.05 LOO_cov={conf_05.get('loo_empirical_coverage')}")

checks = [
    ("OOD-80 Strict F1 >= 95%", strict["f1"] >= 0.95),
    ("OOD-80 Strict P95 < 100ms", strict["latency_ms"]["p95"] < 100.0),
    ("RootGuard Defense Verified", bool(rg["defense_verified"])),
    ("FPE Format 100%", fpe["format_preservation_rate"] >= 1.0),
    ("FPE Roundtrip 100%", fpe["lossless_roundtrip_rate"] >= 1.0),
    ("FPE Latency < 0.2ms", fpe_p95 < 0.2),
    ("Conformal Calibrated", bool(conf["available"]) and conf_n > 0),
]
failed = [name for name, ok in checks if not ok]
summary = (
    f"OOD80 F1={strict['f1']*100:.2f}% P95={strict['latency_ms']['p95']:.1f}ms | "
    f"RG={rg['defense_verified']} | FPE={fpe['lossless_roundtrip_rate']*100:.0f}%({fpe_p95:.3f}ms) | "
    f"Conf n={conf_n}"
)
print("VERIFY_SUMMARY:" + summary)
if failed:
    print("FAILED_CHECKS:" + ", ".join(failed), file=sys.stderr)
    raise SystemExit(1)
'@

$AuditOut = $AuditScript | & $PythonBin - 2>&1
$AuditCode = $LASTEXITCODE
$Sw3.Stop()

$AuditOut | ForEach-Object { Write-Host $_ }
$AuditSummaryLine = ($AuditOut | ForEach-Object { "$_" } | Where-Object { $_ -like 'VERIFY_SUMMARY:*' } | Select-Object -Last 1)
if ($AuditSummaryLine) {
    $AuditSummaryLine = $AuditSummaryLine.Substring("VERIFY_SUMMARY:".Length)
} else {
    $AuditSummaryLine = "exit=$AuditCode"
}
$Status3 = if ($AuditCode -eq 0) { "PASS" } else { $AnyFailed = $true; "FAIL" }
$Results += [PSCustomObject]@{
    Stage    = "3. OOD80 + V4.0 Audits"
    Status   = $Status3
    Duration = ("{0:N1}s" -f $Sw3.Elapsed.TotalSeconds)
    Detail   = $AuditSummaryLine
}

# ----------------------------------------------------------------------------
# [4/4] Independent PV Blind (n=120) SHA-256 & Real Cloud LLM Proof Audit
# ----------------------------------------------------------------------------
Write-Host ""
Write-Host "[4/4] Verifying PV Independent Blind (n=120) SHA-256 & Real Live LLM Proof Zero-Leak ..." -ForegroundColor Yellow
$Sw4 = [System.Diagnostics.Stopwatch]::StartNew()

$EvidenceScript = @'
import hashlib
import json
import sys
from pathlib import Path

root = Path.cwd()
bm = root / "benchmarks"
pv_ds = bm / "dataset_pv_independent_blind.jsonl"
pv_manifest = bm / "pv_independent_blind_manifest.json"
pv_eval = bm / "pv_independent_blind_eval.json"
live_proof = bm / "live_llm_conformal_proof.json"

missing_files = [str(p.relative_to(root)) for p in (pv_ds, pv_manifest, pv_eval, live_proof) if not p.exists()]
if missing_files:
    print("MISSING_FILES:" + ", ".join(missing_files), file=sys.stderr)
    raise SystemExit(1)

actual_sha = hashlib.sha256(pv_ds.read_bytes().replace(b'\r\n', b'\n')).hexdigest()
manifest = json.loads(pv_manifest.read_text(encoding="utf-8"))
eval_data = json.loads(pv_eval.read_text(encoding="utf-8"))
live_data = json.loads(live_proof.read_text(encoding="utf-8"))

smart = eval_data.get("prismguard_smart_cloak") or {}
scenarios = live_data.get("scenarios") or []

# Independently verify zero raw mapping originals leaked into any cloud_wiretap_prompt
wiretap_leaks = 0
for sc in scenarios:
    if sc.get("action") == "BLOCK":
        if int(sc.get("egress_bytes") or 0) != 0:
            wiretap_leaks += 1
        continue
    wp = str(sc.get("cloud_wiretap_prompt") or "")
    for mp in sc.get("mappings") or []:
        orig = str(mp.get("original") or "").strip()
        if orig and len(orig) >= 2 and orig in wp:
            wiretap_leaks += 1

models = []
for sc in scenarios:
    m = sc.get("upstream_model")
    if m and m not in models:
        models.append(m)

print(f"  PV Blind Dataset      : n={eval_data.get('total_samples')} | SHA256={actual_sha[:12]}... (manifest_match={actual_sha == manifest.get('dataset_sha256')})")
print(f"  PV Blind Zero-Tuning  : Smart F1={smart.get('f1', 0)*100:.2f}% | Recall={smart.get('recall', 0)*100:.2f}% | 3-Class={smart.get('three_class_accuracy', 0)*100:.2f}% | P95={smart.get('latency_ms', {}).get('p95', 0):.2f}ms")
print(f"  Live Cloud LLM Proof  : {len(scenarios)} scenarios | models={','.join(models)} | zero_leak={live_data.get('all_scenarios_zero_leak')} | wiretap_leaks={wiretap_leaks} | restored_ok={live_data.get('all_restored_checks_verified')}")

checks = [
    ("PV Blind SHA256 matches manifest", actual_sha == manifest.get("dataset_sha256")),
    ("PV Blind SHA256 matches eval", actual_sha == eval_data.get("dataset_sha256")),
    ("PV Blind zero_tuning_verified", bool(eval_data.get("zero_tuning_verified"))),
    ("PV Blind Smart F1 >= 90%", float(smart.get("f1", 0)) >= 0.90),
    ("PV Blind Smart Recall >= 95%", float(smart.get("recall", 0)) >= 0.95),
    ("Live Proof >= 4 scenarios", len(scenarios) >= 4),
    ("Live Proof all_scenarios_zero_leak", bool(live_data.get("all_scenarios_zero_leak"))),
    ("Live Proof independent wiretap 0 leaks", wiretap_leaks == 0),
    ("Live Proof all_restored_checks_verified", bool(live_data.get("all_restored_checks_verified"))),
]
failed = [name for name, ok in checks if not ok]
summary = (
    f"PV-Blind n={eval_data.get('total_samples')} SHA256 OK F1={smart.get('f1', 0)*100:.2f}% | "
    f"LiveProof {len(scenarios)}sc ({'+'.join(models)}) 0-leak"
)
print("VERIFY_SUMMARY:" + summary)
if failed:
    print("FAILED_CHECKS:" + ", ".join(failed), file=sys.stderr)
    raise SystemExit(1)
'@

$EvidenceOut = $EvidenceScript | & $PythonBin - 2>&1
$EvidenceCode = $LASTEXITCODE
$Sw4.Stop()

$EvidenceOut | ForEach-Object { Write-Host $_ }
$EvidenceSummaryLine = ($EvidenceOut | ForEach-Object { "$_" } | Where-Object { $_ -like 'VERIFY_SUMMARY:*' } | Select-Object -Last 1)
if ($EvidenceSummaryLine) {
    $EvidenceSummaryLine = $EvidenceSummaryLine.Substring("VERIFY_SUMMARY:".Length)
} else {
    $EvidenceSummaryLine = "exit=$EvidenceCode"
}
$Status4 = if ($EvidenceCode -eq 0) { "PASS" } else { $AnyFailed = $true; "FAIL" }
$Results += [PSCustomObject]@{
    Stage    = "4. PV Blind & Live Proof"
    Status   = $Status4
    Duration = ("{0:N1}s" -f $Sw4.Elapsed.TotalSeconds)
    Detail   = $EvidenceSummaryLine
}

# ----------------------------------------------------------------------------
# Summary Table
# ----------------------------------------------------------------------------
Write-Host ""
Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host "  PrismGuard V4.0 Verification Summary" -ForegroundColor Cyan
Write-Host "========================================================================" -ForegroundColor Cyan
$Results | Format-Table -Property Stage, Status, Duration, Detail -AutoSize | Out-String | ForEach-Object { Write-Host $_ }

if ($AnyFailed) {
    Write-Host "[RESULT] FAILED — One or more verification stages did not pass." -ForegroundColor Red
    exit 1
}

Write-Host "[RESULT] ALL CHECKS PASSED (exit 0) — PrismGuard V4.0 Verified Offline." -ForegroundColor Green
exit 0
