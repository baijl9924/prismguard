#!/usr/bin/env bash
# PrismGuard V4.0 — Single-Command Offline Judge Verification Suite (Linux / macOS)
# Runs:
#   [1/4] Backend Pytest Suite (backend/tests)
#   [2/4] Frontend Vitest Suite (frontend/ npm test)
#   [3/4] Enterprise Zero-Magic-Word Regression (80) + V4.0 Algorithmic Audit Smoke Check (RootGuard / FPE / Conformal)
#   [4/4] Independent PV Blind (n=120) SHA-256 + Real Cloud LLM Proof Zero-Leak Audit

set -uo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

export PYTHONUTF8=1
export PYTHONIOENCODING=utf-8

# Locate Python interpreter (.venv preferred, fallback to PATH python3/python)
PYTHON_BIN=""
if [ -x "$ROOT_DIR/.venv/bin/python" ]; then
  PYTHON_BIN="$ROOT_DIR/.venv/bin/python"
elif [ -x "$ROOT_DIR/.venv/Scripts/python.exe" ]; then
  PYTHON_BIN="$ROOT_DIR/.venv/Scripts/python.exe"
else
  for cand in python3 python; do
    if command -v "$cand" >/dev/null 2>&1; then
      PYTHON_BIN="$(command -v "$cand")"
      break
    fi
  done
fi

if [ -z "$PYTHON_BIN" ]; then
  echo "[ERROR] Python >= 3.11 interpreter not found (.venv/bin/python or PATH)." >&2
  exit 1
fi

echo "========================================================================"
echo "  PrismGuard V4.0 — Offline Judge Reproducibility Verification Suite"
echo "  Python: $PYTHON_BIN"
echo "========================================================================"

ANY_FAILED=0

# ----------------------------------------------------------------------------
# [1/4] Backend Pytest Suite
# ----------------------------------------------------------------------------
echo ""
echo "[1/4] Running Backend Pytest Suite (pytest -q backend/tests) ..."
T1_START="$(date +%s)"
PYTEST_LOG="$(mktemp)"
PYTHONPATH="$ROOT_DIR/backend" "$PYTHON_BIN" -m pytest -q backend/tests >"$PYTEST_LOG" 2>&1
PYTEST_CODE=$?
T1_END="$(date +%s)"
T1_DUR=$((T1_END - T1_START))
cat "$PYTEST_LOG"
PYTEST_DETAIL="$(grep -E '[0-9]+ passed' "$PYTEST_LOG" | tail -n 1 || echo "exit=$PYTEST_CODE")"
rm -f "$PYTEST_LOG"
if [ "$PYTEST_CODE" -eq 0 ]; then
  STATUS1="PASS"
else
  STATUS1="FAIL"
  ANY_FAILED=1
fi

# ----------------------------------------------------------------------------
# [2/4] Frontend Vitest Suite
# ----------------------------------------------------------------------------
echo ""
echo "[2/4] Running Frontend Vitest Suite (frontend: npm test) ..."
T2_START="$(date +%s)"
if ! command -v npm >/dev/null 2>&1; then
  T2_END="$(date +%s)"
  T2_DUR=$((T2_END - T2_START))
  STATUS2="FAIL"
  VITEST_DETAIL="npm not found in PATH"
  ANY_FAILED=1
  echo "[FAIL] npm not found in PATH." >&2
else
  VITEST_LOG="$(mktemp)"
  (cd "$ROOT_DIR/frontend" && npm test) >"$VITEST_LOG" 2>&1
  VITEST_CODE=$?
  T2_END="$(date +%s)"
  T2_DUR=$((T2_END - T2_START))
  cat "$VITEST_LOG"
  VITEST_DETAIL="$(sed -E 's/\x1b\[[0-9;]*[A-Za-z]//g' "$VITEST_LOG" | grep -E 'Tests[[:space:]]+[0-9]+[[:space:]]+passed' | tail -n 1 | tr -s ' ' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' || true)"
  if [ -z "$VITEST_DETAIL" ]; then VITEST_DETAIL="exit=$VITEST_CODE"; fi
  rm -f "$VITEST_LOG"
  if [ "$VITEST_CODE" -eq 0 ]; then
    STATUS2="PASS"
  else
    STATUS2="FAIL"
    ANY_FAILED=1
  fi
fi

# ----------------------------------------------------------------------------
# [3/4] OOD 80 + V4.0 Algorithmic Audit Smoke Check
# ----------------------------------------------------------------------------
echo ""
echo "[3/4] Running Enterprise Zero-Magic-Word Regression (80) + V4.0 Algorithmic Audit Smoke Check ..."
T3_START="$(date +%s)"
AUDIT_LOG="$(mktemp)"
"$PYTHON_BIN" - <<'PYEOF' >"$AUDIT_LOG" 2>&1
import gc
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
PYEOF
AUDIT_CODE=$?
T3_END="$(date +%s)"
T3_DUR=$((T3_END - T3_START))
cat "$AUDIT_LOG"
AUDIT_DETAIL="$(grep '^VERIFY_SUMMARY:' "$AUDIT_LOG" | tail -n 1 | sed 's/^VERIFY_SUMMARY://' || echo "exit=$AUDIT_CODE")"
rm -f "$AUDIT_LOG"
if [ "$AUDIT_CODE" -eq 0 ]; then
  STATUS3="PASS"
else
  STATUS3="FAIL"
  ANY_FAILED=1
fi

# ----------------------------------------------------------------------------
# [4/4] Independent PV Blind (n=120) SHA-256 & Real Cloud LLM Proof Audit
# ----------------------------------------------------------------------------
echo ""
echo "[4/4] Verifying PV Independent Blind (n=120) SHA-256 & Real Live LLM Proof Zero-Leak ..."
T4_START="$(date +%s)"
EVIDENCE_LOG="$(mktemp)"
"$PYTHON_BIN" - <<'PYEOF' >"$EVIDENCE_LOG" 2>&1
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

actual_sha = hashlib.sha256(pv_ds.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
manifest = json.loads(pv_manifest.read_text(encoding="utf-8"))
eval_data = json.loads(pv_eval.read_text(encoding="utf-8"))
live_data = json.loads(live_proof.read_text(encoding="utf-8"))

smart = eval_data.get("prismguard_smart_cloak") or {}
scenarios = live_data.get("scenarios") or []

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
PYEOF
EVIDENCE_CODE=$?
T4_END="$(date +%s)"
T4_DUR=$((T4_END - T4_START))
cat "$EVIDENCE_LOG"
EVIDENCE_DETAIL="$(grep '^VERIFY_SUMMARY:' "$EVIDENCE_LOG" | tail -n 1 | sed 's/^VERIFY_SUMMARY://' || echo "exit=$EVIDENCE_CODE")"
rm -f "$EVIDENCE_LOG"
if [ "$EVIDENCE_CODE" -eq 0 ]; then
  STATUS4="PASS"
else
  STATUS4="FAIL"
  ANY_FAILED=1
fi

# ----------------------------------------------------------------------------
# Summary Table
# ----------------------------------------------------------------------------
echo ""
echo "========================================================================"
echo "  PrismGuard V4.0 Verification Summary"
echo "========================================================================"
printf "%-24s | %-6s | %-8s | %s\n" "Stage" "Status" "Duration" "Detail"
printf "%-24s-+-%-6s-+-%-8s-+-%s\n" "------------------------" "------" "--------" "----------------------------------------"
printf "%-24s | %-6s | %-8s | %s\n" "1. Backend Pytest" "$STATUS1" "${T1_DUR}s" "$PYTEST_DETAIL"
printf "%-24s | %-6s | %-8s | %s\n" "2. Frontend Vitest" "$STATUS2" "${T2_DUR}s" "$VITEST_DETAIL"
printf "%-24s | %-6s | %-8s | %s\n" "3. OOD80 + V4.0 Audits" "$STATUS3" "${T3_DUR}s" "$AUDIT_DETAIL"
printf "%-24s | %-6s | %-8s | %s\n" "4. PV Blind & Live Proof" "$STATUS4" "${T4_DUR}s" "$EVIDENCE_DETAIL"
echo "========================================================================"

if [ "$ANY_FAILED" -ne 0 ]; then
  echo "[RESULT] FAILED — One or more verification stages did not pass." >&2
  exit 1
fi

echo "[RESULT] ALL CHECKS PASSED (exit 0) — PrismGuard V4.0 Verified Offline."
exit 0
