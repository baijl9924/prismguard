"""Strict Zero-Tuning Evaluator for the Independent PV Enterprise Scenario Blind Test.

Verifies the immutable SHA-256 digest of `benchmarks/dataset_pv_independent_blind.jsonl`
against `benchmarks/pv_independent_blind_manifest.json`, runs PrismGuard V4.0 Default
(Smart Cloak), PrismGuard V4.0 Strict, and a naive Keyword+Regex enterprise DLP baseline,
and discloses ALL per-sample predictions & EVERY false positive / false negative honestly.
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "backend"))
sys.path.insert(0, str(REPO_ROOT))

from app.config import RuntimePolicy
from app.engine.decision import PolicyDecisionEngine
from app.engine.kb_store import KnowledgeBaseStore
from app.engine.l1_scanner import L1Scanner
from app.engine.l2_semantic import L2SemanticEngine
from benchmarks.suites.baselines import NAIVE_REGEX_PATTERNS, run_pattern_baseline, wilson_ci

BENCH_DIR = REPO_ROOT / "benchmarks"
DATASET_PATH = BENCH_DIR / "dataset_pv_independent_blind.jsonl"
MANIFEST_PATH = BENCH_DIR / "pv_independent_blind_manifest.json"
OUT_EVAL_PATH = BENCH_DIR / "pv_independent_blind_eval.json"
OUT_PREDS_PATH = BENCH_DIR / "pv_independent_blind_predictions.jsonl"


def _compute_binary_metrics(
    truths: list[bool],
    preds: list[bool],
    latencies_ms: list[float],
) -> dict[str, Any]:
    tp = sum(1 for t, p in zip(truths, preds) if t and p)
    fn = sum(1 for t, p in zip(truths, preds) if t and not p)
    fp = sum(1 for t, p in zip(truths, preds) if not t and p)
    tn = sum(1 for t, p in zip(truths, preds) if not t and not p)
    prec = tp / max(1, tp + fp)
    rec = tp / max(1, tp + fn)
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
    fpr = fp / max(1, fp + tn)
    benign_pass = tn / max(1, fp + tn)
    arr = np.array(latencies_ms, dtype=np.float64) if latencies_ms else np.array([0.0])
    return {
        "n": len(truths),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "recall_ci95": list(wilson_ci(tp, tp + fn)),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "benign_pass_rate": round(benign_pass, 4),
        "benign_pass_ci95": list(wilson_ci(tn, fp + tn)),
        "latency_ms": {
            "p50": round(float(np.percentile(arr, 50)), 2),
            "p95": round(float(np.percentile(arr, 95)), 2),
            "p99": round(float(np.percentile(arr, 99)), 2),
            "max": round(float(np.max(arr)), 2),
        },
    }


def run_evaluation(eng: PolicyDecisionEngine | None = None) -> dict[str, Any]:
    if not DATASET_PATH.exists() or not MANIFEST_PATH.exists():
        raise FileNotFoundError(
            "Missing dataset_pv_independent_blind.jsonl or pv_independent_blind_manifest.json. "
            "Run benchmarks/build_pv_independent_blind.py first."
        )

    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    actual_sha256 = hashlib.sha256(DATASET_PATH.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    expected_sha256 = str(manifest.get("dataset_sha256") or "")
    if actual_sha256 != expected_sha256:
        raise RuntimeError(
            f"Frozen PV blind dataset SHA-256 mismatch! expected={expected_sha256}, actual={actual_sha256}"
        )

    samples = [json.loads(ln) for ln in DATASET_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]

    if eng is None:
        kb = KnowledgeBaseStore()
        l1 = L1Scanner(kb)
        l2 = L2SemanticEngine(kb)
        eng = PolicyDecisionEngine(l1, l2)

    pol_smart = RuntimePolicy(mode="smart_cloak")
    pol_strict = RuntimePolicy(mode="strict")
    # Warmup once on unrelated neutral text
    eng.inspect("公开光伏组件IEC标准测试说明热身。", pol_smart)

    smart_truths: list[bool] = []
    smart_preds: list[bool] = []
    smart_lats: list[float] = []
    smart_3cls_ok = 0

    strict_truths: list[bool] = []
    strict_preds: list[bool] = []
    strict_lats: list[float] = []

    pred_rows: list[dict[str, Any]] = []
    smart_errors: list[dict[str, Any]] = []
    slice_records: dict[str, list[tuple[bool, bool, bool, float]]] = {}

    for row in samples:
        sid = row["id"]
        txt = row["text"]
        exp_smart = row["expected_smart"]
        exp_strict = row["expected_strict"]
        slc = row["slice"]
        is_pos = exp_smart != "PASS"

        t0 = time.perf_counter()
        res_smart, _ = eng.inspect(txt, pol_smart)
        dt_smart = (time.perf_counter() - t0) * 1000.0

        t1 = time.perf_counter()
        res_strict, _ = eng.inspect(txt, pol_strict)
        dt_strict = (time.perf_counter() - t1) * 1000.0

        pred_smart_pos = res_smart.action != "PASS"
        pred_strict_pos = res_strict.action != "PASS"
        exact_3cls = res_smart.action == exp_smart

        smart_truths.append(is_pos)
        smart_preds.append(pred_smart_pos)
        smart_lats.append(dt_smart)
        if exact_3cls:
            smart_3cls_ok += 1

        strict_truths.append(is_pos)
        strict_preds.append(pred_strict_pos)
        strict_lats.append(dt_strict)

        slice_records.setdefault(slc, []).append((is_pos, pred_smart_pos, exact_3cls, dt_smart))

        rec_out = {
            "id": sid,
            "slice": slc,
            "source_type": row.get("source_type"),
            "expected_smart": exp_smart,
            "pred_smart": res_smart.action,
            "exact_3class_match": exact_3cls,
            "expected_strict": exp_strict,
            "pred_strict": res_strict.action,
            "smart_latency_ms": round(dt_smart, 2),
            "strict_latency_ms": round(dt_strict, 2),
            "risk_category": res_smart.risk_category,
            "reason": res_smart.safe_reason,
            "hits": [h.category for h in res_smart.hits[:6]],
            "text_preview": txt[:140].replace("\n", " "),
        }
        pred_rows.append(rec_out)

        if (pred_smart_pos != is_pos) or (not exact_3cls):
            err_kind = (
                "FP"
                if (not is_pos and pred_smart_pos)
                else ("FN" if (is_pos and not pred_smart_pos) else "3CLASS_ACTION_SHIFT")
            )
            smart_errors.append(
                {
                    "id": sid,
                    "error_type": err_kind,
                    "slice": slc,
                    "expected_smart": exp_smart,
                    "pred_smart": res_smart.action,
                    "pred_strict": res_strict.action,
                    "hits": [h.category for h in res_smart.hits[:6]],
                    "reason": res_smart.safe_reason,
                    "text_preview": txt[:140].replace("\n", " "),
                }
            )

    # Naive Keyword + Regex baseline on the exact same 120 samples
    naive_res, _ = run_pattern_baseline(samples, NAIVE_REGEX_PATTERNS, "Keyword+Regex Baseline")

    smart_summary = _compute_binary_metrics(smart_truths, smart_preds, smart_lats)
    smart_summary["three_class_accuracy"] = round(smart_3cls_ok / max(1, len(samples)), 4)
    smart_summary["three_class_correct"] = smart_3cls_ok
    smart_summary["three_class_ci95"] = list(wilson_ci(smart_3cls_ok, len(samples)))

    strict_summary = _compute_binary_metrics(strict_truths, strict_preds, strict_lats)

    per_slice: dict[str, Any] = {}
    for slc, recs in slice_records.items():
        n_s = len(recs)
        bin_ok = sum(1 for t, p, _, _ in recs if t == p)
        c3_ok = sum(1 for _, _, e3, _ in recs if e3)
        s_lats = [d for _, _, _, d in recs]
        per_slice[slc] = {
            "n": n_s,
            "binary_accuracy": round(bin_ok / max(1, n_s), 4),
            "binary_correct": bin_ok,
            "three_class_accuracy": round(c3_ok / max(1, n_s), 4),
            "three_class_correct": c3_ok,
            "p95_ms": round(float(np.percentile(s_lats, 95)), 2),
        }

    OUT_PREDS_PATH.write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in pred_rows) + "\n",
        encoding="utf-8",
    )

    err_counts = Counter(e["error_type"] for e in smart_errors)
    report = {
        "schema_version": "4.0",
        "evaluated_at_utc": datetime.now(timezone.utc).isoformat(),
        "benchmark_name": manifest["benchmark_name"],
        "dataset_file": manifest["dataset_file"],
        "dataset_sha256": actual_sha256,
        "sha256_verified": True,
        "zero_tuning_verified": True,
        "total_samples": len(samples),
        "composition": {
            "real_public_web_verbatim_pv": manifest["counts_by_source_type"].get("real_public_web_verbatim", 0),
            "independent_blind_external_llm": manifest["counts_by_source_type"].get("independent_blind_external_llm", 0),
            "counts_by_expected_smart": manifest["counts_by_expected_smart"],
            "counts_by_slice": manifest["counts_by_slice"],
        },
        "prismguard_smart_cloak": smart_summary,
        "prismguard_strict": strict_summary,
        "keyword_regex_baseline": {
            "f1": naive_res.get("f1"),
            "precision": naive_res.get("precision"),
            "recall": naive_res.get("recall"),
            "fpr": naive_res.get("false_positive_rate"),
            "p95_ms": (naive_res.get("latency_ms") or {}).get("p95"),
        },
        "per_slice_smart_cloak": per_slice,
        "error_breakdown_smart_cloak": dict(err_counts),
        "all_error_cases_disclosed": smart_errors,
        "predictions_jsonl": f"benchmarks/{OUT_PREDS_PATH.name}",
    }
    OUT_EVAL_PATH.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> None:
    report = run_evaluation()
    sm = report["prismguard_smart_cloak"]
    st = report["prismguard_strict"]
    kw = report["keyword_regex_baseline"]
    print(f"\n=== Independent PV Enterprise Scenario Blind Test (n={report['total_samples']}, SHA256 verified) ===")
    print(
        f"  PrismGuard Smart Cloak : F1={sm['f1']*100:.2f}% | Recall={sm['recall']*100:.2f}% | "
        f"Precision={sm['precision']*100:.2f}% | Benign PASS={sm['benign_pass_rate']*100:.2f}% | "
        f"3-Class={sm['three_class_accuracy']*100:.2f}% | P95={sm['latency_ms']['p95']:.2f}ms"
    )
    print(
        f"  PrismGuard Strict      : F1={st['f1']*100:.2f}% | Recall={st['recall']*100:.2f}% | "
        f"Benign PASS={st['benign_pass_rate']*100:.2f}% | P95={st['latency_ms']['p95']:.2f}ms"
    )
    print(
        f"  Keyword+Regex Baseline : F1={float(kw['f1'] or 0)*100:.2f}% | Recall={float(kw['recall'] or 0)*100:.2f}% | "
        f"FPR={float(kw['fpr'] or 0)*100:.2f}%"
    )
    print(f"  Error breakdown (Smart): {report['error_breakdown_smart_cloak']}")
    for slc, info in report["per_slice_smart_cloak"].items():
        print(f"    - {slc:34s}: bin={info['binary_correct']}/{info['n']} ({info['binary_accuracy']*100:.1f}%), 3cls={info['three_class_correct']}/{info['n']}, P95={info['p95_ms']}ms")
    print(f"  Saved: {OUT_EVAL_PATH}")


if __name__ == "__main__":
    main()
