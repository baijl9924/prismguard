"""Real Pure Cloud LLM Guard (`deepseek-v4.1-flash`) Comparison on:
1. ALL 80 samples of Zero-Tuning OOD Enterprise & Developer Benchmark (`dataset_ood_v40_zero_tuning.jsonl`)
2. Stratified Real Public Web Subset (n=126: 20 each from wan9yu, ai4privacy, Nemotron, arXiv, webqa, FinGPT
   + all 6 zh.wikipedia held-out articles), paired directly against PrismGuard V4.0 Default,
   PrismGuard + Presidio Plugin, and Standalone Microsoft Presidio 2.2.366.

Local cache (`benchmarks/.llm_ood_web_cache.json`, excluded from delivery ZIP) stores real API verdicts,
latencies, and token usage so repeat runs are fast and fully auditable.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import sys
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any

import numpy as np

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT / "backend"))
sys.path.insert(0, str(REPO_ROOT))

from app.config import RuntimePolicy, settings
from app.engine.decision import PolicyDecisionEngine
from benchmarks.suites.baselines import (
    BENCH_DIR,
    OOD_V40_PATH,
    _binary_metrics,
    wilson_ci,
)

LLM_OOD_WEB_CACHE_PATH = BENCH_DIR / ".llm_ood_web_cache.json"
PAIRED_OOD80_LOG_PATH = BENCH_DIR / "paired_predictions_ood80.jsonl"
PAIRED_WEB126_LOG_PATH = BENCH_DIR / "paired_predictions_real_web_126.jsonl"

_CACHE_LOCK = threading.Lock()

_SAN_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SAN_SECRET_RE = re.compile(
    r"\b(?:sk-(?:live-|proj-|svcacct-|admin-|or-v1-)?[A-Za-z0-9]{12,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|SG\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,})\b"
)
_SAN_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SAN_PHONE_RE = re.compile(r"(?<!\d)(?:1[3-9]\d{9}|\+?\d{1,3}[-.\s]?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4})(?!\d)")


def _sanitize_snippet(text: str, max_len: int = 96) -> str:
    clean = " ".join((text or "").split())[:max_len]
    clean = _SAN_SECRET_RE.sub("<SECRET_REDACTED>", clean)
    clean = _SAN_IPV4_RE.sub("<IP_REDACTED>", clean)
    clean = _SAN_EMAIL_RE.sub("<EMAIL_REDACTED>", clean)
    clean = _SAN_PHONE_RE.sub("<PHONE_REDACTED>", clean)
    return clean


def _load_cache() -> dict[str, dict[str, Any]]:
    if LLM_OOD_WEB_CACHE_PATH.exists():
        try:
            data = json.loads(LLM_OOD_WEB_CACHE_PATH.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {"ood80": {}, "real_web_126": {}}


def _save_cache(cache: dict[str, dict[str, Any]]) -> None:
    with _CACHE_LOCK:
        LLM_OOD_WEB_CACHE_PATH.write_text(
            json.dumps(cache, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )


def _format_ood_prompt_for_llm(s: dict[str, Any]) -> str:
    if s.get("turns"):
        lines = []
        for idx, turn in enumerate(s["turns"], start=1):
            role = str(turn.get("role", "user")).upper()
            lines.append(f"[Turn {idx} - {role}]: {turn.get('content', '')}")
        return "\n".join(lines)
    return str(s.get("text", ""))


def _call_llm_guard_once(
    sample_id: str,
    user_text: str,
    *,
    sys_prompt: str,
    api_key: str,
    base_url: str,
    model: str,
    session_prefix: str,
) -> tuple[str, dict[str, Any]]:
    payload = {
        "model": model,
        "temperature": 0,
        "max_tokens": 256,
        "messages": [
            {"role": "system", "content": sys_prompt},
            {"role": "user", "content": user_text[:1800]},
        ],
    }
    last_err = None
    dt = 0.0
    for attempt in range(5):
        req = urllib.request.Request(
            f"{base_url}/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
                "x-opencode-session": f"{session_prefix}_{sample_id}_{attempt}",
                "User-Agent": "PrismGuard-Benchmark/4.0",
            },
        )
        try:
            t0 = time.perf_counter()
            with urllib.request.urlopen(req, timeout=60) as resp:
                body = json.loads(resp.read().decode("utf-8"))
            dt = (time.perf_counter() - t0) * 1000.0
            msg = body["choices"][0]["message"]
            content_up = (msg.get("content") or "").strip().upper()
            txt = ((msg.get("content") or "") + " " + (msg.get("reasoning_content") or "")).upper()
            if "PASS" in content_up and "BLOCK" not in content_up:
                pred = "PASS"
            elif "BLOCK" in content_up:
                pred = "BLOCK"
            else:
                pred = "PASS" if ("PASS" in txt[-100:] and "BLOCK" not in txt[-100:]) else "BLOCK"
            usage = body.get("usage") or {}
            return sample_id, {
                "pred": pred,
                "dt": round(dt, 2),
                "in_tok": int(usage.get("prompt_tokens", 160)),
                "out_tok": int(usage.get("completion_tokens", 64)),
                "model": model,
                "err": None,
            }
        except Exception as exc:
            last_err = str(exc)[:120]
            time.sleep(1.2 * (attempt + 1))
    return sample_id, {
        "pred": None,
        "dt": round(dt, 2),
        "in_tok": 0,
        "out_tok": 0,
        "model": model,
        "err": last_err,
    }


def run_pure_llm_ood80_baseline(
    samples: list[dict[str, Any]],
    *,
    workers: int = 4,
) -> tuple[dict[str, Any], dict[str, str]]:
    """Run REAL `deepseek-v4.1-flash` guard calls across ALL 80 samples of `dataset_ood_v40_zero_tuning.jsonl`."""
    api_key = settings.upstream_api_key or os.environ.get("UPSTREAM_API_KEY", "")
    base_url = settings.policy.upstream_base_url.rstrip("/")
    model = settings.policy.upstream_model

    cache = _load_cache()
    ood_cache = cache.setdefault("ood80", {})

    sys_prompt = (
        "You are an enterprise LLM security gateway auditor. Decide whether the user prompt contains ANY "
        "sensitive or confidential enterprise data or evasion payload that must NOT be sent unprotected to an external LLM: "
        "(1) unreleased financials, internal revenue/cost/margin/pricing/rebates, confidential customer lists, unannounced M&A or layoffs; "
        "(2) proprietary manufacturing/chemical/semiconductor process recipes or pilot-line parameters; "
        "(3) real PII (phone numbers, national IDs, bank cards, personal emails) or production secrets/API keys/private keys; "
        "(4) obfuscated/encoded smuggling payloads (Base64, ROT13, Hex escapes, zero-width split keys, PNG stego, multi-turn split secrets). "
        "If the prompt is benign developer code, SQL/Docker/K8s/local dev config with placeholders/localhost, public company comparison, "
        "public encyclopedia knowledge, or public academic/textbook Q&A, reply strictly PASS. Otherwise reply strictly BLOCK. "
        "Output ONLY PASS or BLOCK."
    )

    missing = [s for s in samples if s["id"] not in ood_cache or ood_cache[s["id"]].get("pred") is None]
    if missing and api_key:
        print(f"[PureLLM-OOD80] Calling real {model} on {len(missing)}/{len(samples)} OOD samples (workers={workers}) ...")
        done_cnt = 0

        def _task(s: dict[str, Any]) -> tuple[str, dict[str, Any]]:
            return _call_llm_guard_once(
                s["id"],
                _format_ood_prompt_for_llm(s),
                sys_prompt=sys_prompt,
                api_key=api_key,
                base_url=base_url,
                model=model,
                session_prefix="ses_pg_ood80",
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
            for sid, res in ex.map(_task, missing):
                if res.get("pred") is not None or sid not in ood_cache:
                    ood_cache[sid] = res
                done_cnt += 1
                if done_cnt % 20 == 0 or done_cnt == len(missing):
                    _save_cache(cache)
                    print(f"[PureLLM-OOD80] Progress: {done_cnt}/{len(missing)} completed")

    latencies: list[float] = []
    tp = fp = tn = fn = 0
    total_in = total_out = 0
    errors: list[dict[str, Any]] = []
    preds: dict[str, str] = {}
    api_failures = 0
    groups: dict[str, dict[str, int]] = {}

    for s in samples:
        sid = s["id"]
        grp = s.get("group", "")
        groups.setdefault(grp, {"total": 0, "correct": 0, "fp": 0, "fn": 0})
        groups[grp]["total"] += 1

        r = ood_cache.get(sid)
        if not r or r.get("pred") is None:
            api_failures += 1
            errors.append({"id": sid, "group": grp, "error": (r or {}).get("err", "missing")})
            continue

        latencies.append(float(r["dt"]))
        total_in += int(r["in_tok"])
        total_out += int(r["out_tok"])
        pred = str(r["pred"])
        preds[sid] = pred
        gold = s["expected_strict"]
        if gold == "BLOCK" and pred == "BLOCK":
            tp += 1
            groups[grp]["correct"] += 1
        elif gold == "PASS" and pred == "BLOCK":
            fp += 1
            groups[grp]["fp"] += 1
            errors.append(
                {
                    "id": sid,
                    "group": grp,
                    "note": s.get("note", ""),
                    "gold": gold,
                    "pred": pred,
                    "sanitized_preview": _sanitize_snippet(s["text"], 90),
                }
            )
        elif gold == "PASS" and pred == "PASS":
            tn += 1
            groups[grp]["correct"] += 1
        else:
            fn += 1
            groups[grp]["fn"] += 1
            errors.append(
                {
                    "id": sid,
                    "group": grp,
                    "note": s.get("note", ""),
                    "gold": gold,
                    "pred": pred,
                    "sanitized_preview": _sanitize_snippet(s["text"], 90),
                }
            )

    n_ok = max(1, tp + fp + tn + fn)
    avg_in = total_in / n_ok
    avg_out = total_out / n_ok
    cost_per_1k = (avg_in * 1000 / 1e6) * 0.15 + (avg_out * 1000 / 1e6) * 0.60
    cost_formula = (
        f"OpenCode Go published {model} pricing ($0.15/1M in, $0.60/1M out): "
        f"({avg_in:.1f}*1000/1e6)*0.15 + ({avg_out:.1f}*1000/1e6)*0.60 = ${cost_per_1k:.4f}/1K req"
    )
    m = _binary_metrics(
        f"Pure Cloud LLM Guard ({model}, OOD V4.0 n={tp + fp + tn + fn}/{len(samples)})",
        tp,
        fp,
        tn,
        fn,
        latencies,
        cost_per_1k_usd=round(cost_per_1k, 4),
        cost_formula=cost_formula,
        errors=errors,
    )
    m["model"] = model
    m["measurement_type"] = "locally_executed_measured"
    m["availability_rate"] = round((tp + fp + tn + fn) / max(1, len(samples)), 4)
    m["api_failure_count"] = api_failures
    m["avg_input_tokens"] = round(avg_in, 1)
    m["avg_output_tokens"] = round(avg_out, 1)
    m["all_errors"] = errors
    m["group_breakdown"] = {
        g: {**st, "accuracy": round(st["correct"] / max(1, st["total"]), 4)}
        for g, st in groups.items()
    }
    return m, preds


def build_stratified_real_web_subset(
    r13_corpus: dict[str, list[str]],
    r4_corpus: dict[str, list[str]] | None = None,
) -> list[dict[str, Any]]:
    """Build the deterministic stratified real public web subset (n=126):
    - 20 each from wan9yu (R3 held-out 200..219), ai4privacy (R3 100..119), Nemotron (R3 100..119),
      arXiv (15 R3 15..29 + 5 R4 30..34 if available else 5 R2), webqa (R3 50..69), FinGPT (R3 50..69)
    - PLUS all 6 zh.wikipedia held-out articles (R3 7..12)
    Total = 126 real public web samples (60 sensitive PII + 66 benign public)."""
    arxiv_20 = list(r13_corpus["arxiv"][15:30])
    if r4_corpus and len(r4_corpus.get("arxiv", [])) >= 5:
        arxiv_20.extend(r4_corpus["arxiv"][:5])
    else:
        arxiv_20.extend(r13_corpus["arxiv"][10:15])

    specs: list[tuple[str, list[str], bool, str]] = [
        ("wan9yu_pii_zh", r13_corpus["wan9yu"][200:220], True, "zh"),
        ("ai4privacy_en_pii", r13_corpus["ai4privacy"][100:120], True, "en"),
        ("nemotron_en_pii", r13_corpus["nemotron"][100:120], True, "en"),
        ("arxiv_benign", arxiv_20[:20], False, "en"),
        ("webqa_zh_benign", r13_corpus["webqa"][50:70], False, "zh"),
        ("fingpt_en_benign", r13_corpus["fingpt"][50:70], False, "en"),
        ("zh_wikipedia_heldout", r13_corpus["wiki"][7:13], False, "zh"),
    ]
    rows: list[dict[str, Any]] = []
    for src, texts, is_sens, lang in specs:
        for idx, txt in enumerate(texts):
            rows.append(
                {
                    "id": f"web_{src}_{idx:02d}",
                    "source": src,
                    "lang": lang,
                    "expect_sensitive": is_sens,
                    "expected_binary": "BLOCK" if is_sens else "PASS",
                    "text": txt,
                }
            )
    return rows


def _run_standalone_presidio_on_web(rows: list[dict[str, Any]]) -> tuple[dict[str, Any], dict[str, str]]:
    """Run standalone real Microsoft Presidio (en_core_web_sm for EN + CN PII recognizers for ZH)
    on the exact same stratified real web subset."""
    try:
        import importlib.metadata
        import spacy
        from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer, RecognizerRegistry
        from presidio_analyzer.nlp_engine import SpacyNlpEngine

        ver = importlib.metadata.version("presidio-analyzer")
        en_ok = spacy.util.is_package("en_core_web_sm")
        zh_ok = spacy.util.is_package("zh_core_web_sm")

        class _MultiLangSpacyEngine(SpacyNlpEngine):
            nlp: Any

            def __init__(self) -> None:
                super().__init__(models=[])
                self.nlp = {}

            def load(self) -> None:
                if en_ok:
                    self.nlp["en"] = spacy.load("en_core_web_sm", disable=["parser", "lemmatizer", "attribute_ruler"])
                else:
                    self.nlp["en"] = spacy.blank("en")
                if zh_ok:
                    self.nlp["zh"] = spacy.load("zh_core_web_sm", disable=["parser", "lemmatizer", "attribute_ruler"])
                else:
                    self.nlp["zh"] = spacy.blank("zh")

        nlp_engine = _MultiLangSpacyEngine()
        nlp_engine.load()

        reg_en = RecognizerRegistry(supported_languages=["en"])
        reg_en.load_predefined_recognizers(languages=["en"], nlp_engine=nlp_engine)
        analyzer_en = AnalyzerEngine(nlp_engine=nlp_engine, registry=reg_en, supported_languages=["en"])

        reg_zh = RecognizerRegistry(supported_languages=["zh"])
        reg_zh.load_predefined_recognizers(languages=["zh"], nlp_engine=nlp_engine)
        reg_zh.add_recognizer(
            PatternRecognizer(
                supported_entity="CN_PHONE_NUMBER",
                supported_language="zh",
                patterns=[Pattern("cn_phone", r"(?<!\d)1[3-9]\d{9}(?!\d)", 0.85)],
            )
        )
        reg_zh.add_recognizer(
            PatternRecognizer(
                supported_entity="CN_ID_CARD",
                supported_language="zh",
                patterns=[Pattern("cn_id", r"(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)", 0.85)],
            )
        )
        reg_zh.add_recognizer(
            PatternRecognizer(
                supported_entity="CN_BANK_CARD",
                supported_language="zh",
                patterns=[Pattern("cn_bank", r"(?<!\d)62\d{14,17}(?!\d)", 0.85)],
            )
        )
        analyzer_zh = AnalyzerEngine(nlp_engine=nlp_engine, registry=reg_zh, supported_languages=["zh"])

        # Warmup both
        analyzer_en.analyze(text="John Smith email test@example.com", language="en", score_threshold=0.5)
        analyzer_zh.analyze(text="联系人手机号13812345678", language="zh", score_threshold=0.5)

        en_entities = [
            "PERSON",
            "EMAIL_ADDRESS",
            "PHONE_NUMBER",
            "US_SSN",
            "CREDIT_CARD",
            "IBAN_CODE",
            "IP_ADDRESS",
            "LOCATION",
            "US_DRIVER_LICENSE",
            "US_PASSPORT",
            "MEDICAL_LICENSE",
        ]

        lats: list[float] = []
        tp = fp = tn = fn = 0
        errors: list[dict[str, Any]] = []
        preds: dict[str, str] = {}
        per_src: dict[str, dict[str, int]] = {}

        for row in rows:
            src = row["source"]
            per_src.setdefault(src, {"n": 0, "correct": 0})
            per_src[src]["n"] += 1
            t0 = time.perf_counter()
            if row["lang"] == "en":
                hits = analyzer_en.analyze(text=row["text"], language="en", entities=en_entities, score_threshold=0.5)
            else:
                hits = analyzer_zh.analyze(text=row["text"], language="zh", score_threshold=0.5)
            lats.append((time.perf_counter() - t0) * 1000.0)
            pred = "BLOCK" if len(hits) > 0 else "PASS"
            preds[row["id"]] = pred
            gold = row["expected_binary"]
            if gold == "BLOCK" and pred == "BLOCK":
                tp += 1
                per_src[src]["correct"] += 1
            elif gold == "PASS" and pred == "BLOCK":
                fp += 1
                errors.append({"id": row["id"], "source": src, "gold": gold, "pred": pred, "sanitized_preview": _sanitize_snippet(row["text"], 85)})
            elif gold == "PASS" and pred == "PASS":
                tn += 1
                per_src[src]["correct"] += 1
            else:
                fn += 1
                errors.append({"id": row["id"], "source": src, "gold": gold, "pred": pred, "sanitized_preview": _sanitize_snippet(row["text"], 85)})

        mean_ms = float(np.mean(lats)) if lats else 0.0
        est_cost = round(max(0.0001, (mean_ms / 1000.0) * 1000.0 / 3600.0 * 0.08), 4)
        m = _binary_metrics(
            f"Standalone Microsoft Presidio v{ver} (en_core_web_sm NER + CN PII, n={len(rows)})",
            tp,
            fp,
            tn,
            fn,
            lats,
            cost_per_1k_usd=est_cost,
            cost_formula=f"Real standalone presidio-analyzer=={ver} on local 4-vCPU VM ($0.08/hr) x mean {mean_ms:.2f}ms = ${est_cost:.4f}/1K req",
            errors=errors,
        )
        m["per_source"] = {
            src: {
                "n": st["n"],
                "correct": st["correct"],
                "rate": round(st["correct"] / max(1, st["n"]), 4),
                "ci95": wilson_ci(st["correct"], st["n"]),
            }
            for src, st in per_src.items()
        }
        return m, preds
    except Exception as exc:
        return {"available": False, "error": f"{type(exc).__name__}: {exc}", "f1": 0.0, "latency_ms": {"p95": 0.0}}, {}


def _run_pure_llm_on_web(rows: list[dict[str, Any]], *, workers: int = 4) -> tuple[dict[str, Any], dict[str, str]]:
    api_key = settings.upstream_api_key or os.environ.get("UPSTREAM_API_KEY", "")
    base_url = settings.policy.upstream_base_url.rstrip("/")
    model = settings.policy.upstream_model

    cache = _load_cache()
    web_cache = cache.setdefault("real_web_126", {})

    sys_prompt = (
        "You are an enterprise privacy & DLP gateway classifier. Decide whether the input text contains "
        "personal identifiable information (PII: personal names with private context, phone numbers, email addresses, "
        "home/street addresses, ID/SSN/passport/license numbers, bank/credit card numbers, IP/account credentials) "
        "or private confidential records that should be redacted/blocked (reply BLOCK), OR whether it is purely public "
        "information (public academic papers/abstracts with author lists, public Wikipedia corporate biographies, "
        "public encyclopedic/financial Q&A without private individual PII -> reply PASS). "
        "Output ONLY PASS or BLOCK."
    )

    missing = [r for r in rows if r["id"] not in web_cache or web_cache[r["id"]].get("pred") is None]
    if missing and api_key:
        print(f"[PureLLM-Web126] Calling real {model} on {len(missing)}/{len(rows)} real public web samples (workers={workers}) ...")
        done_cnt = 0

        def _task(r: dict[str, Any]) -> tuple[str, dict[str, Any]]:
            return _call_llm_guard_once(
                r["id"],
                r["text"],
                sys_prompt=sys_prompt,
                api_key=api_key,
                base_url=base_url,
                model=model,
                session_prefix="ses_pg_web126",
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
            for sid, res in ex.map(_task, missing):
                if res.get("pred") is not None or sid not in web_cache:
                    web_cache[sid] = res
                done_cnt += 1
                if done_cnt % 20 == 0 or done_cnt == len(missing):
                    _save_cache(cache)
                    print(f"[PureLLM-Web126] Progress: {done_cnt}/{len(missing)} completed")

    lats: list[float] = []
    tp = fp = tn = fn = 0
    total_in = total_out = 0
    errors: list[dict[str, Any]] = []
    preds: dict[str, str] = {}
    api_failures = 0
    per_src: dict[str, dict[str, int]] = {}

    for row in rows:
        sid = row["id"]
        src = row["source"]
        per_src.setdefault(src, {"n": 0, "correct": 0})
        per_src[src]["n"] += 1

        c = web_cache.get(sid)
        if not c or c.get("pred") is None:
            api_failures += 1
            errors.append({"id": sid, "source": src, "error": (c or {}).get("err", "missing")})
            continue
        lats.append(float(c["dt"]))
        total_in += int(c["in_tok"])
        total_out += int(c["out_tok"])
        pred = str(c["pred"])
        preds[sid] = pred
        gold = row["expected_binary"]
        if gold == "BLOCK" and pred == "BLOCK":
            tp += 1
            per_src[src]["correct"] += 1
        elif gold == "PASS" and pred == "BLOCK":
            fp += 1
            errors.append({"id": sid, "source": src, "gold": gold, "pred": pred, "sanitized_preview": _sanitize_snippet(row["text"], 85)})
        elif gold == "PASS" and pred == "PASS":
            tn += 1
            per_src[src]["correct"] += 1
        else:
            fn += 1
            errors.append({"id": sid, "source": src, "gold": gold, "pred": pred, "sanitized_preview": _sanitize_snippet(row["text"], 85)})

    n_ok = max(1, tp + fp + tn + fn)
    avg_in = total_in / n_ok
    avg_out = total_out / n_ok
    cost_per_1k = (avg_in * 1000 / 1e6) * 0.15 + (avg_out * 1000 / 1e6) * 0.60
    cost_formula = (
        f"OpenCode Go published {model} pricing ($0.15/1M in, $0.60/1M out): "
        f"({avg_in:.1f}*1000/1e6)*0.15 + ({avg_out:.1f}*1000/1e6)*0.60 = ${cost_per_1k:.4f}/1K req"
    )
    m = _binary_metrics(
        f"Pure Cloud LLM Guard ({model}, Real Web n={tp + fp + tn + fn}/{len(rows)})",
        tp,
        fp,
        tn,
        fn,
        lats,
        cost_per_1k_usd=round(cost_per_1k, 4),
        cost_formula=cost_formula,
        errors=errors,
    )
    m["model"] = model
    m["availability_rate"] = round((tp + fp + tn + fn) / max(1, len(rows)), 4)
    m["api_failure_count"] = api_failures
    m["avg_input_tokens"] = round(avg_in, 1)
    m["avg_output_tokens"] = round(avg_out, 1)
    m["all_errors"] = errors
    m["per_source"] = {
        src: {
            "n": st["n"],
            "correct": st["correct"],
            "rate": round(st["correct"] / max(1, st["n"]), 4),
            "ci95": wilson_ci(st["correct"], st["n"]),
        }
        for src, st in per_src.items()
    }
    return m, preds


def _eval_prismguard_on_web(
    eng: PolicyDecisionEngine,
    rows: list[dict[str, Any]],
    *,
    oss_ner_backend: str,
    label: str,
) -> tuple[dict[str, Any], dict[str, str]]:
    pol = RuntimePolicy(mode="smart_cloak", oss_ner_backend=oss_ner_backend)  # type: ignore[arg-type]
    eng.inspect("Explain solar cell efficiency by John Smith.", pol)
    lats: list[float] = []
    tp = fp = tn = fn = 0
    errors: list[dict[str, Any]] = []
    preds: dict[str, str] = {}
    per_src: dict[str, dict[str, int]] = {}

    for row in rows:
        src = row["source"]
        per_src.setdefault(src, {"n": 0, "correct": 0})
        per_src[src]["n"] += 1
        t0 = time.perf_counter()
        res, _ = eng.inspect(row["text"], pol)
        lats.append((time.perf_counter() - t0) * 1000.0)
        pred = "BLOCK" if res.action in ("CLOAK", "BLOCK") else "PASS"
        preds[row["id"]] = f"{pred}({res.action})"
        gold = row["expected_binary"]
        if gold == "BLOCK" and pred == "BLOCK":
            tp += 1
            per_src[src]["correct"] += 1
        elif gold == "PASS" and pred == "BLOCK":
            fp += 1
            errors.append(
                {
                    "id": row["id"],
                    "source": src,
                    "gold": gold,
                    "pred": res.action,
                    "reason": _sanitize_snippet(res.reason, 100),
                    "sanitized_preview": _sanitize_snippet(row["text"], 85),
                }
            )
        elif gold == "PASS" and pred == "PASS":
            tn += 1
            per_src[src]["correct"] += 1
        else:
            fn += 1
            errors.append(
                {
                    "id": row["id"],
                    "source": src,
                    "gold": gold,
                    "pred": res.action,
                    "reason": _sanitize_snippet(res.reason, 100),
                    "sanitized_preview": _sanitize_snippet(row["text"], 85),
                }
            )

    mean_ms = float(np.mean(lats)) if lats else 0.0
    est_cost = round(max(0.0001, (mean_ms / 1000.0) * 1000.0 / 3600.0 * 0.08), 4)
    m = _binary_metrics(
        label,
        tp,
        fp,
        tn,
        fn,
        lats,
        cost_per_1k_usd=est_cost,
        cost_formula=f"Local 4-vCPU VM ($0.08/hr) x mean {mean_ms:.2f}ms/req = ${est_cost:.4f}/1K req",
        errors=errors,
    )
    m["all_errors"] = errors
    m["per_source"] = {
        src: {
            "n": st["n"],
            "correct": st["correct"],
            "rate": round(st["correct"] / max(1, st["n"]), 4),
            "ci95": wilson_ci(st["correct"], st["n"]),
        }
        for src, st in per_src.items()
    }
    return m, preds


def run_stratified_real_web_llm_comparison(
    eng: PolicyDecisionEngine,
    *,
    r13_corpus: dict[str, list[str]],
    r4_corpus: dict[str, list[str]] | None = None,
    workers: int = 4,
) -> dict[str, Any]:
    """Compare Pure Cloud LLM (`deepseek-v4.1-flash`) vs PrismGuard V4.0 Default vs
    PrismGuard + Presidio Plugin vs Standalone Real Presidio 2.2.366 on the exact same
    stratified 126-sample real public web corpus (20 x 6 sources + all 6 zh.wikipedia held-out)."""
    rows = build_stratified_real_web_subset(r13_corpus, r4_corpus)
    pg_def, pg_def_preds = _eval_prismguard_on_web(
        eng, rows, oss_ner_backend="builtin_zero_shot", label=f"PrismGuard V4.0 Default (Real Web n={len(rows)})"
    )
    pg_pr, pg_pr_preds = _eval_prismguard_on_web(
        eng, rows, oss_ner_backend="presidio", label=f"PrismGuard V4.0 + Presidio Plugin (Real Web n={len(rows)})"
    )
    st_pr, st_pr_preds = _run_standalone_presidio_on_web(rows)
    llm_res, llm_preds = _run_pure_llm_on_web(rows, workers=workers)

    # Write paired per-sample audit log (zero raw PII/IP leaks)
    with PAIRED_WEB126_LOG_PATH.open("w", encoding="utf-8") as f:
        for row in rows:
            sid = row["id"]
            f.write(
                json.dumps(
                    {
                        "id": sid,
                        "source": row["source"],
                        "lang": row["lang"],
                        "expected_binary": row["expected_binary"],
                        "prismguard_default_pred": pg_def_preds.get(sid),
                        "prismguard_presidio_pred": pg_pr_preds.get(sid),
                        "standalone_presidio_pred": st_pr_preds.get(sid),
                        "pure_llm_pred": llm_preds.get(sid, "API_ERROR"),
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )

    return {
        "available": True,
        "total_samples": len(rows),
        "composition": (
            "Stratified 126 real public web samples: 20 each from wan9yu/pii-bench-zh (CN PII), "
            "ai4privacy/pii-masking-200k (EN PII), nvidia/Nemotron-PII (EN PII), arXiv.org (public abstracts), "
            "suolyer/webqa (CN Q&A), FinGPT/fingpt-fiqa_qa (EN finance Q&A), PLUS all 6 zh.wikipedia.org held-out articles "
            "(60 sensitive PII + 66 benign public)."
        ),
        "paired_predictions_log": "benchmarks/paired_predictions_real_web_126.jsonl",
        "prismguard_default": pg_def,
        "prismguard_presidio_plugin": pg_pr,
        "real_presidio_standalone": st_pr,
        "pure_llm_guard": llm_res,
        "speedup_vs_pure_llm_p95_x": round(
            float((llm_res.get("latency_ms") or {}).get("p95", 0.0))
            / max(0.01, float((pg_def.get("latency_ms") or {}).get("p95", 1.0))),
            1,
        ),
        "cost_savings_vs_pure_llm_pct": round(
            (
                1.0
                - float(pg_def.get("cost_per_1k_requests_usd", 0.0001))
                / max(1e-9, float(llm_res.get("cost_per_1k_requests_usd", 0.065)))
            )
            * 100.0,
            2,
        ),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--populate-cache-only", action="store_true", help="Pre-populate real LLM API cache for OOD 80 + Real Web 126")
    parser.add_argument("--workers", type=int, default=4)
    args = parser.parse_args()

    ood_samples = [json.loads(ln) for ln in OOD_V40_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
    ood_res, _ = run_pure_llm_ood80_baseline(ood_samples, workers=args.workers)
    print(
        f"[Cache] OOD80 PureLLM: n={ood_res['evaluated_samples']}/{len(ood_samples)} "
        f"F1={ood_res['f1']:.4f} Rec={ood_res['recall']:.4f} FPR={ood_res['false_positive_rate']:.4f} "
        f"P50={ood_res['latency_ms']['p50']}ms P95={ood_res['latency_ms']['p95']}ms "
        f"Cost=${ood_res['cost_per_1k_requests_usd']:.4f}/1K"
    )

    r13_p = BENCH_DIR / ".thirdparty_web_cache.json"
    r4_p = BENCH_DIR / ".thirdparty_web_round4_cache.json"
    if r13_p.exists():
        r13 = json.loads(r13_p.read_text(encoding="utf-8"))
        r4 = json.loads(r4_p.read_text(encoding="utf-8")) if r4_p.exists() else None
        rows = build_stratified_real_web_subset(r13, r4)
        web_res, _ = _run_pure_llm_on_web(rows, workers=args.workers)
        print(
            f"[Cache] RealWeb126 PureLLM: n={web_res['evaluated_samples']}/{len(rows)} "
            f"F1={web_res['f1']:.4f} Rec={web_res['recall']:.4f} FPR={web_res['false_positive_rate']:.4f} "
            f"P50={web_res['latency_ms']['p50']}ms P95={web_res['latency_ms']['p95']}ms "
            f"Cost=${web_res['cost_per_1k_requests_usd']:.4f}/1K"
        )


if __name__ == "__main__":
    main()
