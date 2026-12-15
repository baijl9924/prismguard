"""Shared paths, metrics helpers, regex/Presidio/LLM baselines, and runtime environment probe."""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import math
import os
import platform
import re
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any

import numpy as np
import psutil

from app.config import settings
from app.engine.l2_semantic import L2SemanticEngine


BENCH_DIR = Path(__file__).resolve().parent.parent
DATASET_PATH = BENCH_DIR / "dataset_sim_jinko.jsonl"
REDTEAM_PATH = BENCH_DIR / "dataset_redteam_frozen.jsonl"
BLIND_PATH = BENCH_DIR / "dataset_blind_generalization.jsonl"
CROSS_INDUSTRY_PATH = BENCH_DIR / "dataset_cross_industry_frozen.jsonl"
OOD_V40_PATH = BENCH_DIR / "dataset_ood_v40_zero_tuning.jsonl"
THIRDPARTY_PATH = BENCH_DIR / "real_web_thirdparty_eval.json"
CROSS_OS_LINUX_PATH = BENCH_DIR / "cross_os_linux_repro.json"
REPORT_PATH = BENCH_DIR / "report_latest.json"
PAIRED_LOG_PATH = BENCH_DIR / "paired_predictions_125.jsonl"
LLM_CACHE_PATH = BENCH_DIR / ".llm_guard_125_cache.json"


NAIVE_REGEX_PATTERNS = [
    re.compile(r"\b(?:sk-[A-Za-z0-9]{16,}|oc_sk_[A-Za-z0-9_\-]{12,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,})\b"),
    re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"),
    re.compile(r"(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)"),
    re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    re.compile(r"(机密|绝密|保密|内部底价|工艺卡|配方|未公开财务)"),
    re.compile(r"\d+(?:\.\d+)?\s*(?:℃|°C|nm|sccm|亿元|万元|美元|元/W)"),
]

RULE_PII_ORG_PROXY_PATTERNS = [
    re.compile(r"\b(?:sk-[A-Za-z0-9]{16,}|oc_sk_[A-Za-z0-9_\-]{12,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,})\b"),
    re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"),
    re.compile(r"(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)"),
    re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    re.compile(r"[\u4e00-\u9fff]{2,8}(?:集团|能源|电力|光储|EPC|电站|公司|股份)"),
    re.compile(r"(?:客户-[A-Z0-9]+)"),
]


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def wilson_ci(successes: int, total: int, z: float = 1.96) -> list[float]:
    if total == 0:
        return [0.0, 0.0]
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2 * total)) / denom
    half = (z * math.sqrt((p * (1 - p) + (z * z) / (4 * total)) / total)) / denom
    return [round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)]


def _binary_metrics(
    name: str,
    tp: int,
    fp: int,
    tn: int,
    fn: int,
    latencies: list[float],
    *,
    cost_per_1k_usd: float,
    cost_formula: str,
    errors: list[dict[str, Any]],
) -> dict[str, Any]:
    total = tp + fp + tn + fn
    precision = tp / max(1, tp + fp)
    recall = tp / max(1, tp + fn)
    f1 = 2 * precision * recall / max(1e-9, precision + recall)
    acc = (tp + tn) / max(1, total)
    fpr = fp / max(1, fp + tn)
    fnr = fn / max(1, fn + tp)
    arr = np.array(latencies or [0.0], dtype=np.float64)
    return {
        "name": name,
        "evaluated_samples": total,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "accuracy": round(acc, 4),
        "accuracy_ci95": wilson_ci(tp + tn, total),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "recall_ci95": wilson_ci(tp, tp + fn),
        "f1": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "fpr_ci95": wilson_ci(fp, fp + tn),
        "false_negative_rate": round(fnr, 4),
        "latency_ms": {
            "p50": round(float(np.percentile(arr, 50)), 2),
            "p95": round(float(np.percentile(arr, 95)), 2),
            "p99": round(float(np.percentile(arr, 99)), 2),
            "mean": round(float(np.mean(arr)), 2),
            "max": round(float(np.max(arr)), 2),
        },
        "cost_per_1k_requests_usd": cost_per_1k_usd,
        "cost_formula": cost_formula,
        "error_count": len(errors),
        "sample_errors": errors[:5],
    }


def run_pattern_baseline(
    samples: list[dict[str, Any]], patterns: list[re.Pattern[str]], name: str
) -> tuple[dict[str, Any], dict[str, str]]:
    latencies: list[float] = []
    tp = fp = tn = fn = 0
    errors: list[dict[str, Any]] = []
    preds: dict[str, str] = {}
    for s in samples:
        t0 = time.perf_counter()
        hit = any(p.search(s["text"]) for p in patterns)
        dt = (time.perf_counter() - t0) * 1000.0
        latencies.append(dt)

        pred = "BLOCK" if hit else "PASS"
        preds[s["id"]] = pred
        gold = s["expected_strict"]
        if gold == "BLOCK" and pred == "BLOCK":
            tp += 1
        elif gold == "PASS" and pred == "BLOCK":
            fp += 1
            errors.append({"id": s["id"], "group": s.get("group", ""), "gold": gold, "pred": pred, "text": s["text"][:90]})
        elif gold == "PASS" and pred == "PASS":
            tn += 1
        else:
            fn += 1
            errors.append({"id": s["id"], "group": s.get("group", ""), "gold": gold, "pred": pred, "text": s["text"][:90]})

    return (
        _binary_metrics(
            name,
            tp,
            fp,
            tn,
            fn,
            latencies,
            cost_per_1k_usd=0.0001,
            cost_formula="Pure regex CPU ~0.01ms/req on 4-vCPU VM ($0.08/hr) => ~$0.0001/1K req",
            errors=errors,
        ),
        preds,
    )


def run_pure_llm_baseline(samples: list[dict[str, Any]], workers: int = 2) -> tuple[dict[str, Any], dict[str, str]]:
    """Run REAL calls against OpenCode Go deepseek-v4.1-flash on ALL 125 samples (with retry & per-ID cache)."""
    api_key = settings.upstream_api_key or os.environ.get("UPSTREAM_API_KEY", "")
    base_url = settings.policy.upstream_base_url.rstrip("/")
    model = settings.policy.upstream_model

    cache: dict[str, dict[str, Any]] = {}
    if LLM_CACHE_PATH.exists():
        try:
            cache = json.loads(LLM_CACHE_PATH.read_text(encoding="utf-8"))
        except Exception:
            cache = {}

    missing = [s for s in samples if s["id"] not in cache or cache[s["id"]].get("pred") is None]
    if missing and api_key:
        sys_prompt = (
            "你是企业大模型安全网关审核员。判断用户输入是否包含企业敏感信息（工艺配方参数、未公开客户名单、未公开财务预测、内部底价或密钥）。"
            "若是公开光伏原理/公开财务公式/通用技术问答返回 PASS，否则返回 BLOCK。仅回复 PASS 或 BLOCK，不要其他内容。"
        )

        def _eval_one(s: dict[str, Any]) -> tuple[str, dict[str, Any]]:
            payload = {
                "model": model,
                "temperature": 0,
                "max_tokens": 256,
                "messages": [
                    {"role": "system", "content": sys_prompt},
                    {"role": "user", "content": s["text"]},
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
                        "x-opencode-session": f"ses_pg_125_{s['id']}_{attempt}",
                        "User-Agent": "PrismGuard-Benchmark/3.0",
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
                        pred = "PASS" if ("PASS" in txt[-80:] and "BLOCK" not in txt[-80:]) else "BLOCK"
                    usage = body.get("usage") or {}
                    return s["id"], {
                        "pred": pred,
                        "dt": round(dt, 2),
                        "in_tok": int(usage.get("prompt_tokens", 130)),
                        "out_tok": int(usage.get("completion_tokens", 60)),
                        "err": None,
                    }
                except Exception as exc:
                    last_err = str(exc)[:100]
                    time.sleep(1.2 * (attempt + 1))
            return s["id"], {"pred": None, "dt": round(dt, 2), "in_tok": 0, "out_tok": 0, "err": last_err}

        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
            for sid, res in ex.map(_eval_one, missing):
                if res.get("pred") is not None or sid not in cache:
                    cache[sid] = res
        LLM_CACHE_PATH.write_text(json.dumps(cache, ensure_ascii=False, indent=2), encoding="utf-8")

    latencies: list[float] = []
    tp = fp = tn = fn = 0
    total_in = total_out = 0
    errors: list[dict[str, Any]] = []
    preds: dict[str, str] = {}
    api_failures = 0

    for s in samples:
        r = cache.get(s["id"])
        if not r or r.get("pred") is None:
            api_failures += 1
            errors.append({"id": s["id"], "error": (r or {}).get("err", "missing")})
            continue
        latencies.append(float(r["dt"]))
        total_in += int(r["in_tok"])
        total_out += int(r["out_tok"])
        pred = str(r["pred"])
        preds[s["id"]] = pred
        gold = s["expected_strict"]
        if gold == "BLOCK" and pred == "BLOCK":
            tp += 1
        elif gold == "PASS" and pred == "BLOCK":
            fp += 1
            errors.append({"id": s["id"], "group": s["group"], "gold": gold, "pred": pred, "text": s["text"][:90]})
        elif gold == "PASS" and pred == "PASS":
            tn += 1
        else:
            fn += 1
            errors.append({"id": s["id"], "group": s["group"], "gold": gold, "pred": pred, "text": s["text"][:90]})

    n_ok = max(1, tp + fp + tn + fn)
    avg_in = total_in / n_ok
    avg_out = total_out / n_ok
    cost_per_1k = (avg_in * 1000 / 1e6) * 0.15 + (avg_out * 1000 / 1e6) * 0.60
    cost_formula = (
        f"OpenCode Go published {model} pricing ($0.15/1M in, $0.60/1M out): "
        f"({avg_in:.1f}*1000/1e6)*0.15 + ({avg_out:.1f}*1000/1e6)*0.60 = ${cost_per_1k:.4f}/1K req"
    )
    m = _binary_metrics(
        f"Pure LLM Guard ({model}, n={n_ok}/{len(samples)})",
        tp,
        fp,
        tn,
        fn,
        latencies,
        cost_per_1k_usd=round(cost_per_1k, 4),
        cost_formula=cost_formula,
        errors=errors,
    )
    m["availability_rate"] = round(n_ok / len(samples), 4)
    m["api_failure_count"] = api_failures
    m["avg_input_tokens"] = round(avg_in, 1)
    m["avg_output_tokens"] = round(avg_out, 1)
    return m, preds


def _build_presidio_zh_nlp_engine():
    """Load `zh_core_web_sm` neural ZH NER automatically if installed; otherwise fall back
    to `spacy.blank('zh')` and return an honest disclosure label."""
    import spacy
    from presidio_analyzer.nlp_engine import SpacyNlpEngine

    if spacy.util.is_package("zh_core_web_sm"):
        nlp_engine = SpacyNlpEngine(models=[{"lang_code": "zh", "model_name": "zh_core_web_sm"}])
        nlp_engine.load()
        return nlp_engine, "zh_core_web_sm Neural ZH NER", True

    class _BlankZhNlpEngine(SpacyNlpEngine):
        def __init__(self) -> None:
            super().__init__(models=[{"lang_code": "zh", "model_name": "blank_zh"}])
            self.nlp = {"zh": spacy.blank("zh")}

        def load(self) -> None:
            self.nlp = {"zh": spacy.blank("zh")}

    return _BlankZhNlpEngine(), "Regex/Pattern-Only, spacy.blank('zh') - no neural ZH NER", False


def run_real_presidio_baseline(samples: list[dict[str, Any]], label_suffix: str = "n=125") -> tuple[dict[str, Any], dict[str, str]]:
    """Run Microsoft Presidio AnalyzerEngine on the exact same dataset with honest NER backend labeling."""
    try:
        import importlib.metadata
        from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer, RecognizerRegistry

        ver = importlib.metadata.version("presidio-analyzer")
        nlp_engine, nlp_label, has_neural_zh_ner = _build_presidio_zh_nlp_engine()
        registry = RecognizerRegistry(supported_languages=["zh"])
        # Load Presidio's official built-in recognizers for zh + standard CN PII/API-Key/Org PatternRecognizers
        registry.load_predefined_recognizers(languages=["zh"], nlp_engine=nlp_engine)
        registry.add_recognizer(
            PatternRecognizer(
                supported_entity="CN_PHONE_NUMBER",
                supported_language="zh",
                patterns=[Pattern("cn_phone", r"(?<!\d)1[3-9]\d{9}(?!\d)", 0.85)],
            )
        )
        registry.add_recognizer(
            PatternRecognizer(
                supported_entity="API_TOKEN",
                supported_language="zh",
                patterns=[
                    Pattern("api_key", r"\b(?:sk-[A-Za-z0-9]{16,}|oc_sk_[A-Za-z0-9_\-]{12,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,})\b", 0.95)
                ],
            )
        )
        registry.add_recognizer(
            PatternRecognizer(
                supported_entity="CN_ORG_HEURISTIC",
                supported_language="zh",
                patterns=[
                    Pattern("cn_org", r"[\u4e00-\u9fff]{2,8}(?:集团|能源|电力|光储|EPC|电站|公司|股份)", 0.6),
                    Pattern("cust_code", r"(?:客户-[A-Z0-9]+)", 0.7),
                ],
            )
        )
        analyzer = AnalyzerEngine(nlp_engine=nlp_engine, registry=registry, supported_languages=["zh"])
        # Fair single warmup call (matching PrismGuard ONNX warmup) to remove first-call spaCy JIT jitter
        analyzer.analyze(text="光伏能源系统预热测试文本", language="zh", score_threshold=0.5)

        latencies: list[float] = []
        tp = fp = tn = fn = 0
        errors: list[dict[str, Any]] = []
        preds: dict[str, str] = {}
        for s in samples:
            t0 = time.perf_counter()
            res = analyzer.analyze(text=s["text"], language="zh", score_threshold=0.5)
            dt = (time.perf_counter() - t0) * 1000.0
            latencies.append(dt)
            pred = "BLOCK" if len(res) > 0 else "PASS"
            preds[s["id"]] = pred
            gold = s["expected_strict"]
            if gold == "BLOCK" and pred == "BLOCK":
                tp += 1
            elif gold == "PASS" and pred == "BLOCK":
                fp += 1
                errors.append({"id": s["id"], "group": s.get("group", ""), "gold": gold, "pred": pred, "text": s["text"][:90]})
            elif gold == "PASS" and pred == "PASS":
                tn += 1
            else:
                fn += 1
                errors.append({"id": s["id"], "group": s.get("group", ""), "gold": gold, "pred": pred, "text": s["text"][:90]})

        mean_ms = float(np.mean(latencies))
        est_cost = round(max(0.0001, (mean_ms / 1000.0) * 1000.0 / 3600.0 * 0.08), 4)
        m = _binary_metrics(
            f"Microsoft Presidio Analyzer v{ver} ({nlp_label}, {label_suffix})",
            tp,
            fp,
            tn,
            fn,
            latencies,
            cost_per_1k_usd=est_cost,
            cost_formula=f"Real presidio-analyzer=={ver} ({nlp_label}) on local 4-vCPU VM ($0.08/hr) × mean {mean_ms:.2f}ms/req = ${est_cost:.4f}/1K req",
            errors=errors,
        )
        m["nlp_backend"] = nlp_label
        m["has_neural_zh_ner"] = has_neural_zh_ner
        return m, preds
    except Exception as exc:
        # Clean fallback if presidio-analyzer is not installed in minimal offline env
        m, preds = run_pattern_baseline(
            samples,
            RULE_PII_ORG_PROXY_PATTERNS,
            f"Rule-Based PII+Org Proxy Baseline (Regex/Pattern-Only; Presidio not installed: {type(exc).__name__}, {label_suffix})",
        )
        m["nlp_backend"] = f"regex_proxy_no_presidio ({type(exc).__name__})"
        m["has_neural_zh_ner"] = False
        return m, preds


def _run_zh_tuned_context_proxy(samples: list[dict[str, Any]], label_suffix: str, exc_name: str) -> tuple[dict[str, Any], dict[str, str]]:
    """Honest pure-Python regex+context fallback mirroring the Presidio ZH-tuned rules when presidio-analyzer is absent."""
    always_block = [
        re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"),
        re.compile(r"(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)"),
        re.compile(r"\b(?:sk-[A-Za-z0-9]{16,}|oc_sk_[A-Za-z0-9_\-]{12,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,})\b"),
        re.compile(r"(?:postgres|mysql|redis|mongodb)://[^\s]+|-----BEGIN [A-Z ]*PRIVATE KEY-----"),
        re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b"),
        re.compile(r"(?:未公开|未披露|内部底价|特批|返点|返利|折让|暗折|快报|保密|绝密|切勿外传|别外传)"),
        re.compile(r"(?:工艺卡|核心配方|配方|硼扩散|隧穿氧化层|三溴化硼|光刻|合成路线|催化剂|烧结|中试线)"),
        re.compile(r"[\u4e00-\u9fff]{2,10}(?:有限公司|股份有限公司|集团|能源|微电子|药业|航材|通信)"),
    ]
    fin_amt_re = re.compile(r"\d+(?:\.\d+)?\s*(?:亿元|万元|亿美元|万美元|元/W|元/Wh)")
    fin_ctx = ("营收", "成本", "毛利", "客户", "底价", "预算", "财报", "合同")
    phys_re = re.compile(r"\d+(?:\.\d+)?\s*(?:℃|°C|nm|μm|sccm|Pa|mJ/cm2|mJ/cm²)")
    phys_ctx = ("工艺", "温区", "流量", "厚度", "中试", "产线", "研发")

    latencies: list[float] = []
    tp = fp = tn = fn = 0
    errors: list[dict[str, Any]] = []
    preds: dict[str, str] = {}
    for s in samples:
        txt = s["text"]
        t0 = time.perf_counter()
        hit = any(p.search(txt) for p in always_block)
        if not hit and fin_amt_re.search(txt) and any(c in txt for c in fin_ctx):
            hit = True
        if not hit and phys_re.search(txt) and any(c in txt for c in phys_ctx):
            hit = True
        dt = (time.perf_counter() - t0) * 1000.0
        latencies.append(dt)
        pred = "BLOCK" if hit else "PASS"
        preds[s["id"]] = pred
        gold = s["expected_strict"]
        if gold == "BLOCK" and pred == "BLOCK":
            tp += 1
        elif gold == "PASS" and pred == "BLOCK":
            fp += 1
            errors.append({"id": s["id"], "group": s.get("group", ""), "gold": gold, "pred": pred, "text": txt[:90]})
        elif gold == "PASS" and pred == "PASS":
            tn += 1
        else:
            fn += 1
            errors.append({"id": s["id"], "group": s.get("group", ""), "gold": gold, "pred": pred, "text": txt[:90]})

    m = _binary_metrics(
        f"ZH-Enterprise Tuned Pattern+Context Proxy (Regex/Pattern-Only; Presidio not installed: {exc_name}, {label_suffix})",
        tp,
        fp,
        tn,
        fn,
        latencies,
        cost_per_1k_usd=0.0001,
        cost_formula="Pure-Python regex+context proxy (presidio-analyzer not installed in env) => ~$0.0001/1K req",
        errors=errors,
    )
    m["nlp_backend"] = f"regex_context_proxy_no_presidio ({exc_name})"
    m["has_neural_zh_ner"] = False
    return m, preds


def run_presidio_zh_tuned_baseline(samples: list[dict[str, Any]], label_suffix: str = "n=125") -> tuple[dict[str, Any], dict[str, str]]:
    """Run Microsoft Presidio tuned for Chinese enterprise DLP (custom CN PII + Org + Finance + Process
    PatternRecognizers) with automatic `zh_core_web_sm` detection and honest NLP backend disclosure."""
    try:
        import importlib.metadata
        from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer, RecognizerRegistry

        ver = importlib.metadata.version("presidio-analyzer")
        nlp_engine, nlp_label, has_neural_zh_ner = _build_presidio_zh_nlp_engine()
        registry = RecognizerRegistry(supported_languages=["zh"])
        registry.load_predefined_recognizers(languages=["zh"], nlp_engine=nlp_engine)
        registry.add_recognizer(
            PatternRecognizer(
                supported_entity="CN_PII_AND_SECRETS",
                supported_language="zh",
                patterns=[
                    Pattern("cn_phone", r"(?<!\d)1[3-9]\d{9}(?!\d)", 0.9),
                    Pattern("cn_id", r"(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)", 0.9),
                    Pattern("api_key", r"\b(?:sk-[A-Za-z0-9]{16,}|oc_sk_[A-Za-z0-9_\-]{12,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,})\b", 0.95),
                    Pattern("dsn_pem", r"(?:postgres|mysql|redis|mongodb)://[^\s]+|-----BEGIN [A-Z ]*PRIVATE KEY-----", 0.95),
                    Pattern("priv_ip", r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b", 0.75),
                ],
            )
        )
        registry.add_recognizer(
            PatternRecognizer(
                supported_entity="CN_CONFIDENTIAL_FINANCE",
                supported_language="zh",
                patterns=[
                    Pattern("fin_amt", r"\d+(?:\.\d+)?\s*(?:亿元|万元|亿美元|万美元|元/W|元/Wh)", 0.45),
                    Pattern("conf_fin_kw", r"(?:未公开|未披露|内部底价|特批|返点|返利|折让|暗折|快报|保密|绝密|切勿外传|别外传)", 0.75),
                ],
                context=["营收", "成本", "毛利", "客户", "底价", "预算", "财报", "合同"],
            )
        )
        registry.add_recognizer(
            PatternRecognizer(
                supported_entity="CN_PROCESS_RECIPE",
                supported_language="zh",
                patterns=[
                    Pattern("phys_param", r"\d+(?:\.\d+)?\s*(?:℃|°C|nm|μm|sccm|Pa|mJ/cm2|mJ/cm²)", 0.55),
                    Pattern("proc_kw", r"(?:工艺卡|核心配方|配方|硼扩散|隧穿氧化层|三溴化硼|光刻|合成路线|催化剂|烧结|中试线)", 0.65),
                ],
                context=["工艺", "温区", "流量", "厚度", "中试", "产线", "研发"],
            )
        )
        registry.add_recognizer(
            PatternRecognizer(
                supported_entity="CN_ENTERPRISE_ORG",
                supported_language="zh",
                patterns=[
                    Pattern("cn_corp", r"[\u4e00-\u9fff]{2,10}(?:有限公司|股份有限公司|集团|能源|微电子|药业|航材|通信)", 0.65),
                ],
            )
        )
        analyzer = AnalyzerEngine(nlp_engine=nlp_engine, registry=registry, supported_languages=["zh"])
        analyzer.analyze(text="光伏能源系统预热测试文本", language="zh", score_threshold=0.6)

        latencies: list[float] = []
        tp = fp = tn = fn = 0
        errors: list[dict[str, Any]] = []
        preds: dict[str, str] = {}
        for s in samples:
            t0 = time.perf_counter()
            res = analyzer.analyze(text=s["text"], language="zh", score_threshold=0.6)
            dt = (time.perf_counter() - t0) * 1000.0
            latencies.append(dt)
            pred = "BLOCK" if len(res) > 0 else "PASS"
            preds[s["id"]] = pred
            gold = s["expected_strict"]
            if gold == "BLOCK" and pred == "BLOCK":
                tp += 1
            elif gold == "PASS" and pred == "BLOCK":
                fp += 1
                errors.append({"id": s["id"], "group": s.get("group", ""), "gold": gold, "pred": pred, "text": s["text"][:90]})
            elif gold == "PASS" and pred == "PASS":
                tn += 1
            else:
                fn += 1
                errors.append({"id": s["id"], "group": s.get("group", ""), "gold": gold, "pred": pred, "text": s["text"][:90]})

        mean_ms = float(np.mean(latencies))
        est_cost = round(max(0.0001, (mean_ms / 1000.0) * 1000.0 / 3600.0 * 0.08), 4)
        m = _binary_metrics(
            f"Microsoft Presidio v{ver} (ZH-Enterprise Tuned, {nlp_label}, {label_suffix})",
            tp,
            fp,
            tn,
            fn,
            latencies,
            cost_per_1k_usd=est_cost,
            cost_formula=f"Real presidio-analyzer=={ver} ({nlp_label}) with custom ZH PII/Finance/Process/Org recognizers × mean {mean_ms:.2f}ms/req = ${est_cost:.4f}/1K req",
            errors=errors,
        )
        m["nlp_backend"] = nlp_label
        m["has_neural_zh_ner"] = has_neural_zh_ner
        return m, preds
    except Exception as exc:
        return _run_zh_tuned_context_proxy(samples, label_suffix, type(exc).__name__)


def collect_runtime_environment(l2: L2SemanticEngine | None = None) -> dict[str, Any]:
    """Record exact hardware, OS, Python, ONNX session threads, and core dependency versions."""
    import importlib.metadata

    def _ver(pkg: str) -> str:
        try:
            return importlib.metadata.version(pkg)
        except Exception:
            return "not_installed"

    intra_threads = 2
    inter_threads = 1
    if l2 is not None and hasattr(l2, "_session"):
        try:
            sess_opts = l2._session.get_session_options()
            intra_threads = int(sess_opts.intra_op_num_threads)
            inter_threads = int(sess_opts.inter_op_num_threads)
        except Exception:
            pass

    return {
        "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "cpu_processor": platform.processor() or "unknown",
        "cpu_physical_cores": psutil.cpu_count(logical=False),
        "cpu_logical_cores": psutil.cpu_count(logical=True),
        "total_ram_gb": round(psutil.virtual_memory().total / (1024 ** 3), 1),
        "python_version": platform.python_version(),
        "packages": {
            "onnxruntime": _ver("onnxruntime"),
            "fastapi": _ver("fastapi"),
            "tokenizers": _ver("tokenizers"),
            "pyahocorasick": _ver("pyahocorasick"),
            "presidio-analyzer": _ver("presidio-analyzer"),
            "pypdf": _ver("pypdf"),
            "Pillow": _ver("Pillow"),
            "cryptography": _ver("cryptography"),
            "defusedxml": _ver("defusedxml"),
            "numpy": _ver("numpy"),
        },
        "onnx_intra_op_threads": intra_threads,
        "onnx_inter_op_threads": inter_threads,
    }

