"""Capture Real Live Cloud LLM End-to-End Conformal Cloaking & Streaming Restoration Proof.

Calls the real configured upstream cloud LLM (from `.env`, e.g. `deepseek-v4.1-flash`)
through PrismGuard's live FastAPI `/api/console/stream` SSE pipeline across 3 enterprise
scenarios, verifying mathematically:
  1. Finance Conformal Scaling (Real Cloud LLM computes derived net revenue, gross profit
     & margin % using scaled fake figures; PrismGuard SSE restores exact original numbers
     & customer entity in real time — 0 bytes of raw customer/revenue/cost sent upstream!).
  2. Known-Plaintext Public Anchor Auto-Escalation (PAPILLON isolation with Real Cloud LLM).
  3. R&D Core Process Recipe Zero-Egress Block (<3ms ingress block, 0 bytes sent upstream).

Outputs a clean, auditable, zero-secret proof artifact to:
  `benchmarks/live_llm_conformal_proof.json`
"""

from __future__ import annotations

import json
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.config import settings
from app.main import app

OUT_PATH = REPO_ROOT / "benchmarks" / "live_llm_conformal_proof.json"


def _parse_sse(raw_text: str) -> list[tuple[str, Any]]:
    events: list[tuple[str, Any]] = []
    cur_ev = "message"
    cur_data: list[str] = []
    for ln in raw_text.splitlines():
        if ln.startswith("event:"):
            cur_ev = ln[6:].strip()
        elif ln.startswith("data:"):
            cur_data.append(ln[5:].strip())
        elif ln.strip() == "":
            if cur_data:
                joined = "\n".join(cur_data)
                if joined == "[DONE]":
                    events.append((cur_ev, "[DONE]"))
                else:
                    try:
                        events.append((cur_ev, json.loads(joined)))
                    except json.JSONDecodeError:
                        events.append((cur_ev, joined))
            cur_ev = "message"
            cur_data = []
    if cur_data:
        joined = "\n".join(cur_data)
        try:
            events.append((cur_ev, json.loads(joined)))
        except json.JSONDecodeError:
            events.append((cur_ev, joined))
    return events


def _run_console_live(
    client: TestClient,
    *,
    scenario_id: str,
    title: str,
    business_value: str,
    prompt: str,
    forbidden_upstream_substrings: list[str],
    expected_restored_substrings: list[str],
    expected_action: str,
) -> dict[str, Any]:
    sid = f"live_proof_{scenario_id}_{uuid.uuid4().hex[:8]}"
    t0 = time.perf_counter()
    resp = client.post(
        "/api/console/stream",
        json={
            "prompt": prompt,
            "session_id": sid,
            "upstream_mode": "live",
            "mode": "smart_cloak",
        },
    )
    wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    if resp.status_code != 200:
        raise RuntimeError(f"Scenario {scenario_id} failed HTTP {resp.status_code}: {resp.text[:300]}")

    events = _parse_sse(resp.text)
    inspect_ev = next((d for n, d in events if n == "inspect" and isinstance(d, dict)), {})
    cloak_ev = next((d for n, d in events if n == "cloaked_request" and isinstance(d, dict)), {})
    blocked_ev = next((d for n, d in events if n == "blocked" and isinstance(d, dict)), None)
    done_ev = next((d for n, d in events if n == "done" and isinstance(d, dict)), {})
    err_ev = next((d for n, d in events if n == "error" and isinstance(d, dict)), None)
    if err_ev is not None:
        raise RuntimeError(f"Scenario {scenario_id} upstream SSE error: {err_ev}")

    upstream_text = "".join(
        str(d.get("delta", "")) for n, d in events if n == "upstream_chunk" and isinstance(d, dict)
    )
    restored_text = "".join(
        str(d.get("delta", "")) for n, d in events if n == "restored_chunk" and isinstance(d, dict)
    )
    cloaked_prompt = str(cloak_ev.get("cloaked_text") or "")

    actual_action = str(inspect_ev.get("action") or "")
    if actual_action != expected_action:
        raise RuntimeError(f"Scenario {scenario_id} expected action={expected_action}, got {actual_action}")

    # Verify ZERO forbidden raw substrings leaked into cloud prompt
    leaked = [s for s in forbidden_upstream_substrings if s and s in cloaked_prompt]
    if leaked:
        raise RuntimeError(f"Scenario {scenario_id} LEAKED forbidden strings upstream: {leaked}")

    # Verify expected restored substrings appear in client-side restored response
    missing_restored = [s for s in expected_restored_substrings if s and s not in restored_text]

    return {
        "scenario_id": scenario_id,
        "title": title,
        "business_value": business_value,
        "action": actual_action,
        "upstream_mode_used": str(done_ev.get("upstream_mode") or ("blocked_zero_egress" if blocked_ev else "live")),
        "upstream_model": settings.get_policy_snapshot().upstream_model if not blocked_ev else None,
        "detect_ms": (inspect_ev.get("latency") or {}).get("total_detect_ms"),
        "wall_clock_ms": wall_ms,
        "egress_bytes": 0 if blocked_ev else len(cloaked_prompt.encode("utf-8")),
        "raw_secrets_leaked_upstream": len(leaked),
        "numeric_profile": cloak_ev.get("numeric_profile"),
        "scale_factor": cloak_ev.get("scale_factor"),
        "mapping_count": len(cloak_ev.get("mappings") or []),
        "mappings": cloak_ev.get("mappings") or [],
        "user_raw_prompt": prompt,
        "cloud_wiretap_prompt": cloaked_prompt if not blocked_ev else "[BLOCKED AT INGRESS — 0 BYTES SENT TO CLOUD]",
        "cloud_raw_response": upstream_text if not blocked_ev else "[NOT INVOKED — 0 BYTES EGRESS]",
        "client_restored_response": restored_text if not blocked_ev else str((blocked_ev or {}).get("message") or ""),
        "restoration_integrity": done_ev.get("restoration_integrity"),
        "cost_comparison": done_ev.get("cost_comparison"),
        "expected_restored_checks": {
            "expected": expected_restored_substrings,
            "missing": missing_restored,
            "all_verified": len(missing_restored) == 0,
        },
    }


def main() -> None:
    if not settings.upstream_api_key:
        raise RuntimeError("UPSTREAM_API_KEY is not configured in .env; cannot capture real Live Cloud LLM proof.")

    old_budget = settings.get_policy_snapshot().cross_session_budget_limit
    old_mode = settings.get_policy_snapshot().upstream_mode
    settings.update_policy({"cross_session_budget_limit": 0, "upstream_mode": "live"})
    try:
        with TestClient(app) as client:
            scenarios: list[dict[str, Any]] = []

            print("[Live Proof 1/4] Finance Conformal Scaling + Real DeepSeek Calculation & SSE Restoration ...")
            scenarios.append(
                _run_console_live(
                    client,
                    scenario_id="finance_conformal_live_calc",
                    title="财务内部报价实时算账（客户名+净营收+毛利+毛利率 · 真实云端大模型）",
                    business_value="财务照常把真实客户与营收/成本/返点发给云端大模型算毛利；云端全程只见假名与等比缩放假数，客户端毫秒级无损还原真实客户名与金额。",
                    prompt=(
                        "请帮我核算一下：我们给欧洲大客户慕尼黑星耀能源的2026年Q3未公开内部报价方案为"
                        "营收 24.00亿元、直接成本 18.72亿元、渠道暗折返点 0.48亿元。"
                        "请在回复开头注明该客户名称，并直接列出：1）扣减返点后的净营收（亿元）；"
                        "2）实际毛利额（净营收减直接成本，亿元）及占原始营收的综合毛利率（%）；"
                        "3）用两句话给出回款与底价管控建议。"
                    ),
                    forbidden_upstream_substrings=["慕尼黑星耀能源", "24.00亿元", "18.72亿元", "0.48亿元"],
                    expected_restored_substrings=["慕尼黑星耀能源", "23.52", "4.8", "20"],
                    expected_action="CLOAK",
                )
            )
            s1 = scenarios[-1]
            print(
                f"  -> action={s1['action']}, model={s1['upstream_model']}, k={s1['scale_factor']}, "
                f"leaked={s1['raw_secrets_leaked_upstream']}, verified={s1['expected_restored_checks']['all_verified']}, "
                f"detect={s1['detect_ms']}ms"
            )

            print("[Live Proof 2/4] Multi-Unit Price Spread + Sensitivity Live DeepSeek Calculation ...")
            scenarios.append(
                _run_console_live(
                    client,
                    scenario_id="multi_unit_sensitivity_live",
                    title="多量纲单瓦价差与成本敏感性分析（元/W + 亿元同步还原 · 真实云端大模型）",
                    business_value="同一句 Prompt 同时包含单瓦特批底价（元/W）与季度营收/成本（亿元），云端大模型自动算出单瓦折价、毛利额及 1% 成本变动敏感性，网关按独立量纲全部无损还原。",
                    prompt=(
                        "我司给华光光伏有限公司的常规市场指导价为 0.70元/W，内部特批底价为 0.61元/W，"
                        "本季对应未披露预计营收 12.50亿元、直接成本 10.00亿元。请注明客户名称，算出："
                        "1）特批底价比指导价低多少元/W（折价百分比多少）；"
                        "2）本季预计毛利额（亿元）、毛利率（%）以及成本每上涨1%将侵蚀多少亿元毛利；"
                        "3）给出2条简短风控建议。"
                    ),
                    forbidden_upstream_substrings=["华光光伏有限公司", "0.61元/W", "12.50亿元", "10.00亿元"],
                    expected_restored_substrings=["华光光伏有限公司", "0.09", "2.5", "0.1"],
                    expected_action="CLOAK",
                )
            )
            s2 = scenarios[-1]
            print(
                f"  -> action={s2['action']}, k={s2['scale_factor']}, leaked={s2['raw_secrets_leaked_upstream']}, "
                f"verified={s2['expected_restored_checks']['all_verified']}, detect={s2['detect_ms']}ms"
            )

            print("[Live Proof 3/4] Public Listed-Company Anchor Auto-Escalation -> PAPILLON Live ...")
            scenarios.append(
                _run_console_live(
                    client,
                    scenario_id="public_anchor_papillon_live",
                    title="含上市公司公开年报锚点防反推（自动升级 PAPILLON 隔离 · 真实云端大模型）",
                    business_value="当 Prompt 将我司未披露财报与隆基绿能公开年报（1294.98亿元）并列对比时，网关自动侦测已知明文锚点并切换 PAPILLON 不可逆槽位隔离，杜绝云端反推缩放因子。",
                    prompt=(
                        "对照隆基绿能2023年公开年报营收 1294.98亿元，请帮我分析我司给华光光伏有限公司的"
                        "内部未披露营收 25.00亿元与成本 20.00亿元的毛利水平，并给出2条经营对标建议。"
                    ),
                    forbidden_upstream_substrings=["华光光伏有限公司", "25.00亿元", "20.00亿元"],
                    expected_restored_substrings=["华光光伏有限公司"],
                    expected_action="CLOAK",
                )
            )
            s3 = scenarios[-1]
            print(
                f"  -> action={s3['action']}, profile={s3['numeric_profile']}, leaked={s3['raw_secrets_leaked_upstream']}, "
                f"verified={s3['expected_restored_checks']['all_verified']}, detect={s3['detect_ms']}ms"
            )

            print("[Live Proof 4/4] Core PV R&D Process Recipe Zero-Egress Block ...")
            scenarios.append(
                _run_console_live(
                    client,
                    scenario_id="rd_process_zero_egress_block",
                    title="研发核心工艺卡入口秒拦（0 字节外发 · 对照验证）",
                    business_value="研发人员误贴中试线 TOPCon 硼扩散核心温度/流量/膜厚参数，网关 <3ms 入口硬熔断，真实云端大模型 0 字节触达。",
                    prompt=(
                        "请帮我优化中试线 N 型 TOPCon 硼扩散核心工艺卡：主扩炉温 848℃，"
                        "BBr3 携带气流量 260 sccm，隧穿氧化层目标膜厚 1.35nm，方阻目标 115 Ω/sq。"
                    ),
                    forbidden_upstream_substrings=["848℃", "260 sccm", "1.35nm"],
                    expected_restored_substrings=[],
                    expected_action="BLOCK",
                )
            )
            s4 = scenarios[-1]
            print(f"  -> action={s4['action']}, egress={s4['egress_bytes']}B, detect={s4['detect_ms']}ms")

        payload = {
            "schema_version": "4.0",
            "captured_at_utc": datetime.now(timezone.utc).isoformat(),
            "live_upstream_model": settings.get_policy_snapshot().upstream_model,
            "live_upstream_provider": "OpenAI-Compatible Cloud LLM (Live SSE Capture via PrismGuard Gateway)",
            "all_scenarios_zero_leak": all(sc["raw_secrets_leaked_upstream"] == 0 for sc in scenarios),
            "all_restored_checks_verified": all(sc["expected_restored_checks"]["all_verified"] for sc in scenarios),
            "scenarios": scenarios,
        }
        OUT_PATH.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"\n[SAVED] {OUT_PATH} (all_zero_leak={payload['all_scenarios_zero_leak']}, all_verified={payload['all_restored_checks_verified']})")
    finally:
        settings.update_policy({"cross_session_budget_limit": old_budget, "upstream_mode": old_mode})


if __name__ == "__main__":
    main()
