"""Async OpenAI-Compatible Upstream Client + High-Fidelity Local Arithmetic Mock SSE.

Supports:
1. Live upstream calls to OpenCode Go (deepseek-v4.1-flash) or any OpenAI-compatible API
   with persistent httpx.AsyncClient connection pooling and automatic x-opencode-session header.
2. Zero-Key High-Fidelity Offline Mock SSE engine that genuinely parses incoming cloaked
   entities & scaled numbers, computes derived financial metrics (gross profit, margin,
   unit spread, YoY deltas), and intentionally splits chunks across entity & numeric unit
   boundaries to exercise real sliding-window SSE restoration offline.
"""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any, AsyncIterator

import httpx

from app.cloak.scaler import UNIT_SPECS
from app.cloak.vault import (
    CUSTOMER_PSEUDONYM_POOL,
    PROJECT_PSEUDONYM_POOL,
    classify_magnitude_tier,
    detect_reporting_intent,
)
from app.config import Settings
from app.engine.l1_scanner import FINANCE_NUM_RE

_ALL_PSEUDONYMS_RE = re.compile(
    "|".join(re.escape(p) for p in sorted(CUSTOMER_PSEUDONYM_POOL + PROJECT_PSEUDONYM_POOL, key=len, reverse=True))
)
_SYM_SLOT_RE = re.compile(r"\[\[FIN_[A-Z0-9_]+\]\]")
_TIER_LINE_RE = re.compile(r"主体体量档位：([^\n]+)")
_MARGIN_LINE_RE = re.compile(r"毛利率/差额比率为\s*([0-9.]+%)")
_GROWTH_RE = re.compile(r"(?:同比增长|同比|增速|增长)\s*([0-9.]+%)")


def _tier_executive_commentary(tier_hint: str, growth_str: str) -> str:
    """Return genuinely scale-differentiated management commentary based ONLY on observed magnitude tier."""
    g_clause = f"叠加 {growth_str} 增速" if growth_str else "保持稳健节奏"
    if any(k in tier_hint for k in ("千亿", "超五百亿", "数百亿巨头")):
        return (
            f"在**{tier_hint}**的高基数体量下{g_clause}，属于含金量极高的头部稳健扩张，"
            "说明核心大客户护城河与供应链议价权扎实；汇报重点应聚焦**现金流质量、产能稼动率与抗周期利润垫**，而非激进冲量。"
        )
    if any(k in tier_hint for k in ("百亿级", "准百亿")):
        return (
            f"当前处于**{tier_hint}**的规模跃迁窗口期，{g_clause}显示区域龙头势能初成；"
            "汇报重点建议围绕**百亿级规模效应兑现、大客户结构优化与费用率压降**展开。"
        )
    return (
        f"当前属于**{tier_hint or '数十亿成长盘面'}**的中坚成长体量，{g_clause}在成长期盘面下仍有加速空间；"
        "汇报重点建议突出**高毛利细分市场突破、大客户份额抢占与成本缺口收窄**，避免陷入同质化价格战。"
    )


class UpstreamStreamError(RuntimeError):
    """Raised when live upstream fails, times out, or returns an empty content stream after retries."""

    def __init__(self, message: str, *, reason_code: str = "upstream_error", reasoning_chars: int = 0) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.reasoning_chars = reasoning_chars


class UpstreamProxy:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._client: httpx.AsyncClient | None = None

    async def startup(self) -> None:
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(connect=10.0, read=120.0, write=30.0, pool=10.0),
            limits=httpx.Limits(max_connections=100, max_keepalive_connections=20),
        )

    async def shutdown(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    def get_async_client(self) -> httpx.AsyncClient:
        return self._get_client()

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(connect=10.0, read=120.0, write=30.0, pool=10.0)
            )
        return self._client

    def effective_mode(self, override: str | None = None) -> str:
        mode = override or self._settings.policy.upstream_mode
        if mode == "live" and not self._settings.upstream_api_key:
            return "mock"
        return mode

    async def stream_chat_deltas(
        self,
        messages: list[dict[str, Any]],
        *,
        model: str | None = None,
        session_id: str = "ses_default",
        upstream_mode_override: str | None = None,
        temperature: float = 0.2,
        max_tokens: int = 6144,
        allow_fallback_mock: bool = False,
    ) -> AsyncIterator[str]:
        mode = self.effective_mode(upstream_mode_override)
        if mode == "mock":
            async for delta in self._mock_arithmetic_sse(messages):
                yield delta
            return

        client = self._get_client()
        base_url = self._settings.policy.upstream_base_url.rstrip("/")
        use_model = model or self._settings.policy.upstream_model

        headers = {
            "Authorization": f"Bearer {self._settings.upstream_api_key}",
            "Content-Type": "application/json",
            "User-Agent": "PrismGuard-Gateway/3.3",
        }
        headers.update(self._settings.upstream_extra_headers)
        headers["x-opencode-session"] = f"ses_pg_{session_id[:20]}"

        max_retries = 2
        last_exc: Exception | None = None
        for attempt in range(max_retries + 1):
            emitted_any = False
            reasoning_chars = 0
            attempt_max_tokens = (
                max(max_tokens, 6144)
                if attempt == 0
                else min(max(max_tokens * 2, 10240), 16384)
            )
            attempt_messages = list(messages)
            if attempt > 0:
                # On empty/retry attempt, steer reasoning models to emit concise final answer directly
                attempt_messages = [
                    *attempt_messages,
                    {
                        "role": "system",
                        "content": "请简明扼要地直接输出最终中文正文结论，严禁只停留在思考过程而不输出正文；若原文含 [[FIN_*]] 占位符请原样保留。",
                    },
                ]
            payload: dict[str, Any] = {
                "model": use_model,
                "messages": attempt_messages,
                "stream": True,
                "temperature": temperature,
                "max_tokens": attempt_max_tokens,
            }
            try:
                async with client.stream(
                    "POST", f"{base_url}/chat/completions", json=payload, headers=headers
                ) as resp:
                    if resp.status_code in {429, 500, 502, 503, 504} and attempt < max_retries:
                        await asyncio.sleep(0.5 * (attempt + 1))
                        continue
                    if resp.status_code != 200:
                        err = (await resp.aread()).decode("utf-8", errors="replace")
                        raise UpstreamStreamError(
                            f"Upstream HTTP {resp.status_code}: {err[:300]}",
                            reason_code=f"http_{resp.status_code}",
                        )
                    async for line in resp.aiter_lines():
                        if not line or not line.startswith("data:"):
                            continue
                        data_str = line[5:].strip()
                        if data_str == "[DONE]":
                            break
                        try:
                            obj = json.loads(data_str)
                            choices = obj.get("choices") or []
                            if not choices:
                                continue
                            delta = choices[0].get("delta", {})
                            rc = delta.get("reasoning_content")
                            if rc:
                                reasoning_chars += len(str(rc))
                            content = delta.get("content")
                            if content:
                                emitted_any = True
                                yield content
                        except json.JSONDecodeError:
                            continue
                if not emitted_any:
                    raise UpstreamStreamError(
                        f"Upstream HTTP 200 returned empty content stream (reasoning_chars={reasoning_chars}, max_tokens={attempt_max_tokens})",
                        reason_code="empty_stream",
                        reasoning_chars=reasoning_chars,
                    )
                return
            except Exception as exc:
                last_exc = exc
                if not emitted_any and attempt < max_retries:
                    await asyncio.sleep(0.5 * (attempt + 1))
                    continue
                break

        if allow_fallback_mock:
            yield f"\n[上游连接异常({type(last_exc).__name__ if last_exc else 'Error'})，重试 {max_retries} 次后已安全降级至本地算术模拟流]\n"
            async for delta in self._mock_arithmetic_sse(messages):
                yield delta
            return

        if isinstance(last_exc, UpstreamStreamError):
            raise last_exc
        raise UpstreamStreamError(
            f"Upstream live stream failed after {max_retries} retries: {type(last_exc).__name__ if last_exc else 'UnknownError'}: {last_exc}",
            reason_code="timeout" if isinstance(last_exc, httpx.TimeoutException) else "network_error",
        )

    async def complete_chat(
        self,
        messages: list[dict[str, Any]],
        *,
        model: str | None = None,
        session_id: str = "ses_default",
        upstream_mode_override: str | None = None,
        temperature: float = 0.2,
        max_tokens: int = 6144,
        allow_fallback_mock: bool = False,
    ) -> str:
        chunks: list[str] = []
        async for d in self.stream_chat_deltas(
            messages,
            model=model,
            session_id=session_id,
            upstream_mode_override=upstream_mode_override,
            temperature=temperature,
            max_tokens=max_tokens,
            allow_fallback_mock=allow_fallback_mock,
        ):
            chunks.append(d)
        return "".join(chunks)

    async def _mock_arithmetic_sse(self, messages: list[dict[str, Any]]) -> AsyncIterator[str]:
        """High-fidelity offline arithmetic & boundary-chunking SSE generator."""
        user_text = ""
        for m in reversed(messages):
            if m.get("role") == "user":
                user_text = str(m.get("content", ""))
                break

        # Extract any scaled financial numbers present in the cloaked prompt
        nums: list[tuple[float, str, str]] = []
        for m in FINANCE_NUM_RE.finditer(user_text):
            val = float(f"{m.group('sign') or ''}{m.group('num').replace(',', '')}")
            nums.append((val, m.group("unit"), m.group(0)))

        # Detect ANY randomized commercial pseudonym from vault pools
        pseudonym_hits = _ALL_PSEUDONYMS_RE.findall(user_text)
        entity_label = pseudonym_hits[0] if pseudonym_hits else "目标合作方"
        has_reporting_intent, _ = detect_reporting_intent(user_text)
        g_match = _GROWTH_RE.search(user_text)
        growth_str = g_match.group(1) if g_match else ""

        # Case 0 (V3.1): PAPILLON Coarse-Tier Symbolic Delegation ([[FIN_*]] placeholders)
        sym_slots = list(dict.fromkeys(_SYM_SLOT_RE.findall(user_text)))
        if sym_slots:
            tier_m = _TIER_LINE_RE.search(user_text)
            tier_hint = tier_m.group(1).strip() if tier_m else "数十亿成长盘面"
            margin_m = _MARGIN_LINE_RE.search(user_text)
            margin_txt = margin_m.group(1) if margin_m else ""
            commentary = _tier_executive_commentary(tier_hint, growth_str)

            has_diff = any(s.startswith("[[FIN_DIFF") and "WAN" not in s for s in sym_slots)
            diff_slot = next((s for s in sym_slots if s.startswith("[[FIN_DIFF") and "WAN" not in s), "[[FIN_DIFF]]")
            wan_slot = next((s for s in sym_slots if "FIN_DIFF_WAN" in s), "")
            inc_slot = next((s for s in sym_slots if "FIN_INC10" in s), "[[FIN_INC10]]")
            qtr_slot = next((s for s in sym_slots if "FIN_QTR" in s), "[[FIN_QTR]]")
            proj_slot = next((s for s in sym_slots if "FIN_PROJ10" in s), "[[FIN_PROJ10]]")
            in_slots = [s for s in sym_slots if re.fullmatch(r"\[\[FIN_\d+\]\]", s)]

            if has_diff and len(in_slots) >= 2:
                wan_part = f"（折合 **{wan_slot}**）" if wan_slot else ""
                margin_part = f"，对应毛利率 **{margin_txt}**" if margin_txt else ""
                reply = (
                    f"针对 **{entity_label}** 的高管汇报与经营诊断要点如下（当前盘面定位：**{tier_hint}**）：\n\n"
                    f"1. **核心收支与盈利缺口**：当期基准营收为 **{in_slots[0]}**，对应成本为 **{in_slots[1]}**；"
                    f"核心盈利/差额为 **{diff_slot}**{wan_part}{margin_part}。\n"
                    f"2. **同量级定性评价**：{commentary}\n"
                    f"3. **增量推演与汇报建议**：若后续单期规模再提升 10%，预计可带来增量贡献 **{inc_slot}**；"
                    f"建议在向管理层汇报时同步呈报成本压降抓手与现金流回款节点。"
                )
            else:
                s0 = in_slots[0] if in_slots else sym_slots[0]
                reply = (
                    f"针对 **{entity_label}** 的管理层汇报评价如下（当前盘面定位：**{tier_hint}**）：\n\n"
                    f"1. **体量基数与测算**：当期经营基准为 **{s0}**，折合单季均摊约 **{qtr_slot}**；"
                    f"按 10% 增长外推，预计新增增量 **{inc_slot}**，目标总规模可达 **{proj_slot}**。\n"
                    f"2. **立足体量的定性研判**：{commentary}\n"
                    f"3. **下阶段行动建议**：建议围绕 {entity_label} 匹配该体量对应的组织资源与大客户考核机制。"
                )
        # Case 1: Financial arithmetic reasoning (computes REAL derived profit/margin/spread!)
        elif len(nums) >= 2:
            same_unit = [n for n in nums if n[1] == nums[0][1]]
            if len(same_unit) >= 2:
                a_val, unit, a_raw = same_unit[0]
                b_val, _, b_raw = same_unit[1]
                # Compute difference & ratio on cloaked numbers!
                hi, lo = (a_val, b_val) if a_val >= b_val else (b_val, a_val)
                diff = hi - lo
                margin_pct = (diff / hi * 100.0) if hi > 0 else 0.0
                # Also convert 亿元 -> 万元 if unit is 亿元 to demonstrate unit-conversion restoration!
                extra_unit_line = ""
                if unit == "亿元":
                    diff_wan = diff * 10000.0
                    extra_unit_line = f"（折合 **{diff_wan:,.0f}万元**）"

                if has_reporting_intent and unit in UNIT_SPECS:
                    fam, mult = UNIT_SPECS[unit]
                    _, _, _, obs_tier = classify_magnitude_tier(fam, hi * mult)
                    commentary = _tier_executive_commentary(obs_tier, growth_str)
                    advice_line = (
                        f"3. **管理层定性评价（按云端观测体量：{obs_tier}）**：{commentary}"
                        f"若后续规模提升 10%，预计增量贡献约 **{(diff * 0.10):.2f}{unit}**。"
                    )
                else:
                    advice_line = (
                        f"3. **经营建议**：建议围绕 {entity_label} 保持当前量价平衡策略；"
                        f"若后续单期规模提升 10%，预计增量贡献约 **{(diff * 0.10):.2f}{unit}**。"
                    )

                reply = (
                    f"针对 **{entity_label}** 的阶段经营数据测算结果如下：\n\n"
                    f"1. **核心收支核对**：基准收入/报价为 {a_raw}，对应成本/对比项为 {b_raw}。\n"
                    f"2. **毛利与差额推导**：两者差额为 **{diff:.2f}{unit}**{extra_unit_line}，对应毛利率/变动幅度为 **{margin_pct:.2f}%**。\n"
                    f"{advice_line}"
                )
            else:
                v0, u0, r0 = nums[0]
                v1, u1, r1 = nums[1]
                reply = (
                    f"已收到关于 **{entity_label}** 的核算请求：\n\n"
                    f"- 识别到核心财务指标 {r0} 与 {r1}；\n"
                    f"- 若按保守敏感性分析下浮 5%，调整后指标分别为 **{(v0 * 0.95):.2f}{u0}** 与 **{(v1 * 0.95):.2f}{u1}**；\n"
                    f"- 建议结合 {entity_label} 的交付节奏与账期要求锁定利润安全垫。"
                )
        elif len(nums) == 1:
            v0, u0, r0 = nums[0]
            extra_eval = ""
            if has_reporting_intent and u0 in UNIT_SPECS:
                fam, mult = UNIT_SPECS[u0]
                _, _, _, obs_tier = classify_magnitude_tier(fam, v0 * mult)
                extra_eval = f"\n- **管理层定性评价（按观测体量：{obs_tier}）**：{_tier_executive_commentary(obs_tier, growth_str)}"
            reply = (
                f"关于 **{entity_label}** 的单期财务基准 {r0} 分析如下：\n\n"
                f"- 按季度均摊测算，单季参考额为 **{(v0 / 4.0):.2f}{u0}**；\n"
                f"- 若按 10% 增长预期外推，增量约 **{(v0 * 0.10):.2f}{u0}**，目标规模可达 **{(v0 * 1.10):.2f}{u0}**。{extra_eval}"
            )
        elif any(k in user_text for k in ("TOPCon", "PERC", "HJT", "Shockley", "钝化", "STC", "双面")):
            reply = (
                "TOPCon（Tunnel Oxide Passivated Contact，隧穿氧化层钝化接触）电池的核心物理原理如下：\n\n"
                "1. **超薄氧化硅隧穿层**：在硅片背面制备极薄的二氧化硅层，允许多数载流子（电子）通过量子隧穿效应通过，同时有效阻挡少数载流子（空穴）复合。\n"
                "2. **掺杂多晶硅层**：在氧化层外侧沉积重掺杂多晶硅，形成强场钝化与低接触电阻。\n"
                "3. **效率优势**：相比传统 PERC 电池，TOPCon 显著降低了背面金属接触复合损失，单结晶硅理论效率极限接近 Shockley-Queisser 极限（约 29.4%），当前主流公开量产平均效率处于 25.5%–26.8% 区间。"
            )
        else:
            reply = (
                f"已收到关于 **{entity_label}** 的分析请求。\n\n"
                "1. 建议按区域与季度维度梳理客户结构，避免单一渠道集中度过高；\n"
                "2. 在商务谈判中将交付周期、账期条款与阶梯返点绑定考核，保障整体现金流稳健。"
            )

        # Intentionally slice into fine 2-5 char chunks to exercise cross-chunk SSE restoration!
        i = 0
        step_pattern = (2, 3, 4, 2, 5, 3)
        p_idx = 0
        while i < len(reply):
            step = step_pattern[p_idx % len(step_pattern)]
            p_idx += 1
            yield reply[i : i + step]
            i += step
            await asyncio.sleep(0.012)
