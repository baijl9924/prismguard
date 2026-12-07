"""Async OpenAI-Compatible & Native Anthropic Upstream Client + High-Fidelity Local Arithmetic Mock SSE.

V3.5 Hardening:
1. Strict `urlparse(base_url).hostname` validation for `opencode.ai` (`x-opencode-session` never leaks).
2. Zero-retry on non-retryable 4xx (`400/401/403/404/422`) with exact HTTP status code passthrough;
   retry ONLY on network errors, `429`, and `500/502/503/504` honoring upstream `Retry-After`.
3. Only forwards `temperature` and `max_tokens` when explicitly provided; natively supports
   `max_completion_tokens` (o1/o3/o4-mini) and `reasoning_content` (streaming & non-streaming).
4. Embeddings proxy support (`create_embeddings`) in live & deterministic mock modes.
5. Native Anthropic Messages passthrough when configured with an Anthropic upstream (`thinking`,
   `cache_control`, `document`, `tool_result.is_error` preserved verbatim).
6. Dynamic CSPRNG pseudonym detection via `vault.PSEUDONYM_PATTERN_RE` fallback-merged with legacy pools.
"""

from __future__ import annotations

import asyncio
import contextvars
import hashlib
import json
import math
import os
import re
from dataclasses import dataclass, field
from typing import Any, AsyncIterator, Literal
from urllib.parse import urlparse

import httpx

from app.cloak import vault as _vault_mod
from app.cloak.scaler import UNIT_SPECS
from app.cloak.vault import (
    CUSTOMER_PSEUDONYM_POOL,
    PROJECT_PSEUDONYM_POOL,
    classify_magnitude_tier,
    detect_reporting_intent,
)
from app.config import APP_VERSION, Settings
from app.engine.l1_scanner import FINANCE_NUM_RE

_LEGACY_PSEUDONYM_POOL: tuple[str, ...] = (
    "海岳新能源",
    "辰光电力",
    "澄明工业",
    "景行光伏",
    "云杉能源集团",
    "青岚电力科技",
    "致远光储股份",
    "鸿鹄清洁能源",
    "沐阳国际控股",
    "瀚海绿色电力",
    "星河综合能源",
    "东篱光能科技",
    "明朗电站投资",
    "柏林风华电力",
    "南湾绿能资本",
    "长风智慧能源",
    "北辰扩展计划",
    "揽月产线升级",
    "扶摇储能方案",
    "沧溟竞标专案",
    "玉衡智造项目",
)
_ALL_PSEUDONYMS_RE = re.compile(
    "|".join(
        re.escape(p)
        for p in sorted(
            set(CUSTOMER_PSEUDONYM_POOL) | set(PROJECT_PSEUDONYM_POOL) | set(_LEGACY_PSEUDONYM_POOL),
            key=len,
            reverse=True,
        )
    )
)
_SYM_SLOT_RE = re.compile(r"\[\[FIN_[A-Z0-9_]+\]\]")
_TIER_LINE_RE = re.compile(r"主体体量档位：([^\n]+)")
_MARGIN_LINE_RE = re.compile(r"毛利率/差额比率为\s*([0-9.]+%)")
_GROWTH_RE = re.compile(r"(?:同比增长|同比|增速|增长)\s*([0-9.]+%)")

FORWARDABLE_OPENAI_PARAMS: tuple[str, ...] = (
    "tools",
    "tool_choice",
    "response_format",
    "top_p",
    "stop",
    "seed",
    "presence_penalty",
    "frequency_penalty",
    "parallel_tool_calls",
    "stream_options",
    "reasoning_effort",
    "max_completion_tokens",
)

_RETRYABLE_STATUS_CODES: frozenset[int] = frozenset({429, 500, 502, 503, 504})

_in_complete_chat: contextvars.ContextVar[bool] = contextvars.ContextVar("_pg_in_complete_chat", default=False)
_in_stream_deltas: contextvars.ContextVar[bool] = contextvars.ContextVar("_pg_in_stream_deltas", default=False)
_captured_completion: contextvars.ContextVar[list[UpstreamCompletion] | None] = contextvars.ContextVar(
    "_pg_captured_completion", default=None
)


def _is_opencode_url(base_url: str) -> bool:
    """Strict hostname validation for opencode.ai (blocks evil.com/opencode.ai & opencode.ai.evil.com)."""
    try:
        host = (urlparse(base_url).hostname or "").lower()
    except Exception:
        return False
    return host == "opencode.ai" or host.endswith(".opencode.ai")


def is_native_anthropic_url(base_url: str) -> bool:
    """Return True when upstream targets native Anthropic Messages API."""
    if os.environ.get("UPSTREAM_ANTHROPIC_NATIVE", "").strip().lower() in {"1", "true", "yes"}:
        return True
    try:
        host = (urlparse(base_url).hostname or "").lower()
    except Exception:
        return False
    return host == "api.anthropic.com" or host.endswith(".anthropic.com")


def _parse_retry_after(resp: httpx.Response, attempt: int) -> float:
    raw = (resp.headers.get("retry-after") or "").strip()
    if raw:
        try:
            sec = float(raw)
            if math.isfinite(sec) and sec > 0:
                return min(max(0.05, sec), 10.0)
        except ValueError:
            pass
    return 0.5 * (attempt + 1)


def _find_pseudonyms_in_text(text: str) -> list[str]:
    """Detect both dynamic CSPRNG pseudonyms (vault.PSEUDONYM_PATTERN_RE) and legacy pool names."""
    hits: list[str] = []
    dyn_re = getattr(_vault_mod, "PSEUDONYM_PATTERN_RE", None)
    if dyn_re is not None:
        for m in dyn_re.finditer(text):
            val = m.group(0)
            if val and val not in hits:
                hits.append(val)
    for m in _ALL_PSEUDONYMS_RE.finditer(text):
        val = m.group(0)
        if val and val not in hits:
            hits.append(val)
    return hits


@dataclass
class UpstreamStreamEvent:
    """Typed streaming event emitted by UpstreamProxy.stream_chat_events()."""

    type: Literal["content_delta", "reasoning_delta", "tool_call_delta", "usage", "finish_reason"]
    text: str = ""
    tool_call: dict[str, Any] | None = None
    usage: dict[str, Any] | None = None
    finish_reason: str | None = None


@dataclass
class UpstreamCompletion:
    """Structured non-streaming completion returned by UpstreamProxy.complete_chat_structured()."""

    content: str = ""
    reasoning_content: str = ""
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    usage: dict[str, Any] | None = None
    finish_reason: str = "stop"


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


def _extract_forwardable_params(
    extra_params: dict[str, Any] | None,
    kwargs: dict[str, Any],
    *,
    is_stream: bool,
) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    if extra_params:
        for k in FORWARDABLE_OPENAI_PARAMS:
            if k in extra_params and extra_params[k] is not None:
                merged[k] = extra_params[k]
    for k in FORWARDABLE_OPENAI_PARAMS:
        if k in kwargs and kwargs[k] is not None:
            merged[k] = kwargs[k]
    if not is_stream:
        # OpenAI rejects stream_options when stream=False
        merged.pop("stream_options", None)
    return merged


def _merge_tool_call_delta(acc: dict[int, dict[str, Any]], delta_tc: dict[str, Any]) -> None:
    idx = int(delta_tc.get("index", 0) or 0)
    entry = acc.get(idx)
    if entry is None:
        entry = {
            "id": str(delta_tc.get("id") or f"call_{idx}"),
            "type": str(delta_tc.get("type") or "function"),
            "function": {"name": "", "arguments": ""},
        }
        acc[idx] = entry
    if delta_tc.get("id"):
        entry["id"] = str(delta_tc["id"])
    if delta_tc.get("type"):
        entry["type"] = str(delta_tc["type"])
    fn = delta_tc.get("function")
    if isinstance(fn, dict):
        if fn.get("name"):
            entry["function"]["name"] = str(entry["function"]["name"]) + str(fn["name"])
        if fn.get("arguments"):
            entry["function"]["arguments"] = str(entry["function"]["arguments"]) + str(fn["arguments"])


def _events_from_nonstream_json(obj: dict[str, Any]) -> list[UpstreamStreamEvent]:
    events: list[UpstreamStreamEvent] = []
    choices = obj.get("choices") or []
    if choices:
        c0 = choices[0] or {}
        msg = c0.get("message") or {}
        rc = msg.get("reasoning_content")
        if rc:
            events.append(UpstreamStreamEvent(type="reasoning_delta", text=str(rc)))
        content = msg.get("content")
        if content:
            events.append(UpstreamStreamEvent(type="content_delta", text=str(content)))
        tcs = msg.get("tool_calls")
        if isinstance(tcs, list):
            for idx, tc in enumerate(tcs):
                if isinstance(tc, dict):
                    tc_copy = dict(tc)
                    tc_copy.setdefault("index", idx)
                    events.append(UpstreamStreamEvent(type="tool_call_delta", tool_call=tc_copy))
        fr = c0.get("finish_reason")
        if fr:
            events.append(UpstreamStreamEvent(type="finish_reason", finish_reason=str(fr)))
    if isinstance(obj.get("usage"), dict):
        events.append(UpstreamStreamEvent(type="usage", usage=obj["usage"]))
    return events


def _msg_content_to_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict) and item.get("type") == "text":
                parts.append(str(item.get("text", "")))
        return "\n".join(p for p in parts if p)
    return "" if content is None else str(content)


class UpstreamStreamError(RuntimeError):
    """Raised when live upstream fails, times out, returns an error status, or emits an empty stream."""

    def __init__(
        self,
        message: str,
        *,
        reason_code: str = "upstream_error",
        reasoning_chars: int = 0,
        status_code: int | None = None,
        response_body: str = "",
    ) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.reasoning_chars = reasoning_chars
        self.status_code = status_code
        self.response_body = response_body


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
        if mode == "live" and not (self._settings.upstream_api_key or getattr(self._settings, "upstream_anthropic_api_key", "")):
            return "mock"
        return mode

    def is_native_anthropic_configured(self) -> bool:
        anth_url = getattr(self._settings, "upstream_anthropic_base_url", "") or ""
        if anth_url.strip():
            return True
        return is_native_anthropic_url(self._settings.policy.upstream_base_url)

    def _anthropic_base_and_headers(self, incoming_version: str | None = None) -> tuple[str, dict[str, str]]:
        anth_url = (getattr(self._settings, "upstream_anthropic_base_url", "") or "").strip()
        base = (anth_url or self._settings.policy.upstream_base_url).rstrip("/")
        if base.endswith("/v1/messages"):
            endpoint = base
        elif base.endswith("/v1"):
            endpoint = f"{base}/messages"
        else:
            endpoint = f"{base}/v1/messages"
        api_key = getattr(self._settings, "upstream_anthropic_api_key", "") or self._settings.upstream_api_key
        headers: dict[str, str] = {
            "x-api-key": api_key,
            "anthropic-version": incoming_version or "2023-06-01",
            "Content-Type": "application/json",
            "User-Agent": f"PrismGuard-Gateway/{APP_VERSION}",
        }
        return endpoint, headers

    def _build_headers(self, base_url: str, session_id: str) -> dict[str, str]:
        is_opencode = _is_opencode_url(base_url)
        headers: dict[str, str] = {
            "Authorization": f"Bearer {self._settings.upstream_api_key}",
            "Content-Type": "application/json",
            "User-Agent": f"PrismGuard-Gateway/{APP_VERSION}",
        }
        for hk, hv in self._settings.upstream_extra_headers.items():
            # Never leak proprietary OpenCode headers to OpenAI/Anthropic/vLLM/DeepSeek upstreams
            if hk.lower() == "x-opencode-session" and not is_opencode:
                continue
            headers[hk] = hv
        if is_opencode:
            headers["x-opencode-session"] = f"ses_pg_{session_id[:20]}"
        return headers

    def _build_openai_payload(
        self,
        *,
        use_model: str,
        messages: list[dict[str, Any]],
        stream: bool,
        temperature: float | None,
        max_tokens: int | None,
        fwd_params: dict[str, Any],
        is_opencode: bool,
        attempt: int,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": use_model,
            "messages": messages,
            "stream": stream,
        }
        if temperature is not None:
            payload["temperature"] = temperature
        has_mct = "max_completion_tokens" in fwd_params and fwd_params["max_completion_tokens"] is not None
        if not has_mct:
            if max_tokens is not None:
                if is_opencode:
                    payload["max_tokens"] = (
                        max(max_tokens, 6144)
                        if attempt == 0
                        else min(max(max_tokens * 2, 10240), 16384)
                    )
                else:
                    payload["max_tokens"] = (
                        max_tokens if attempt == 0 else min(max(max_tokens * 2, 4096), 16384)
                    )
            elif is_opencode:
                payload["max_tokens"] = 6144 if attempt == 0 else 10240
        payload.update(fwd_params)
        return payload

    async def stream_chat_events(
        self,
        messages: list[dict[str, Any]],
        *,
        model: str | None = None,
        session_id: str = "ses_default",
        upstream_mode_override: str | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
        allow_fallback_mock: bool = False,
        extra_params: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> AsyncIterator[UpstreamStreamEvent]:
        """Yield typed UpstreamStreamEvent items (content_delta, reasoning_delta, tool_call_delta, usage, finish_reason)."""
        # Preserve backward compatibility if a caller/test monkey-patched stream_chat_deltas on this instance
        if "stream_chat_deltas" in self.__dict__ and not _in_stream_deltas.get():
            async for delta in self.stream_chat_deltas(
                messages,
                model=model,
                session_id=session_id,
                upstream_mode_override=upstream_mode_override,
                temperature=temperature,
                max_tokens=max_tokens,
                allow_fallback_mock=allow_fallback_mock,
                extra_params=extra_params,
                **kwargs,
            ):
                yield UpstreamStreamEvent(type="content_delta", text=delta)
            yield UpstreamStreamEvent(type="finish_reason", finish_reason="stop")
            return

        mode = self.effective_mode(upstream_mode_override)
        if mode == "mock":
            async for delta in self._mock_arithmetic_sse(messages):
                yield UpstreamStreamEvent(type="content_delta", text=delta)
            yield UpstreamStreamEvent(type="finish_reason", finish_reason="stop")
            return

        client = self._get_client()
        base_url = self._settings.policy.upstream_base_url.rstrip("/")
        is_opencode = _is_opencode_url(base_url)
        use_model = model or self._settings.policy.upstream_model
        headers = self._build_headers(base_url, session_id)
        fwd_params = _extract_forwardable_params(extra_params, kwargs, is_stream=True)

        max_retries = 2
        last_exc: Exception | None = None
        for attempt in range(max_retries + 1):
            emitted_any = False
            reasoning_chars = 0

            attempt_messages = list(messages)
            if attempt > 0 and is_opencode:
                attempt_messages = [
                    *attempt_messages,
                    {
                        "role": "system",
                        "content": "请简明扼要地直接输出最终中文正文结论，严禁只停留在思考过程而不输出正文；若原文含 [[FIN_*]] 占位符请原样保留。",
                    },
                ]
            payload = self._build_openai_payload(
                use_model=use_model,
                messages=attempt_messages,
                stream=True,
                temperature=temperature,
                max_tokens=max_tokens,
                fwd_params=fwd_params,
                is_opencode=is_opencode,
                attempt=attempt,
            )

            try:
                async with client.stream(
                    "POST", f"{base_url}/chat/completions", json=payload, headers=headers
                ) as resp:
                    if resp.status_code in _RETRYABLE_STATUS_CODES and attempt < max_retries:
                        await resp.aread()
                        await asyncio.sleep(_parse_retry_after(resp, attempt))
                        continue
                    if resp.status_code != 200:
                        err = (await resp.aread()).decode("utf-8", errors="replace")
                        raise UpstreamStreamError(
                            f"Upstream HTTP {resp.status_code}: {err[:300]}",
                            reason_code=f"http_{resp.status_code}",
                            status_code=resp.status_code,
                            response_body=err[:1000],
                        )

                    ctype = resp.headers.get("content-type", "").lower()
                    if "application/json" in ctype and "text/event-stream" not in ctype:
                        raw_body = await resp.aread()
                        obj = json.loads(raw_body.decode("utf-8", errors="replace"))
                        for ev in _events_from_nonstream_json(obj):
                            if ev.type in {"content_delta", "tool_call_delta"}:
                                emitted_any = True
                            yield ev
                    else:
                        async for line in resp.aiter_lines():
                            if not line or not line.startswith("data:"):
                                continue
                            data_str = line[5:].strip()
                            if data_str == "[DONE]":
                                break
                            try:
                                obj = json.loads(data_str)
                            except json.JSONDecodeError:
                                continue

                            if isinstance(obj.get("usage"), dict):
                                yield UpstreamStreamEvent(type="usage", usage=obj["usage"])

                            choices = obj.get("choices") or []
                            if not choices:
                                continue
                            choice0 = choices[0] or {}
                            delta = choice0.get("delta") or {}
                            rc = delta.get("reasoning_content")
                            if rc:
                                rc_str = str(rc)
                                reasoning_chars += len(rc_str)
                                yield UpstreamStreamEvent(type="reasoning_delta", text=rc_str)
                            content = delta.get("content")
                            if content:
                                emitted_any = True
                                yield UpstreamStreamEvent(type="content_delta", text=str(content))
                            tc_deltas = delta.get("tool_calls")
                            if isinstance(tc_deltas, list) and tc_deltas:
                                emitted_any = True
                                for tc in tc_deltas:
                                    if isinstance(tc, dict):
                                        yield UpstreamStreamEvent(type="tool_call_delta", tool_call=tc)
                            fr = choice0.get("finish_reason")
                            if fr:
                                yield UpstreamStreamEvent(type="finish_reason", finish_reason=str(fr))

                if not emitted_any:
                    raise UpstreamStreamError(
                        f"Upstream HTTP 200 returned empty content stream (reasoning_chars={reasoning_chars}, max_tokens={payload.get('max_tokens')})",
                        reason_code="empty_stream",
                        reasoning_chars=reasoning_chars,
                    )
                return
            except UpstreamStreamError as uerr:
                last_exc = uerr
                # NEVER retry non-retryable 4xx (400/401/403/404/422)!
                is_retryable_err = (
                    (uerr.status_code in _RETRYABLE_STATUS_CODES)
                    or (uerr.reason_code == "empty_stream")
                )
                if is_retryable_err and not emitted_any and attempt < max_retries:
                    await asyncio.sleep(0.5 * (attempt + 1))
                    continue
                break
            except Exception as exc:
                last_exc = exc
                if not emitted_any and attempt < max_retries:
                    await asyncio.sleep(0.5 * (attempt + 1))
                    continue
                break

        if allow_fallback_mock:
            yield UpstreamStreamEvent(
                type="content_delta",
                text=f"\n[上游连接异常({type(last_exc).__name__ if last_exc else 'Error'})，重试 {max_retries} 次后已安全降级至本地算术模拟流]\n",
            )
            async for delta in self._mock_arithmetic_sse(messages):
                yield UpstreamStreamEvent(type="content_delta", text=delta)
            yield UpstreamStreamEvent(type="finish_reason", finish_reason="stop")
            return

        if isinstance(last_exc, UpstreamStreamError):
            raise last_exc
        raise UpstreamStreamError(
            f"Upstream live stream failed after {max_retries} retries: {type(last_exc).__name__ if last_exc else 'UnknownError'}: {last_exc}",
            reason_code="timeout" if isinstance(last_exc, httpx.TimeoutException) else "network_error",
        )

    async def stream_chat_deltas(
        self,
        messages: list[dict[str, Any]],
        *,
        model: str | None = None,
        session_id: str = "ses_default",
        upstream_mode_override: str | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
        allow_fallback_mock: bool = False,
        extra_params: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> AsyncIterator[str]:
        """Backward-compatible text-only SSE delta iterator."""
        token = _in_stream_deltas.set(True)
        try:
            async for ev in self.stream_chat_events(
                messages,
                model=model,
                session_id=session_id,
                upstream_mode_override=upstream_mode_override,
                temperature=temperature,
                max_tokens=max_tokens,
                allow_fallback_mock=allow_fallback_mock,
                extra_params=extra_params,
                **kwargs,
            ):
                if ev.type == "content_delta" and ev.text:
                    yield ev.text
        finally:
            _in_stream_deltas.reset(token)

    async def complete_chat_structured(
        self,
        messages: list[dict[str, Any]],
        *,
        model: str | None = None,
        session_id: str = "ses_default",
        upstream_mode_override: str | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
        allow_fallback_mock: bool = False,
        extra_params: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> UpstreamCompletion:
        """Execute a non-streaming completion returning content, reasoning_content, tool_calls, usage, and finish_reason."""
        # Preserve compatibility when tests monkey-patch rt.upstream.complete_chat on this instance!
        if "complete_chat" in self.__dict__ and not _in_complete_chat.get():
            holder: list[UpstreamCompletion] = []
            tok = _captured_completion.set(holder)
            try:
                call_kwargs: dict[str, Any] = {
                    "model": model,
                    "session_id": session_id,
                    "upstream_mode_override": upstream_mode_override,
                    "temperature": temperature,
                    "max_tokens": max_tokens,
                    "allow_fallback_mock": allow_fallback_mock,
                }
                if extra_params:
                    call_kwargs["extra_params"] = extra_params
                call_kwargs.update(kwargs)
                raw_str = await self.complete_chat(messages, **call_kwargs)
            finally:
                _captured_completion.reset(tok)
            if holder:
                comp = holder[0]
                if raw_str == comp.content or comp.tool_calls:
                    return comp
            return UpstreamCompletion(content=str(raw_str), finish_reason="stop")

        mode = self.effective_mode(upstream_mode_override)
        if mode == "mock":
            chunks: list[str] = []
            reasoning_chunks: list[str] = []
            tc_acc: dict[int, dict[str, Any]] = {}
            usage: dict[str, Any] | None = None
            finish_reason = "stop"
            async for ev in self.stream_chat_events(
                messages,
                model=model,
                session_id=session_id,
                upstream_mode_override="mock",
                temperature=temperature,
                max_tokens=max_tokens,
                allow_fallback_mock=allow_fallback_mock,
                extra_params=extra_params,
                **kwargs,
            ):
                if ev.type == "content_delta":
                    chunks.append(ev.text)
                elif ev.type == "reasoning_delta":
                    reasoning_chunks.append(ev.text)
                elif ev.type == "tool_call_delta" and ev.tool_call is not None:
                    _merge_tool_call_delta(tc_acc, ev.tool_call)
                elif ev.type == "usage" and ev.usage is not None:
                    usage = ev.usage
                elif ev.type == "finish_reason" and ev.finish_reason:
                    finish_reason = ev.finish_reason
            tool_calls = [tc_acc[i] for i in sorted(tc_acc)]
            return UpstreamCompletion(
                content="".join(chunks),
                reasoning_content="".join(reasoning_chunks),
                tool_calls=tool_calls,
                usage=usage,
                finish_reason="tool_calls" if tool_calls else finish_reason,
            )

        client = self._get_client()
        base_url = self._settings.policy.upstream_base_url.rstrip("/")
        is_opencode = _is_opencode_url(base_url)
        use_model = model or self._settings.policy.upstream_model
        headers = self._build_headers(base_url, session_id)
        fwd_params = _extract_forwardable_params(extra_params, kwargs, is_stream=False)

        max_retries = 2
        last_exc: Exception | None = None
        for attempt in range(max_retries + 1):
            attempt_messages = list(messages)
            if attempt > 0 and is_opencode:
                attempt_messages = [
                    *attempt_messages,
                    {
                        "role": "system",
                        "content": "请简明扼要地直接输出最终中文正文结论，严禁只停留在思考过程而不输出正文；若原文含 [[FIN_*]] 占位符请原样保留。",
                    },
                ]

            payload = self._build_openai_payload(
                use_model=use_model,
                messages=attempt_messages,
                stream=False,
                temperature=temperature,
                max_tokens=max_tokens,
                fwd_params=fwd_params,
                is_opencode=is_opencode,
                attempt=attempt,
            )

            try:
                resp = await client.post(f"{base_url}/chat/completions", json=payload, headers=headers)
                if resp.status_code in _RETRYABLE_STATUS_CODES and attempt < max_retries:
                    await asyncio.sleep(_parse_retry_after(resp, attempt))
                    continue
                if resp.status_code != 200:
                    err = resp.text
                    raise UpstreamStreamError(
                        f"Upstream HTTP {resp.status_code}: {err[:300]}",
                        reason_code=f"http_{resp.status_code}",
                        status_code=resp.status_code,
                        response_body=err[:1000],
                    )

                ctype = resp.headers.get("content-type", "").lower()
                if "text/event-stream" in ctype:
                    chunks_sse: list[str] = []
                    reasoning_sse: list[str] = []
                    tc_acc_sse: dict[int, dict[str, Any]] = {}
                    usage_sse: dict[str, Any] | None = None
                    fr_sse = "stop"
                    reasoning_chars = 0
                    for line in resp.text.splitlines():
                        if not line.startswith("data:"):
                            continue
                        data_str = line[5:].strip()
                        if data_str == "[DONE]":
                            break
                        try:
                            obj = json.loads(data_str)
                        except json.JSONDecodeError:
                            continue
                        if isinstance(obj.get("usage"), dict):
                            usage_sse = obj["usage"]
                        choices = obj.get("choices") or []
                        if not choices:
                            continue
                        c0 = choices[0] or {}
                        delta = c0.get("delta") or {}
                        if delta.get("reasoning_content"):
                            rc_s = str(delta["reasoning_content"])
                            reasoning_chars += len(rc_s)
                            reasoning_sse.append(rc_s)
                        if delta.get("content"):
                            chunks_sse.append(str(delta["content"]))
                        if isinstance(delta.get("tool_calls"), list):
                            for tc in delta["tool_calls"]:
                                if isinstance(tc, dict):
                                    _merge_tool_call_delta(tc_acc_sse, tc)
                        if c0.get("finish_reason"):
                            fr_sse = str(c0["finish_reason"])
                    content_out = "".join(chunks_sse)
                    tcs_out = [tc_acc_sse[i] for i in sorted(tc_acc_sse)]
                    if not content_out and not tcs_out:
                        raise UpstreamStreamError(
                            f"Upstream HTTP 200 returned empty content stream (reasoning_chars={reasoning_chars}, max_tokens={payload.get('max_tokens')})",
                            reason_code="empty_stream",
                            reasoning_chars=reasoning_chars,
                        )
                    return UpstreamCompletion(
                        content=content_out,
                        reasoning_content="".join(reasoning_sse),
                        tool_calls=tcs_out,
                        usage=usage_sse,
                        finish_reason="tool_calls" if tcs_out and fr_sse == "stop" else fr_sse,
                    )

                obj = resp.json()
                choices = obj.get("choices") or []
                c0 = choices[0] if choices else {}
                msg = c0.get("message") or {}
                content_val = msg.get("content") or ""
                reasoning_val = str(msg.get("reasoning_content") or "")
                tcs_raw = msg.get("tool_calls") or []
                tool_calls_out = [tc for tc in tcs_raw if isinstance(tc, dict)] if isinstance(tcs_raw, list) else []
                reasoning_chars = len(reasoning_val)
                if not content_val and not tool_calls_out:
                    raise UpstreamStreamError(
                        f"Upstream HTTP 200 returned empty completion (reasoning_chars={reasoning_chars}, max_tokens={payload.get('max_tokens')})",
                        reason_code="empty_stream",
                        reasoning_chars=reasoning_chars,
                    )
                usage_obj = obj.get("usage") if isinstance(obj.get("usage"), dict) else None
                fr_val = c0.get("finish_reason") or ("tool_calls" if tool_calls_out else "stop")
                return UpstreamCompletion(
                    content=str(content_val),
                    reasoning_content=reasoning_val,
                    tool_calls=tool_calls_out,
                    usage=usage_obj,
                    finish_reason=str(fr_val),
                )
            except UpstreamStreamError as uerr:
                last_exc = uerr
                # NEVER retry non-retryable 4xx (400/401/403/404/422)!
                is_retryable_err = (
                    (uerr.status_code in _RETRYABLE_STATUS_CODES)
                    or (uerr.reason_code == "empty_stream")
                )
                if is_retryable_err and attempt < max_retries:
                    await asyncio.sleep(0.5 * (attempt + 1))
                    continue
                break
            except Exception as exc:
                last_exc = exc
                if attempt < max_retries:
                    await asyncio.sleep(0.5 * (attempt + 1))
                    continue
                break

        if allow_fallback_mock:
            fallback_chunks = [
                f"\n[上游连接异常({type(last_exc).__name__ if last_exc else 'Error'})，重试 {max_retries} 次后已安全降级至本地算术模拟流]\n"
            ]
            async for delta in self._mock_arithmetic_sse(messages):
                fallback_chunks.append(delta)
            return UpstreamCompletion(content="".join(fallback_chunks), finish_reason="stop")

        if isinstance(last_exc, UpstreamStreamError):
            raise last_exc
        raise UpstreamStreamError(
            f"Upstream live completion failed after {max_retries} retries: {type(last_exc).__name__ if last_exc else 'UnknownError'}: {last_exc}",
            reason_code="timeout" if isinstance(last_exc, httpx.TimeoutException) else "network_error",
        )

    async def complete_chat(
        self,
        messages: list[dict[str, Any]],
        *,
        model: str | None = None,
        session_id: str = "ses_default",
        upstream_mode_override: str | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
        allow_fallback_mock: bool = False,
        extra_params: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> str:
        """Backward-compatible text-only non-streaming completion."""
        token = _in_complete_chat.set(True)
        try:
            comp = await self.complete_chat_structured(
                messages,
                model=model,
                session_id=session_id,
                upstream_mode_override=upstream_mode_override,
                temperature=temperature,
                max_tokens=max_tokens,
                allow_fallback_mock=allow_fallback_mock,
                extra_params=extra_params,
                **kwargs,
            )
            holder = _captured_completion.get()
            if holder is not None:
                holder.append(comp)
            return comp.content
        finally:
            _in_complete_chat.reset(token)

    async def create_embeddings(
        self,
        *,
        inputs: list[str],
        model: str,
        session_id: str = "ses_emb",
        upstream_mode_override: str | None = None,
        extra_params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Forward POST /v1/embeddings in live mode or emit deterministic unit-norm vectors in mock mode."""
        mode = self.effective_mode(upstream_mode_override)
        if mode == "mock":
            dims = 64
            if extra_params and isinstance(extra_params.get("dimensions"), int):
                dims = max(8, min(1536, int(extra_params["dimensions"])))
            data = []
            total_tok = 0
            for idx, txt in enumerate(inputs):
                total_tok += max(1, len(txt) // 2)
                vec: list[float] = []
                for d in range(dims):
                    h = hashlib.sha256(f"{d}:{txt}".encode("utf-8")).digest()
                    val = (int.from_bytes(h[:4], "big") / 0xFFFFFFFF) * 2.0 - 1.0
                    vec.append(val)
                norm = math.sqrt(sum(v * v for v in vec)) or 1.0
                vec = [round(v / norm, 6) for v in vec]
                data.append({"object": "embedding", "index": idx, "embedding": vec})
            return {
                "object": "list",
                "data": data,
                "model": model,
                "usage": {"prompt_tokens": total_tok, "total_tokens": total_tok},
            }

        client = self._get_client()
        base_url = self._settings.policy.upstream_base_url.rstrip("/")
        headers = self._build_headers(base_url, session_id)
        payload: dict[str, Any] = {
            "model": model,
            "input": inputs if len(inputs) != 1 else inputs[0],
        }
        if extra_params:
            for k in ("encoding_format", "dimensions", "user"):
                if k in extra_params and extra_params[k] is not None:
                    payload[k] = extra_params[k]

        max_retries = 2
        last_exc: Exception | None = None
        for attempt in range(max_retries + 1):
            try:
                resp = await client.post(f"{base_url}/embeddings", json=payload, headers=headers)
                if resp.status_code in _RETRYABLE_STATUS_CODES and attempt < max_retries:
                    await asyncio.sleep(_parse_retry_after(resp, attempt))
                    continue
                if resp.status_code != 200:
                    err = resp.text
                    raise UpstreamStreamError(
                        f"Upstream Embeddings HTTP {resp.status_code}: {err[:300]}",
                        reason_code=f"http_{resp.status_code}",
                        status_code=resp.status_code,
                        response_body=err[:1000],
                    )
                return resp.json()
            except UpstreamStreamError as uerr:
                last_exc = uerr
                if uerr.status_code in _RETRYABLE_STATUS_CODES and attempt < max_retries:
                    await asyncio.sleep(0.5 * (attempt + 1))
                    continue
                break
            except Exception as exc:
                last_exc = exc
                if attempt < max_retries:
                    await asyncio.sleep(0.5 * (attempt + 1))
                    continue
                break

        if isinstance(last_exc, UpstreamStreamError):
            raise last_exc
        raise UpstreamStreamError(
            f"Upstream embeddings failed: {type(last_exc).__name__ if last_exc else 'UnknownError'}: {last_exc}",
            reason_code="timeout" if isinstance(last_exc, httpx.TimeoutException) else "network_error",
        )

    async def complete_anthropic_native(
        self,
        payload: dict[str, Any],
        *,
        anthropic_version: str | None = None,
    ) -> dict[str, Any]:
        """Forward native Anthropic Messages payload verbatim (preserving thinking, cache_control, document, is_error)."""
        client = self._get_client()
        endpoint, headers = self._anthropic_base_and_headers(anthropic_version)
        body = dict(payload)
        body["stream"] = False
        max_retries = 2
        last_exc: Exception | None = None
        for attempt in range(max_retries + 1):
            try:
                resp = await client.post(endpoint, json=body, headers=headers)
                if resp.status_code in _RETRYABLE_STATUS_CODES and attempt < max_retries:
                    await asyncio.sleep(_parse_retry_after(resp, attempt))
                    continue
                if resp.status_code != 200:
                    err = resp.text
                    raise UpstreamStreamError(
                        f"Upstream Anthropic HTTP {resp.status_code}: {err[:300]}",
                        reason_code=f"http_{resp.status_code}",
                        status_code=resp.status_code,
                        response_body=err[:1000],
                    )
                return resp.json()
            except UpstreamStreamError as uerr:
                last_exc = uerr
                if uerr.status_code in _RETRYABLE_STATUS_CODES and attempt < max_retries:
                    await asyncio.sleep(0.5 * (attempt + 1))
                    continue
                break
            except Exception as exc:
                last_exc = exc
                if attempt < max_retries:
                    await asyncio.sleep(0.5 * (attempt + 1))
                    continue
                break

        if isinstance(last_exc, UpstreamStreamError):
            raise last_exc
        raise UpstreamStreamError(
            f"Upstream Anthropic request failed: {type(last_exc).__name__ if last_exc else 'UnknownError'}: {last_exc}",
            reason_code="timeout" if isinstance(last_exc, httpx.TimeoutException) else "network_error",
        )

    async def stream_anthropic_native(
        self,
        payload: dict[str, Any],
        *,
        anthropic_version: str | None = None,
    ) -> AsyncIterator[tuple[str, dict[str, Any]]]:
        """Stream native Anthropic Messages SSE events `(event_name, parsed_json)` verbatim."""
        client = self._get_client()
        endpoint, headers = self._anthropic_base_and_headers(anthropic_version)
        body = dict(payload)
        body["stream"] = True
        max_retries = 2
        last_exc: Exception | None = None
        for attempt in range(max_retries + 1):
            emitted_any = False
            try:
                async with client.stream("POST", endpoint, json=body, headers=headers) as resp:
                    if resp.status_code in _RETRYABLE_STATUS_CODES and attempt < max_retries:
                        await resp.aread()
                        await asyncio.sleep(_parse_retry_after(resp, attempt))
                        continue
                    if resp.status_code != 200:
                        err = (await resp.aread()).decode("utf-8", errors="replace")
                        raise UpstreamStreamError(
                            f"Upstream Anthropic HTTP {resp.status_code}: {err[:300]}",
                            reason_code=f"http_{resp.status_code}",
                            status_code=resp.status_code,
                            response_body=err[:1000],
                        )
                    cur_event = ""
                    async for line in resp.aiter_lines():
                        if line.startswith("event:"):
                            cur_event = line[6:].strip()
                        elif line.startswith("data:"):
                            data_str = line[5:].strip()
                            if not data_str or data_str == "[DONE]":
                                continue
                            try:
                                obj = json.loads(data_str)
                            except json.JSONDecodeError:
                                continue
                            ev_name = cur_event or str(obj.get("type") or "message")
                            emitted_any = True
                            yield ev_name, obj
                return
            except UpstreamStreamError as uerr:
                last_exc = uerr
                if uerr.status_code in _RETRYABLE_STATUS_CODES and not emitted_any and attempt < max_retries:
                    await asyncio.sleep(0.5 * (attempt + 1))
                    continue
                break
            except Exception as exc:
                last_exc = exc
                if not emitted_any and attempt < max_retries:
                    await asyncio.sleep(0.5 * (attempt + 1))
                    continue
                break

        if isinstance(last_exc, UpstreamStreamError):
            raise last_exc
        raise UpstreamStreamError(
            f"Upstream Anthropic stream failed: {type(last_exc).__name__ if last_exc else 'UnknownError'}: {last_exc}",
            reason_code="timeout" if isinstance(last_exc, httpx.TimeoutException) else "network_error",
        )

    async def _mock_arithmetic_sse(self, messages: list[dict[str, Any]]) -> AsyncIterator[str]:
        """High-fidelity offline arithmetic & boundary-chunking SSE generator."""
        user_text = ""
        for m in reversed(messages):
            if m.get("role") in {"user", "tool"}:
                candidate = _msg_content_to_text(m.get("content", ""))
                if candidate.strip():
                    user_text = candidate
                    break
        if not user_text:
            for m in reversed(messages):
                candidate = _msg_content_to_text(m.get("content", ""))
                if candidate.strip():
                    user_text = candidate
                    break

        # Extract any scaled financial numbers present in the cloaked prompt
        nums: list[tuple[float, str, str]] = []
        for m in FINANCE_NUM_RE.finditer(user_text):
            val = float(f"{m.group('sign') or ''}{m.group('num').replace(',', '')}")
            nums.append((val, m.group("unit"), m.group(0)))

        # Detect ANY randomized commercial pseudonym (dynamic CSPRNG + legacy vault pools)
        pseudonym_hits = _find_pseudonyms_in_text(user_text)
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
            has_sum = any(s == "[[FIN_SUM]]" for s in sym_slots)
            diff_slot = next((s for s in sym_slots if s.startswith("[[FIN_DIFF") and "WAN" not in s), "[[FIN_DIFF]]")
            wan_slot = next((s for s in sym_slots if "FIN_DIFF_WAN" in s), "")
            inc_slot = next((s for s in sym_slots if "FIN_INC10" in s), "[[FIN_INC10]]")
            qtr_slot = next((s for s in sym_slots if "FIN_QTR" in s), "[[FIN_QTR]]")
            proj_slot = next((s for s in sym_slots if "FIN_PROJ10" in s), "[[FIN_PROJ10]]")
            in_slots = [s for s in sym_slots if re.fullmatch(r"\[\[FIN_\d+\]\]", s)]

            if has_sum and len(in_slots) >= 2 and not margin_txt:
                reply = (
                    f"针对 **{entity_label}** 的分项规模汇总与管理层汇报要点如下（当前盘面定位：**{tier_hint}**）：\n\n"
                    f"1. **分项对比与合计**：两项指标分别为 **{in_slots[0]}** 与 **{in_slots[1]}**；"
                    f"合计规模为 **[[FIN_SUM]]**，两项差值为 **{diff_slot}**。\n"
                    f"2. **同量级定性评价**：{commentary}\n"
                    f"3. **增量推演与汇报建议**：若后续单期规模再提升 10%，预计可带来增量贡献 **{inc_slot}**；"
                    f"建议结合区域结构与客户集中度统筹资源配置。"
                )
            elif has_diff and len(in_slots) >= 2:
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
                hi, lo = (a_val, b_val) if a_val >= b_val else (b_val, a_val)
                diff = hi - lo
                margin_pct = (diff / hi * 100.0) if hi > 0 else 0.0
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
