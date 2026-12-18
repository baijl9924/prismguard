"""Async live OpenAI-compatible & native Anthropic upstream HTTP/SSE client (V4.0 Hardened)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import re
from typing import Any, AsyncIterator, NoReturn

import httpx

from app.config import APP_VERSION, Settings
from app.proxy.upstream.mock_simulator import _MockUpstreamMixin
from app.proxy.upstream.protocol import (
    _RETRYABLE_STATUS_CODES,
    UpstreamCompletion,
    UpstreamStreamError,
    UpstreamStreamEvent,
    _captured_completion,
    _events_from_nonstream_json,
    _extract_forwardable_params,
    _in_complete_chat,
    _in_stream_deltas,
    _is_opencode_url,
    _merge_tool_call_delta,
    _parse_retry_after,
    is_native_anthropic_url,
)


_HEADER_SAFE_SLUG_RE = re.compile(r"[^A-Za-z0-9_.:-]")
_SCRUB_SECRET_OR_URL_RE = re.compile(
    r"(?:https?://[^\s\"'<>]+|"
    r"Bearer\s+[A-Za-z0-9._\-]{8,}|"
    r"sk-(?:proj-|live-|svcacct-|admin-|or-v1-)?[A-Za-z0-9_\-]{12,}|"
    r"AKIA[0-9A-Z]{16})",
    re.IGNORECASE,
)


def _sanitize_header_slug(raw: str, max_len: int = 48) -> str:
    cleaned = _HEADER_SAFE_SLUG_RE.sub("_", (raw or "").strip())
    cleaned = cleaned[:max_len].strip("_")
    return cleaned or "default"


def _sanitize_header_value(raw: str | None) -> str:
    if not raw:
        return ""
    return re.sub(r"[\r\n\x00]+", "", str(raw)).strip()[:256]


def _is_retryable_transport_exc(exc: Exception) -> bool:
    """NEVER retry ReadTimeout or JSONDecodeError (prevents 3x billing and 360s stalls)."""
    if isinstance(exc, (httpx.ReadTimeout, json.JSONDecodeError)):
        return False
    return isinstance(
        exc,
        (
            httpx.ConnectError,
            httpx.ConnectTimeout,
            httpx.PoolTimeout,
            httpx.WriteTimeout,
            httpx.WriteError,
            httpx.RemoteProtocolError,
            OSError,
        ),
    )


def _format_safe_upstream_http_error(prefix: str, status_code: int, raw_body: str) -> str:
    """Build a sanitized error message that NEVER leaks upstream URLs, keys, or 300-char prompt echoes."""
    err_type = ""
    err_code = ""
    short_msg = ""
    try:
        parsed = json.loads(raw_body)
        if isinstance(parsed, dict):
            err_obj = parsed.get("error")
            if isinstance(err_obj, dict):
                err_type = str(err_obj.get("type") or "").strip()[:64]
                err_code = str(err_obj.get("code") or "").strip()[:64]
                raw_m = str(err_obj.get("message") or "").strip()
                if raw_m:
                    short_msg = _SCRUB_SECRET_OR_URL_RE.sub("[REDACTED]", raw_m)[:120]
    except Exception:
        pass

    parts = [f"{prefix} HTTP {status_code}"]
    meta = [x for x in (err_type, err_code) if x]
    if meta:
        parts.append(f"({'/'.join(meta)})")
    if short_msg:
        parts.append(f": {short_msg}")
    return " ".join(parts)


def _format_safe_upstream_exc(prefix: str, exc: Exception | None) -> str:
    """Sanitize network/timeout exception messages so upstream internal URLs/keys are never echoed downstream."""
    exc_name = type(exc).__name__ if exc is not None else "UnknownError"
    return f"{prefix}: {exc_name}"


def _raise_upstream_failure(prefix: str, last_exc: Exception | None) -> NoReturn:
    if isinstance(last_exc, UpstreamStreamError):
        raise last_exc
    raise UpstreamStreamError(
        _format_safe_upstream_exc(prefix, last_exc),
        reason_code="timeout" if isinstance(last_exc, httpx.TimeoutException) else "network_error",
    )


def _append_opencode_retry_nudge(
    messages: list[dict[str, Any]],
    *,
    is_opencode: bool,
    attempt: int,
) -> list[dict[str, Any]]:
    attempt_messages = list(messages)
    if attempt > 0 and is_opencode:
        attempt_messages.append(
            {
                "role": "system",
                "content": "请简明扼要地直接输出最终中文正文结论，严禁只停留在思考过程而不输出正文；若原文含 [[FIN_*]] 占位符请原样保留。",
            }
        )
    return attempt_messages


def _events_from_sse_chunk_obj(obj: dict[str, Any]) -> tuple[list[UpstreamStreamEvent], bool, int]:
    """Parse one OpenAI chat.completion.chunk JSON payload into typed events + emitted/reasoning flags."""
    events: list[UpstreamStreamEvent] = []
    emitted = False
    reasoning_delta = 0

    if isinstance(obj.get("usage"), dict):
        events.append(UpstreamStreamEvent(type="usage", usage=obj["usage"]))

    choices = obj.get("choices") or []
    if not choices:
        return events, emitted, reasoning_delta

    choice0 = choices[0] or {}
    delta_obj: dict[str, Any] = choice0.get("delta") or {}
    rc = delta_obj.get("reasoning_content")
    if rc:
        rc_str = str(rc)
        reasoning_delta += len(rc_str)
        emitted = True
        events.append(UpstreamStreamEvent(type="reasoning_delta", text=rc_str))

    content = delta_obj.get("content")
    if content:
        emitted = True
        events.append(UpstreamStreamEvent(type="content_delta", text=str(content)))

    tc_deltas = delta_obj.get("tool_calls")
    if isinstance(tc_deltas, list) and tc_deltas:
        emitted = True
        for tc in tc_deltas:
            if isinstance(tc, dict):
                events.append(UpstreamStreamEvent(type="tool_call_delta", tool_call=tc))

    fr = choice0.get("finish_reason")
    if fr:
        events.append(UpstreamStreamEvent(type="finish_reason", finish_reason=str(fr)))

    return events, emitted, reasoning_delta


async def _iter_openai_stream_response(
    resp: httpx.Response,
) -> AsyncIterator[tuple[UpstreamStreamEvent, bool, int]]:
    ctype = resp.headers.get("content-type", "").lower()
    if "application/json" in ctype and "text/event-stream" not in ctype:
        raw_body = await resp.aread()
        obj = json.loads(raw_body.decode("utf-8", errors="replace"))
        for ev in _events_from_nonstream_json(obj):
            emitted = ev.type in {"content_delta", "reasoning_delta", "tool_call_delta"}
            yield ev, emitted, 0
        return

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
        events, emitted, rc_len = _events_from_sse_chunk_obj(obj)
        for idx, ev in enumerate(events):
            yield ev, emitted, (rc_len if idx == 0 else 0)


def _parse_completion_from_sse_text(raw_text: str) -> UpstreamCompletion:
    chunks_sse: list[str] = []
    reasoning_sse: list[str] = []
    tc_acc_sse: dict[int, dict[str, Any]] = {}
    usage_sse: dict[str, Any] | None = None
    fr_sse = "stop"
    reasoning_chars = 0

    for line in raw_text.splitlines():
        if not line.startswith("data:"):
            continue
        data_str = line[5:].strip()
        if data_str == "[DONE]":
            break
        try:
            obj = json.loads(data_str)
        except json.JSONDecodeError:
            continue
        events, _emitted, rc_len = _events_from_sse_chunk_obj(obj)
        reasoning_chars += rc_len
        for ev in events:
            if ev.type == "usage" and ev.usage is not None:
                usage_sse = ev.usage
            elif ev.type == "reasoning_delta":
                reasoning_sse.append(ev.text)
            elif ev.type == "content_delta":
                chunks_sse.append(ev.text)
            elif ev.type == "tool_call_delta" and ev.tool_call is not None:
                _merge_tool_call_delta(tc_acc_sse, ev.tool_call)
            elif ev.type == "finish_reason" and ev.finish_reason:
                fr_sse = ev.finish_reason

    content_out = "".join(chunks_sse)
    tcs_out = [tc_acc_sse[i] for i in sorted(tc_acc_sse)]
    if not content_out and not tcs_out:
        raise UpstreamStreamError(
            f"Upstream HTTP 200 returned empty content stream (reasoning_chars={reasoning_chars})",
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


def _parse_completion_from_json_obj(obj: dict[str, Any]) -> UpstreamCompletion:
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
            f"Upstream HTTP 200 returned empty completion (reasoning_chars={reasoning_chars})",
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


class UpstreamProxy(_MockUpstreamMixin):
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

    def effective_mode(self, override: str | None = None, *, for_anthropic: bool = False) -> str:
        """Resolve effective live/mock mode checking ONLY the relevant provider API key."""
        mode = override or self._settings.policy.upstream_mode
        if mode == "live":
            if for_anthropic:
                if not (
                    getattr(self._settings, "upstream_anthropic_api_key", "")
                    or self._settings.upstream_api_key
                ):
                    return "mock"
            else:
                if not self._settings.upstream_api_key:
                    return "mock"
        return mode

    def is_native_anthropic_configured(self) -> bool:
        anth_url = (getattr(self._settings, "upstream_anthropic_base_url", "") or "").strip()
        anth_key = (getattr(self._settings, "upstream_anthropic_api_key", "") or "").strip()
        if anth_url or anth_key:
            return True
        return is_native_anthropic_url(self._settings.policy.upstream_base_url)

    def _anthropic_base_and_headers(
        self,
        incoming_version: str | None = None,
        incoming_beta: str | None = None,
    ) -> tuple[str, dict[str, str]]:
        anth_url = (getattr(self._settings, "upstream_anthropic_base_url", "") or "").strip()
        if anth_url:
            base = anth_url.rstrip("/")
        elif is_native_anthropic_url(self._settings.policy.upstream_base_url):
            base = self._settings.policy.upstream_base_url.rstrip("/")
        else:
            base = "https://api.anthropic.com"
        if base.endswith("/v1/messages"):
            endpoint = base
        elif base.endswith("/v1"):
            endpoint = f"{base}/messages"
        else:
            endpoint = f"{base}/v1/messages"
        api_key = getattr(self._settings, "upstream_anthropic_api_key", "") or self._settings.upstream_api_key
        safe_ver = _sanitize_header_value(incoming_version) or "2023-06-01"
        headers: dict[str, str] = {
            "x-api-key": api_key,
            "anthropic-version": safe_ver,
            "Content-Type": "application/json",
            "User-Agent": f"PrismGuard-Gateway/{APP_VERSION}",
        }
        safe_beta = _sanitize_header_value(incoming_beta)
        if safe_beta:
            headers["anthropic-beta"] = safe_beta
        return endpoint, headers

    def build_headers(self, base_url: str, session_id: str) -> dict[str, str]:
        """Build sanitized upstream HTTP headers (public Interface for protocol routes)."""
        return self._build_headers(base_url, session_id)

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
            safe_v = _sanitize_header_value(hv)
            if safe_v:
                headers[hk] = safe_v
        if is_opencode:
            headers["x-opencode-session"] = f"ses_pg_{_sanitize_header_slug(session_id, 24)}"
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

    async def _stream_via_monkeypatched_deltas(
        self,
        messages: list[dict[str, Any]],
        *,
        model: str | None,
        session_id: str,
        upstream_mode_override: str | None,
        temperature: float | None,
        max_tokens: int | None,
        allow_fallback_mock: bool,
        extra_params: dict[str, Any] | None,
        extra_kwargs: dict[str, Any],
    ) -> AsyncIterator[UpstreamStreamEvent]:
        async for delta in self.stream_chat_deltas(
            messages,
            model=model,
            session_id=session_id,
            upstream_mode_override=upstream_mode_override,
            temperature=temperature,
            max_tokens=max_tokens,
            allow_fallback_mock=allow_fallback_mock,
            extra_params=extra_params,
            **extra_kwargs,
        ):
            yield UpstreamStreamEvent(type="content_delta", text=delta)
        yield UpstreamStreamEvent(type="finish_reason", finish_reason="stop")

    async def _stream_mock_events(
        self,
        messages: list[dict[str, Any]],
        *,
        fallback_label: str | None = None,
    ) -> AsyncIterator[UpstreamStreamEvent]:
        if fallback_label is not None:
            yield UpstreamStreamEvent(
                type="content_delta",
                text=f"\n[上游连接异常({fallback_label})，已安全降级至本地算术模拟流]\n",
            )
        async for delta in self._mock_arithmetic_sse(messages):
            yield UpstreamStreamEvent(type="content_delta", text=delta)
        yield UpstreamStreamEvent(type="finish_reason", finish_reason="stop")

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
            async for ev in self._stream_via_monkeypatched_deltas(
                messages,
                model=model,
                session_id=session_id,
                upstream_mode_override=upstream_mode_override,
                temperature=temperature,
                max_tokens=max_tokens,
                allow_fallback_mock=allow_fallback_mock,
                extra_params=extra_params,
                extra_kwargs=kwargs,
            ):
                yield ev
            return

        if self.effective_mode(upstream_mode_override) == "mock":
            async for ev in self._stream_mock_events(messages):
                yield ev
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
            attempt_messages = _append_opencode_retry_nudge(messages, is_opencode=is_opencode, attempt=attempt)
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
                            _format_safe_upstream_http_error("Upstream", resp.status_code, err),
                            reason_code=f"http_{resp.status_code}",
                            status_code=resp.status_code,
                        )
                    async for ev, did_emit, rc_len in _iter_openai_stream_response(resp):
                        if did_emit:
                            emitted_any = True
                        reasoning_chars += rc_len
                        yield ev

                if not emitted_any:
                    raise UpstreamStreamError(
                        f"Upstream HTTP 200 returned empty content stream (reasoning_chars={reasoning_chars})",
                        reason_code="empty_stream",
                        reasoning_chars=reasoning_chars,
                    )
                return
            except UpstreamStreamError as uerr:
                last_exc = uerr
                is_retryable_err = (uerr.status_code in _RETRYABLE_STATUS_CODES) or (uerr.reason_code == "empty_stream")
                if is_retryable_err and not emitted_any and attempt < max_retries:
                    await asyncio.sleep(0.5 * (attempt + 1))
                    continue
                break
            except Exception as exc:
                last_exc = exc
                if _is_retryable_transport_exc(exc) and not emitted_any and attempt < max_retries:
                    await asyncio.sleep(0.5 * (attempt + 1))
                    continue
                break

        if allow_fallback_mock:
            label = type(last_exc).__name__ if last_exc else "Error"
            async for ev in self._stream_mock_events(messages, fallback_label=label):
                yield ev
            return

        _raise_upstream_failure("Upstream live stream failed", last_exc)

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

    async def _complete_via_monkeypatched_chat(
        self,
        messages: list[dict[str, Any]],
        *,
        model: str | None,
        session_id: str,
        upstream_mode_override: str | None,
        temperature: float | None,
        max_tokens: int | None,
        allow_fallback_mock: bool,
        extra_params: dict[str, Any] | None,
        extra_kwargs: dict[str, Any],
    ) -> UpstreamCompletion:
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
            call_kwargs.update(extra_kwargs)
            raw_str = await self.complete_chat(messages, **call_kwargs)
        finally:
            _captured_completion.reset(tok)
        if holder:
            comp = holder[0]
            if raw_str == comp.content or comp.tool_calls:
                return comp
        return UpstreamCompletion(content=str(raw_str), finish_reason="stop")

    async def _complete_mock_structured(
        self,
        messages: list[dict[str, Any]],
        *,
        model: str | None,
        session_id: str,
        temperature: float | None,
        max_tokens: int | None,
        allow_fallback_mock: bool,
        extra_params: dict[str, Any] | None,
        extra_kwargs: dict[str, Any],
    ) -> UpstreamCompletion:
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
            **extra_kwargs,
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
        if "complete_chat" in self.__dict__ and not _in_complete_chat.get():
            return await self._complete_via_monkeypatched_chat(
                messages,
                model=model,
                session_id=session_id,
                upstream_mode_override=upstream_mode_override,
                temperature=temperature,
                max_tokens=max_tokens,
                allow_fallback_mock=allow_fallback_mock,
                extra_params=extra_params,
                extra_kwargs=kwargs,
            )

        if self.effective_mode(upstream_mode_override) == "mock":
            return await self._complete_mock_structured(
                messages,
                model=model,
                session_id=session_id,
                temperature=temperature,
                max_tokens=max_tokens,
                allow_fallback_mock=allow_fallback_mock,
                extra_params=extra_params,
                extra_kwargs=kwargs,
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
            attempt_messages = _append_opencode_retry_nudge(messages, is_opencode=is_opencode, attempt=attempt)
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
                    raise UpstreamStreamError(
                        _format_safe_upstream_http_error("Upstream", resp.status_code, resp.text),
                        reason_code=f"http_{resp.status_code}",
                        status_code=resp.status_code,
                    )
                if "text/event-stream" in resp.headers.get("content-type", "").lower():
                    return _parse_completion_from_sse_text(resp.text)
                return _parse_completion_from_json_obj(resp.json())
            except UpstreamStreamError as uerr:
                last_exc = uerr
                is_retryable_err = (uerr.status_code in _RETRYABLE_STATUS_CODES) or (uerr.reason_code == "empty_stream")
                if is_retryable_err and attempt < max_retries:
                    await asyncio.sleep(0.5 * (attempt + 1))
                    continue
                break
            except Exception as exc:
                last_exc = exc
                if _is_retryable_transport_exc(exc) and attempt < max_retries:
                    await asyncio.sleep(0.5 * (attempt + 1))
                    continue
                break

        if allow_fallback_mock:
            fallback_chunks = [
                f"\n[上游连接异常({type(last_exc).__name__ if last_exc else 'Error'})，已安全降级至本地算术模拟流]\n"
            ]
            async for delta in self._mock_arithmetic_sse(messages):
                fallback_chunks.append(delta)
            return UpstreamCompletion(content="".join(fallback_chunks), finish_reason="stop")

        _raise_upstream_failure("Upstream live completion failed", last_exc)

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
                        _format_safe_upstream_http_error("Upstream Embeddings", resp.status_code, err),
                        reason_code=f"http_{resp.status_code}",
                        status_code=resp.status_code,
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
                if _is_retryable_transport_exc(exc) and attempt < max_retries:
                    await asyncio.sleep(0.5 * (attempt + 1))
                    continue
                break

        if isinstance(last_exc, UpstreamStreamError):
            raise last_exc
        raise UpstreamStreamError(
            _format_safe_upstream_exc("Upstream embeddings failed", last_exc),
            reason_code="timeout" if isinstance(last_exc, httpx.TimeoutException) else "network_error",
        )

    async def complete_anthropic_native(
        self,
        payload: dict[str, Any],
        *,
        anthropic_version: str | None = None,
        anthropic_beta: str | None = None,
    ) -> dict[str, Any]:
        """Forward native Anthropic Messages payload verbatim (preserving thinking, cache_control, document, is_error)."""
        client = self._get_client()
        endpoint, headers = self._anthropic_base_and_headers(anthropic_version, anthropic_beta)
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
                        _format_safe_upstream_http_error("Upstream Anthropic", resp.status_code, err),
                        reason_code=f"http_{resp.status_code}",
                        status_code=resp.status_code,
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
                if _is_retryable_transport_exc(exc) and attempt < max_retries:
                    await asyncio.sleep(0.5 * (attempt + 1))
                    continue
                break

        if isinstance(last_exc, UpstreamStreamError):
            raise last_exc
        raise UpstreamStreamError(
            _format_safe_upstream_exc("Upstream Anthropic request failed", last_exc),
            reason_code="timeout" if isinstance(last_exc, httpx.TimeoutException) else "network_error",
        )

    async def stream_anthropic_native(
        self,
        payload: dict[str, Any],
        *,
        anthropic_version: str | None = None,
        anthropic_beta: str | None = None,
    ) -> AsyncIterator[tuple[str, dict[str, Any]]]:
        """Stream native Anthropic Messages SSE events `(event_name, parsed_json)` verbatim."""
        client = self._get_client()
        endpoint, headers = self._anthropic_base_and_headers(anthropic_version, anthropic_beta)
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
                            _format_safe_upstream_http_error("Upstream Anthropic", resp.status_code, err),
                            reason_code=f"http_{resp.status_code}",
                            status_code=resp.status_code,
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
                if _is_retryable_transport_exc(exc) and not emitted_any and attempt < max_retries:
                    await asyncio.sleep(0.5 * (attempt + 1))
                    continue
                break

        if isinstance(last_exc, UpstreamStreamError):
            raise last_exc
        raise UpstreamStreamError(
            _format_safe_upstream_exc("Upstream Anthropic stream failed", last_exc),
            reason_code="timeout" if isinstance(last_exc, httpx.TimeoutException) else "network_error",
        )
