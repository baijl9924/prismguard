"""Upstream protocol types, URL validators, Retry-After parser, and tool-call delta helpers."""

from __future__ import annotations

import contextvars
import json
import math
import os
from dataclasses import dataclass, field
from typing import Any, Literal
from urllib.parse import urlparse

import httpx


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
    "user",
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


