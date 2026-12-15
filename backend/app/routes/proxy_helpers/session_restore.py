"""Audit/shadow helpers, multi-tenant vault binding, ASCII tool-name aliases, and streaming tool-call restoration."""

from __future__ import annotations

import hashlib
import hmac
import inspect
import json
import re
import uuid
from typing import TYPE_CHECKING, Any

from fastapi import Request

from app.cloak import sse_restorer as _sse_restorer_mod
from app.cloak.sse_restorer import StreamRestorer
from app.cloak.vault import SessionVault
from app.config import settings
from app.proxy.upstream import FORWARDABLE_OPENAI_PARAMS
from app.routes.proxy_helpers.media_guard import _content_to_plain_text
from app.routes.security import extract_client_api_key, get_client_ip, is_loopback_client
from app.schemas import InspectResult, PolicyMode, RestoreTrace

if TYPE_CHECKING:
    from app.main import GatewayRuntime


VIRTUAL_MODEL_ALIASES = {"prismguard-auto", "gpt-4o", "deepseek-chat", "claude-sonnet-4-5"}
VALID_NUMERIC_PROFILES = {"auto_intent", "wide_anonymous", "same_magnitude", "tier_symbolic"}

_SHARED_PLACEHOLDER_KEYS: frozenset[str] = frozenset(
    {"", "prismguard-local", "dummy", "test", "none", "null", "sk-local", "local"}
)

_HEADER_SAFE_SESSION_RE = re.compile(r"[^A-Za-z0-9_.:-]")
_TOOL_NAME_ASCII_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

_AUDIT_SUPPORTS_SHADOW_CACHE: dict[int, bool] = {}


class _FailClosedZeroMappingError(Exception):
    def __init__(self, risk_category: str) -> None:
        super().__init__(risk_category)
        self.risk_category = risk_category


def sanitize_session_id_header(session_id: str) -> str:
    """Return an ASCII-only header-safe slug for X-PrismGuard-Session / x-opencode-session."""
    raw = (session_id or "").strip()
    if not raw:
        return "s_anon"
    cleaned = _HEADER_SAFE_SESSION_RE.sub("_", raw)
    cleaned = cleaned[:128].strip("_")
    return cleaned or "s_anon"


def get_or_create_ascii_tool_alias(vault: SessionVault, orig_name: str) -> str:
    """Allocate a deterministic OpenAI/Anthropic-compliant ASCII tool name alias (`^[a-zA-Z0-9_-]+$`)."""
    with vault._lock:
        vault.touch()
        existing = vault.entity_to_alias.get(orig_name)
        if existing and _TOOL_NAME_ASCII_RE.fullmatch(existing):
            return existing
        idx = 1
        while True:
            cand = f"pg_fn_{idx}"
            if cand != orig_name and cand not in vault.alias_to_entity:
                vault.entity_to_alias[orig_name] = cand
                vault.alias_to_entity[cand] = orig_name
                return cand
            idx += 1


def restore_tool_name(tool_name: str, vault: SessionVault | None) -> tuple[str, int]:
    """Restore an ASCII tool alias (`pg_fn_*`) back to its original tool name."""
    if not tool_name or vault is None:
        return tool_name, 0
    orig = vault.alias_to_entity.get(tool_name)
    if orig and orig != tool_name:
        return orig, 1
    return tool_name, 0


def audit_record_safe(audit_store: Any, **kwargs: Any) -> Any:
    """Call `audit_store.record(...)` passing `shadow_would_action` only when supported by the store."""
    shadow_val = kwargs.pop("shadow_would_action", None)
    key = id(type(audit_store))
    supports_shadow = _AUDIT_SUPPORTS_SHADOW_CACHE.get(key)
    if supports_shadow is None:
        try:
            sig = inspect.signature(audit_store.record)
            supports_shadow = (
                "shadow_would_action" in sig.parameters
                or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
            )
        except Exception:
            supports_shadow = False
        _AUDIT_SUPPORTS_SHADOW_CACHE[key] = supports_shadow
    if supports_shadow and shadow_val is not None:
        kwargs["shadow_would_action"] = shadow_val
    return audit_store.record(**kwargs)


def apply_shadow_mode(inspect_res: InspectResult, eff_mode: PolicyMode) -> tuple[InspectResult, str]:
    """Ensure Shadow Mode observes `would_action` while passing traffic through without blocking or cloaking."""
    if eff_mode != "shadow":
        return inspect_res, ""
    if getattr(inspect_res, "shadow_mode", False):
        would = str(getattr(inspect_res, "shadow_would_action", None) or inspect_res.action)
        if inspect_res.action != "PASS":
            inspect_res = inspect_res.model_copy(update={"action": "PASS", "mode": "shadow"})
        return inspect_res, would
    would = inspect_res.action
    updated = inspect_res.model_copy(
        update={
            "action": "PASS",
            "mode": "shadow",
            "shadow_mode": True,
            "shadow_would_action": would,
        }
    )
    return updated, would


def resolve_upstream_model(requested_model: str | None, default_model: str) -> str:
    """Map virtual alias models advertised by /v1/models to configured upstream; respect real model names."""
    if not requested_model or requested_model in VIRTUAL_MODEL_ALIASES:
        return default_model
    return requested_model


def extract_openai_extra_params(body: dict[str, Any]) -> dict[str, Any]:
    """Extract standard forwardable OpenAI parameters present in the request body."""
    return {
        k: body[k]
        for k in FORWARDABLE_OPENAI_PARAMS
        if k in body and body[k] is not None
    }


def _safe_float(val: Any, default: float) -> float:
    if val is None:
        return default
    try:
        return float(val)
    except (TypeError, ValueError):
        return default


def _safe_int(val: Any, default: int) -> int:
    if val is None:
        return default
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _sse_event(event_name: str, data: Any) -> str:
    return f"event: {event_name}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"


def resolve_tenant_id(request: Request | None) -> tuple[str, bool]:
    """Derive a tenant identifier from a non-placeholder client API key.

    Returns `(tenant_id, is_shared_placeholder)`.
    """
    raw_key = extract_client_api_key(request)
    if raw_key.lower() in _SHARED_PLACEHOLDER_KEYS:
        return "", True
    digest = hmac.new(
        settings.session_hmac_secret,
        f"tenant:{raw_key}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:16]
    return f"t_{digest}", False


def namespace_session_id(request: Request | None, raw_session_id: str) -> str:
    """Bind an explicit session_id to its tenant namespace (preserving single-machine loopback compatibility)."""
    sid = sanitize_session_id_header(raw_session_id) if raw_session_id else ""
    if not sid:
        return sid
    tenant_id, _ = resolve_tenant_id(request)
    if tenant_id:
        if sid.startswith(f"{tenant_id}:"):
            return sid
        return f"{tenant_id}:{sid}"
    if request is not None and not is_loopback_client(request):
        client_ip = get_client_ip(request)
        ip_tag = hmac.new(
            settings.session_hmac_secret,
            f"ip:{client_ip}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:12]
        prefix = f"ip_{ip_tag}:"
        if sid.startswith(prefix):
            return sid
        return f"{prefix}{sid}"
    return sid


def acquire_vault_checked(
    vault_manager: Any,
    session_id: str,
    *,
    channel: str,
    supplied_restore_token: str | None = None,
    force_new_factor: bool = False,
    allow_same_channel_reuse: bool = False,
) -> tuple[SessionVault, bool]:
    """Acquire a SessionVault while preventing cross-channel hijack and `restore_token` theft.

    Returns `(vault, is_new)`:
    - Newly created vault -> `is_new=True` (caller may return `restore_token` ONCE when applicable).
    - Existing session_id on a DIFFERENT channel -> ALWAYS raises `ValueError` (403).
    - Existing session_id on the SAME channel -> requires matching `supplied_restore_token`
      (unless `allow_same_channel_reuse=True` and no wrong token was provided for authenticated console turns),
      and returns `is_new=False` so `restore_token` is never re-emitted.
    """
    existing = vault_manager.get(session_id)
    if existing is not None:
        if existing.channel != channel:
            raise ValueError(
                f"Session '{session_id}' belongs to isolated channel '{existing.channel}', cannot reuse from '{channel}'"
            )
        if supplied_restore_token is not None:
            if not hmac.compare_digest(existing.restore_token, supplied_restore_token):
                raise PermissionError(
                    "Session already exists: matching restore_token (header X-PrismGuard-Restore-Token or body) is required"
                )
            return existing, False
        if allow_same_channel_reuse:
            return existing, False
        raise PermissionError(
            "Session already exists: matching restore_token (header X-PrismGuard-Restore-Token or body) is required"
        )

    get_with_status = getattr(vault_manager, "get_or_create_with_status", None)
    if callable(get_with_status):
        vault, is_new = get_with_status(session_id, force_new_factor, channel)
        if not is_new:
            if vault.channel != channel:
                raise ValueError(
                    f"Session '{session_id}' belongs to isolated channel '{vault.channel}', cannot reuse from '{channel}'"
                )
            if supplied_restore_token is not None:
                if not hmac.compare_digest(vault.restore_token, supplied_restore_token):
                    raise PermissionError(
                        "Session already exists: matching restore_token (header X-PrismGuard-Restore-Token or body) is required"
                    )
            elif not allow_same_channel_reuse:
                raise PermissionError(
                    "Session already exists: matching restore_token (header X-PrismGuard-Restore-Token or body) is required"
                )
        return vault, bool(is_new)

    vault = vault_manager.get_or_create(session_id, force_new_factor, channel)
    return vault, True


def _derive_conversation_session_id(
    request: Request,
    messages: list[dict[str, Any]],
    *,
    fallback_prefix: str = "s",
) -> str:
    """Resolve session_id from tenant-scoped explicit header or 96-bit HMAC-SHA256 conversation fingerprint.

    V4.0 Fix: Ignores volatile timestamps/cwd paths in the `system` prompt when deriving multi-turn
    fingerprints (prefers explicit `X-PrismGuard-Session-Id` or HMAC of tenant/client scope + first
    stable user turn), so coding agents with dynamic system prompts preserve the exact same scale
    factor `k` and entity pseudonyms across turns!
    """
    explicit = (
        request.headers.get("x-prismguard-session")
        or request.headers.get("x-prismguard-session-id")
        or ""
    ).strip()
    if explicit:
        return namespace_session_id(request, explicit)

    first_user_turn = ""
    for m in messages:
        if not isinstance(m, dict):
            continue
        role = str(m.get("role") or "").lower()
        if role == "user" and not first_user_turn:
            txt = _content_to_plain_text(m.get("content", "")).strip()
            if txt:
                first_user_turn = txt
                break

    if not first_user_turn:
        return f"{fallback_prefix}_{uuid.uuid4().hex[:12]}"

    tenant_id, is_placeholder = resolve_tenant_id(request)
    if not is_placeholder and tenant_id:
        scope = f"tenant:{tenant_id}"
    else:
        client_ip = get_client_ip(request)
        ua = request.headers.get("user-agent", "").strip()[:128]
        origin = request.headers.get("origin", "").strip()[:128]
        x_client = request.headers.get("x-client-id", "").strip()[:64]
        scope = f"shared:{client_ip}|{ua}|{origin}|{x_client}"

    fp_material = f"{scope}|turn1:{first_user_turn}".encode("utf-8")
    digest = hmac.new(settings.session_hmac_secret, fp_material, hashlib.sha256).hexdigest()[:24]
    return f"conv_{digest}"


class ToolCallStreamRestorerAdapter:
    """Normalizes JsonToolCallRestorer (`.feed -> str` / `.feed_with_traces`) and StreamRestorer fallback."""

    def __init__(self, vault: SessionVault) -> None:
        json_cls = getattr(_sse_restorer_mod, "JsonToolCallRestorer", None)
        if json_cls is not None:
            self._inner: Any = json_cls(vault)
            self._is_json_aware = True
        else:
            self._inner = StreamRestorer(vault)
            self._is_json_aware = False
        self._last_count = 0

    def feed(self, chunk: str) -> tuple[str, int]:
        if self._is_json_aware:
            fn_traces = getattr(self._inner, "feed_with_traces", None)
            if callable(fn_traces):
                out, traces = fn_traces(chunk)
                return str(out or ""), len(traces) if traces else 0
            res = self._inner.feed(chunk)
            if isinstance(res, tuple) and len(res) == 2:
                return str(res[0] or ""), len(res[1]) if res[1] else 0
            cur = int(getattr(self._inner, "restore_count", 0) or 0)
            delta = max(0, cur - self._last_count)
            self._last_count = cur
            return str(res or ""), delta
        out, traces = self._inner.feed(chunk)
        return out, len(traces)

    def flush(self) -> tuple[str, int]:
        if self._is_json_aware:
            fn_traces = getattr(self._inner, "flush_with_traces", None)
            if callable(fn_traces):
                out, traces = fn_traces()
                return str(out or ""), len(traces) if traces else 0
            res = self._inner.flush()
            if isinstance(res, tuple) and len(res) == 2:
                return str(res[0] or ""), len(res[1]) if res[1] else 0
            cur = int(getattr(self._inner, "restore_count", 0) or 0)
            delta = max(0, cur - self._last_count)
            self._last_count = cur
            return str(res or ""), delta
        out, traces = self._inner.flush()
        return out, len(traces)


def make_tool_call_restorer(vault: SessionVault) -> ToolCallStreamRestorerAdapter:
    return ToolCallStreamRestorerAdapter(vault)


def restore_text_with_vault(text: str, vault: SessionVault) -> tuple[str, list[RestoreTrace]]:
    """Run StreamRestorer over a complete string and return (restored_text, traces)."""
    if not text:
        return text, []
    restorer = StreamRestorer(vault)
    o1, t1 = restorer.feed(text)
    o2, t2 = restorer.flush()
    return o1 + o2, t1 + t2


def restore_tool_arguments(raw_args: str, vault: SessionVault) -> tuple[str, list[RestoreTrace]]:
    """Restore cloaked entities/numbers inside a tool call JSON arguments string cleanly."""
    if not raw_args:
        return raw_args, []
    traces: list[RestoreTrace] = []

    def _restore_leaf(s: str) -> str:
        out, tr = restore_text_with_vault(s, vault)
        traces.extend(tr)
        return out

    def _walk(obj: Any) -> Any:
        if isinstance(obj, str):
            return _restore_leaf(obj)
        if isinstance(obj, list):
            return [_walk(x) for x in obj]
        if isinstance(obj, dict):
            return {(_restore_leaf(k) if isinstance(k, str) else k): _walk(v) for k, v in obj.items()}
        return obj

    try:
        parsed = json.loads(raw_args)
    except json.JSONDecodeError:
        return restore_text_with_vault(raw_args, vault)

    restored_obj = _walk(parsed)
    return json.dumps(restored_obj, ensure_ascii=False), traces


def restore_tool_calls(
    tool_calls: list[dict[str, Any]],
    vault: SessionVault | None,
) -> tuple[list[dict[str, Any]], int]:
    """Restore cloaked entities/numbers across every tool_calls[].function.{name,arguments}."""
    if not tool_calls:
        return [], 0
    if vault is None:
        return [dict(tc) for tc in tool_calls], 0
    restored_list: list[dict[str, Any]] = []
    total_traces = 0
    for tc in tool_calls:
        if not isinstance(tc, dict):
            continue
        tc2 = dict(tc)
        fn = tc2.get("function")
        if isinstance(fn, dict):
            fn2 = dict(fn)
            if isinstance(fn2.get("name"), str) and fn2["name"]:
                restored_name, name_cnt = restore_tool_name(fn2["name"], vault)
                fn2["name"] = restored_name
                total_traces += name_cnt
            args_str = fn2.get("arguments")
            if isinstance(args_str, str) and args_str:
                restored_args, tr = restore_tool_arguments(args_str, vault)
                fn2["arguments"] = restored_args
                total_traces += len(tr)
            tc2["function"] = fn2
        restored_list.append(tc2)
    return restored_list, total_traces
