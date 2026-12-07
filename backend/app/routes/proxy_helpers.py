"""Shared proxy helpers for recursive inspection/cloaking, auto-session binding, and tool restoration."""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from typing import TYPE_CHECKING, Any

from fastapi import Request

from app.cloak.sse_restorer import StreamRestorer
from app.cloak.vault import SessionVault
from app.engine.l1_scanner import L1ScanOutput
from app.proxy.upstream import FORWARDABLE_OPENAI_PARAMS
from app.schemas import NumericCloakProfile, RestoreTrace

if TYPE_CHECKING:
    from app.main import GatewayRuntime


VIRTUAL_MODEL_ALIASES = {"prismguard-auto", "gpt-4o", "deepseek-chat", "claude-sonnet-4-5"}
VALID_NUMERIC_PROFILES = {"auto_intent", "wide_anonymous", "same_magnitude", "tier_symbolic"}


class _FailClosedZeroMappingError(Exception):
    def __init__(self, risk_category: str) -> None:
        super().__init__(risk_category)
        self.risk_category = risk_category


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


# Gate 3B P0-1 / P1-1: Strict full-string base64 image data-URI validation (NEVER accepts cleartext prefixes!)
_STRICT_DATA_IMAGE_RE = re.compile(
    r"^data:image/[a-zA-Z0-9.+-]{1,32};base64,[A-Za-z0-9+/=\r\n]{64,}$"
)
_STRICT_RAW_BASE64_RE = re.compile(r"^[A-Za-z0-9+/=\r\n]{64,}$")


def _is_binary_image_data(s: str) -> bool:
    """Return True ONLY when the ENTIRE string is a strict base64 data:image/... URI with zero cleartext."""
    return bool(_STRICT_DATA_IMAGE_RE.fullmatch(s.strip()))


def _is_pure_base64_blob(s: str) -> bool:
    """Return True ONLY when the ENTIRE string is a pure raw base64 payload (Anthropic image.source.data)."""
    return bool(_STRICT_RAW_BASE64_RE.fullmatch(s.strip()))


def _is_suspicious_dict_key(k: Any) -> bool:
    """P2-B: Inspect non-ASCII, long, or secret-prefixed JSON keys in tool payloads without overhead on normal keys."""
    if not isinstance(k, str) or not k.strip():
        return False
    if k.isascii() and k.isidentifier() and len(k) <= 16 and not k.startswith(("AKIA", "sk_", "hf_", "ghp_", "gho_")):
        return False
    return True


def _collect_tool_json_strings(obj: Any, out: list[str]) -> None:
    """P0-2: Recursively collect EVERY string leaf inside arbitrary JSON tool payloads (tool_use.input,
    tool_calls.function.arguments). NEVER skips keys like 'name', 'id', 'source', 'role', 'type'
    or dicts containing {'type': 'image'}; skips ONLY strict full-string base64 data:image/... URIs."""
    if isinstance(obj, str):
        if obj.strip() and not _is_binary_image_data(obj):
            out.append(obj)
    elif isinstance(obj, list):
        for item in obj:
            _collect_tool_json_strings(item, out)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if _is_suspicious_dict_key(k) and not _is_binary_image_data(k):
                out.append(k)
            _collect_tool_json_strings(v, out)


def _collect_json_strings(obj: Any, out: list[str]) -> None:
    """Collect text leaves from structured message content blocks (e.g. tool_result.content / system blocks).
    P1-1: NEVER blanket-skip image dicts; skip ONLY verified base64 image leaves so sibling keys & URLs are scanned!"""
    if isinstance(obj, str):
        if obj.strip() and not _is_binary_image_data(obj):
            out.append(obj)
    elif isinstance(obj, list):
        for item in obj:
            _collect_json_strings(item, out)
    elif isinstance(obj, dict):
        ptype = obj.get("type")
        if ptype == "image" and isinstance(obj.get("source"), dict):
            src = obj["source"]
            is_b64_src = src.get("type") == "base64"
            for k, v in obj.items():
                if k in {"type", "role", "tool_call_id", "tool_use_id", "is_error", "media_type"}:
                    continue
                if k == "source" and isinstance(v, dict):
                    for sk, sv in v.items():
                        if sk in {"type", "media_type"}:
                            continue
                        if sk == "data" and is_b64_src and isinstance(sv, str) and _is_pure_base64_blob(sv):
                            continue
                        _collect_json_strings(sv, out)
                else:
                    _collect_json_strings(v, out)
            return
        for k, v in obj.items():
            # Only skip true protocol framing metadata keys, NEVER user data keys like name/id/source!
            if k in {"type", "role", "tool_call_id", "tool_use_id", "is_error", "media_type"}:
                continue
            _collect_json_strings(v, out)


def _extract_message_inspect_segments(msg: dict[str, Any]) -> list[str]:
    """Extract ALL inspectable text segments from a single OpenAI or Anthropic message in deterministic order.
    P1-2 invariant: EVERY append applies the exact same non-empty + non-binary-image predicate as _cloak_next_seg!"""
    segs: list[str] = []

    def _push_text(s: str) -> None:
        if s and s.strip() and not _is_binary_image_data(s):
            segs.append(s)

    if isinstance(msg.get("name"), str):
        _push_text(msg["name"])

    content = msg.get("content")
    if isinstance(content, str):
        _push_text(content)
    elif isinstance(content, dict):
        _collect_json_strings(content, segs)
    elif isinstance(content, list):
        for part in content:
            if isinstance(part, str):
                _push_text(part)
            elif isinstance(part, dict):
                ptype = part.get("type")
                if ptype == "text" and isinstance(part.get("text"), str):
                    _push_text(part["text"])
                elif ptype == "thinking" and isinstance(part.get("thinking"), str):
                    _push_text(part["thinking"])
                elif ptype == "tool_use":
                    _collect_tool_json_strings(part.get("input"), segs)
                elif ptype == "tool_result":
                    _collect_json_strings(part.get("content"), segs)
                else:
                    # P1-1: Handles image_url, image, and unknown blocks by inspecting all non-base64 leaves & sibling keys!
                    _collect_json_strings(part, segs)

    if isinstance(msg.get("reasoning_content"), str):
        _push_text(msg["reasoning_content"])

    # OpenAI tool_calls & legacy function_call (P0-1 + P0-2: parse JSON strictly, inspect EVERY string leaf)
    tool_calls = msg.get("tool_calls")
    if isinstance(tool_calls, list):
        for tc in tool_calls:
            if isinstance(tc, dict):
                fn = tc.get("function")
                if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
                    args_str = fn["arguments"]
                    try:
                        parsed = json.loads(args_str)
                    except json.JSONDecodeError:
                        _push_text(args_str)
                    else:
                        _collect_tool_json_strings(parsed, segs)

    fn_call = msg.get("function_call")
    if isinstance(fn_call, dict) and isinstance(fn_call.get("arguments"), str):
        args_str = fn_call["arguments"]
        try:
            parsed = json.loads(args_str)
        except json.JSONDecodeError:
            _push_text(args_str)
        else:
            _collect_tool_json_strings(parsed, segs)

    return segs


def _content_to_plain_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for part in content:
            if isinstance(part, dict):
                ptype = part.get("type")
                if ptype in {"image", "image_url"}:
                    parts.append("[image]")
                elif ptype == "text":
                    parts.append(str(part.get("text", "")))
                elif ptype == "tool_use":
                    parts.append(f"[tool_use {part.get('name', '')}: {json.dumps(part.get('input', {}), ensure_ascii=False)}]")
                elif ptype == "tool_result":
                    parts.append(f"[tool_result: {_content_to_plain_text(part.get('content', ''))}]")
                elif ptype == "thinking":
                    parts.append(str(part.get("thinking", "")))
            elif isinstance(part, str):
                parts.append(part)
        return "\n".join(p for p in parts if p)
    return "" if content is None else str(content)


def _extract_last_user_content(messages: list[dict[str, Any]]) -> tuple[int, str]:
    for idx in range(len(messages) - 1, -1, -1):
        if messages[idx].get("role") == "user":
            return idx, _content_to_plain_text(messages[idx].get("content", ""))
    return -1, ""


def _derive_conversation_session_id(
    request: Request,
    messages: list[dict[str, Any]],
    *,
    fallback_prefix: str = "s",
) -> str:
    """Resolve session_id from explicit header or deterministic multi-turn conversation fingerprint.

    When `x-prismguard-session` (or `x-prismguard-session-id`) is NOT supplied, derives
    `conv_<sha256(first_user_turn + optional_auth_hash)[:12]>` so standard OpenAI/Anthropic SDKs
    and clients (Cursor, Claude Code, Cherry Studio) automatically bind Turn 1, Turn 2, Turn 3
    to the exact same SessionVault, preserving scale factor k and entity pseudonyms across turns.
    """
    explicit = (
        request.headers.get("x-prismguard-session")
        or request.headers.get("x-prismguard-session-id")
        or ""
    ).strip()
    if explicit:
        return explicit

    first_user_turn = ""
    for m in messages:
        if isinstance(m, dict) and str(m.get("role") or "").lower() == "user":
            txt = _content_to_plain_text(m.get("content", "")).strip()
            if txt:
                first_user_turn = txt
                break

    if not first_user_turn:
        return f"{fallback_prefix}_{uuid.uuid4().hex[:10]}"

    raw_auth = (
        request.headers.get("authorization")
        or request.headers.get("x-api-key")
        or ""
    ).strip()
    auth_hash = hashlib.sha256(raw_auth.encode("utf-8")).hexdigest()[:16] if raw_auth else ""
    fp_material = f"{first_user_turn}|{auth_hash}" if auth_hash else first_user_turn
    digest = hashlib.sha256(fp_material.encode("utf-8")).hexdigest()[:12]
    return f"conv_{digest}"


def _count_multimodal_images_in_obj(obj: Any) -> int:
    """Recursively count OpenAI image_url/input_image and Anthropic image blocks."""
    if isinstance(obj, list):
        return sum(_count_multimodal_images_in_obj(x) for x in obj)
    if isinstance(obj, dict):
        ptype = obj.get("type")
        if ptype in {"image", "image_url", "input_image"}:
            return 1
        return sum(_count_multimodal_images_in_obj(v) for v in obj.values())
    return 0


def _count_multimodal_images(messages: list[dict[str, Any]]) -> int:
    total = 0
    for m in messages:
        if isinstance(m, dict):
            total += _count_multimodal_images_in_obj(m.get("content"))
    return total


def _cloak_messages_with_inspected(
    messages: list[dict[str, Any]],
    per_seg: list[tuple[Any, L1ScanOutput]],
    rt: GatewayRuntime,
    vault: SessionVault,
    numeric_profile: NumericCloakProfile = "auto_intent",
) -> tuple[list[dict[str, Any]], float, int]:
    """Single-pass per-segment cloaker reusing exact inspected (InspectResult, L1ScanOutput) pairs
    (preserving Skeleton Arbiter escalated spans!) and enforcing Fail-Closed zero-mapping PER SEGMENT."""
    cursor = 0
    total_ms = 0.0
    total_mappings = 0
    current_role = ""

    def _cloak_next_seg(text: str, *, append_brief: bool = True, is_tool_payload: bool = False) -> str:
        nonlocal cursor, total_ms, total_mappings
        if not text or not text.strip() or _is_binary_image_data(text):
            return text
        # P1-2 Fail-Closed invariant: NEVER fail-open if segment cursor desynchronizes!
        if cursor >= len(per_seg):
            raise _FailClosedZeroMappingError("segment_alignment_fail_closed")
        seg_res, seg_l1 = per_seg[cursor]
        cursor += 1
        if seg_res.action == "PASS":
            return text
        c_res = rt.scaler.cloak_text(
            text,
            seg_l1,
            vault,
            numeric_profile=numeric_profile,
            append_delegation_brief=append_brief,
        )
        if len(c_res.mappings) == 0:
            # Generic cloud-generated assistant prose (NOT tool_calls/tool_use arguments!) with zero
            # concrete entities/PII/numbers/secrets must NOT fail-closed poison subsequent multi-turn user requests.
            has_concrete_anchor = bool(
                seg_l1.entity_hits
                or seg_l1.pii_hits
                or seg_l1.finance_num_hits
                or seg_l1.credential_hits
                or seg_l1.process_term_hits
                or seg_l1.process_unit_hits
            )
            if current_role == "assistant" and not is_tool_payload and not has_concrete_anchor:
                return text
            raise _FailClosedZeroMappingError(seg_res.risk_category)
        total_ms += c_res.cloak_ms
        total_mappings += len(c_res.mappings)
        return c_res.cloaked_text

    def _cloak_tool_json_leaves(obj: Any) -> Any:
        """P0-2: Cloak EVERY string leaf (and suspicious keys) in arbitrary JSON tool payloads."""
        if isinstance(obj, str):
            return _cloak_next_seg(obj, append_brief=False, is_tool_payload=True)
        if isinstance(obj, list):
            return [_cloak_tool_json_leaves(item) for item in obj]
        if isinstance(obj, dict):
            new_d = {}
            for k, v in obj.items():
                ck = _cloak_next_seg(k, append_brief=False, is_tool_payload=True) if _is_suspicious_dict_key(k) else k
                new_d[ck] = _cloak_tool_json_leaves(v)
            return new_d
        return obj

    def _cloak_json_leaves_inspected(obj: Any) -> Any:
        if isinstance(obj, str):
            return _cloak_next_seg(obj)
        if isinstance(obj, list):
            return [_cloak_json_leaves_inspected(item) for item in obj]
        if isinstance(obj, dict):
            ptype = obj.get("type")
            if ptype == "image" and isinstance(obj.get("source"), dict):
                src = obj["source"]
                is_b64_src = src.get("type") == "base64"
                new_d = {}
                for k, v in obj.items():
                    if k in {"type", "role", "tool_call_id", "tool_use_id", "is_error", "media_type"}:
                        new_d[k] = v
                    elif k == "source" and isinstance(v, dict):
                        new_src = {}
                        for sk, sv in v.items():
                            if sk in {"type", "media_type"}:
                                new_src[sk] = sv
                            elif sk == "data" and is_b64_src and isinstance(sv, str) and _is_pure_base64_blob(sv):
                                new_src[sk] = sv
                            else:
                                new_src[sk] = _cloak_json_leaves_inspected(sv)
                        new_d[k] = new_src
                    else:
                        new_d[k] = _cloak_json_leaves_inspected(v)
                return new_d
            new_d = {}
            for k, v in obj.items():
                if k in {"type", "role", "tool_call_id", "tool_use_id", "is_error", "media_type"}:
                    new_d[k] = v
                else:
                    new_d[k] = _cloak_json_leaves_inspected(v)
            return new_d
        return obj

    out_messages: list[dict[str, Any]] = []
    for msg in messages:
        copied = dict(msg)
        current_role = str(copied.get("role") or "").lower()
        if isinstance(copied.get("name"), str):
            copied["name"] = _cloak_next_seg(copied["name"])
        content = copied.get("content")
        if isinstance(content, str):
            copied["content"] = _cloak_next_seg(content)
        elif isinstance(content, dict):
            copied["content"] = _cloak_json_leaves_inspected(content)
        elif isinstance(content, list):
            new_parts = []
            for part in content:
                if isinstance(part, str):
                    new_parts.append(_cloak_next_seg(part))
                elif isinstance(part, dict):
                    ptype = part.get("type")
                    if ptype == "text" and isinstance(part.get("text"), str):
                        p2 = dict(part)
                        p2["text"] = _cloak_next_seg(part["text"])
                        new_parts.append(p2)
                    elif ptype == "thinking" and isinstance(part.get("thinking"), str):
                        p2 = dict(part)
                        p2["thinking"] = _cloak_next_seg(part["thinking"])
                        new_parts.append(p2)
                    elif ptype == "tool_use":
                        p2 = dict(part)
                        p2["input"] = _cloak_tool_json_leaves(part.get("input"))
                        new_parts.append(p2)
                    elif ptype == "tool_result":
                        p2 = dict(part)
                        p2["content"] = _cloak_json_leaves_inspected(part.get("content"))
                        new_parts.append(p2)
                    else:
                        new_parts.append(_cloak_json_leaves_inspected(part))
                else:
                    new_parts.append(part)
            copied["content"] = new_parts

        if isinstance(copied.get("reasoning_content"), str):
            copied["reasoning_content"] = _cloak_next_seg(copied["reasoning_content"])

        if isinstance(copied.get("tool_calls"), list):
            new_tcs = []
            for tc in copied["tool_calls"]:
                if isinstance(tc, dict):
                    tc2 = dict(tc)
                    fn = tc2.get("function")
                    if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
                        fn2 = dict(fn)
                        raw_args = fn["arguments"]
                        # P0-1: Only catch JSONDecodeError around json.loads — NEVER swallow _FailClosedZeroMappingError!
                        try:
                            parsed = json.loads(raw_args)
                        except json.JSONDecodeError:
                            fn2["arguments"] = _cloak_next_seg(raw_args, is_tool_payload=True)
                        else:
                            c_obj = _cloak_tool_json_leaves(parsed)
                            fn2["arguments"] = json.dumps(c_obj, ensure_ascii=False)
                        tc2["function"] = fn2
                    new_tcs.append(tc2)
                else:
                    new_tcs.append(tc)
            copied["tool_calls"] = new_tcs

        if isinstance(copied.get("function_call"), dict) and isinstance(copied["function_call"].get("arguments"), str):
            fc2 = dict(copied["function_call"])
            raw_fc_args = fc2["arguments"]
            try:
                parsed_fc = json.loads(raw_fc_args)
            except json.JSONDecodeError:
                fc2["arguments"] = _cloak_next_seg(raw_fc_args, is_tool_payload=True)
            else:
                fc2["arguments"] = json.dumps(_cloak_tool_json_leaves(parsed_fc), ensure_ascii=False)
            copied["function_call"] = fc2

        out_messages.append(copied)

    # P1-2 invariant check: every inspected segment must have been visited in exact lockstep
    if per_seg and cursor != len(per_seg):
        raise _FailClosedZeroMappingError("segment_alignment_fail_closed")

    return out_messages, round(total_ms, 3), total_mappings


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
    """Restore cloaked entities/numbers across every tool_calls[].function.arguments string."""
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
            args_str = fn2.get("arguments")
            if isinstance(args_str, str) and args_str:
                restored_args, tr = restore_tool_arguments(args_str, vault)
                fn2["arguments"] = restored_args
                total_traces += len(tr)
            tc2["function"] = fn2
        restored_list.append(tc2)
    return restored_list, total_traces
