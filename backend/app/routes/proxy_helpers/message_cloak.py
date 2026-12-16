"""Recursive OpenAI/Anthropic/Responses message, tools, schema, stop, tool_choice & metadata inspection & cloaking."""

from __future__ import annotations

import hashlib
import json
import re
import threading
from collections import OrderedDict
from typing import TYPE_CHECKING, Any

from app.cloak.vault import SessionVault
from app.config import settings
from app.engine.l1_scanner import L1ScanOutput
from app.routes.proxy_helpers.media_guard import (
    _content_to_plain_text,
    _extract_document_block_text,
    _extract_openai_file_bytes,
    _is_binary_image_data,
    _is_pdf_document_source,
    _is_pure_base64_blob,
)
from app.routes.proxy_helpers.session_restore import (
    _FailClosedZeroMappingError,
    get_or_create_ascii_tool_alias,
)
from app.schemas import NumericCloakProfile

if TYPE_CHECKING:
    from app.runtime import GatewayRuntime


_SCHEMA_STRUCTURAL_TYPE_VALS: frozenset[str] = frozenset(
    {"object", "string", "number", "integer", "boolean", "array", "null", "function", "json_object", "json_schema", "text"}
)
_TRIVIAL_TOOL_CHOICE_STRS: frozenset[str] = frozenset({"auto", "none", "required", "any"})
_OPAQUE_REDACTED_THINKING_RE = re.compile(r"^[A-Za-z0-9+/=_-]{16,}$")

# Bounded thread-safe cache preserving exact upstream-signed Anthropic `thinking` text
# keyed by `(session_id, sha256(signature))` so Turn-2 re-send never triggers Anthropic HTTP 400 Invalid signature.
_SIGNED_THINKING_LOCK = threading.Lock()
_SIGNED_THINKING_CACHE: OrderedDict[str, str] = OrderedDict()
_SIGNED_THINKING_MAX = 2048


def _sig_cache_key(session_id: str, signature: str) -> str:
    sig_h = hashlib.sha256(signature.encode("utf-8")).hexdigest()[:32]
    return f"{session_id}:{sig_h}"


def remember_signed_thinking(session_id: str, signature: str, upstream_thinking_text: str) -> None:
    """Cache the exact upstream-generated (already cloaked) signed thinking text for a signature."""
    if not session_id or not signature or not upstream_thinking_text:
        return
    key = _sig_cache_key(session_id, signature)
    with _SIGNED_THINKING_LOCK:
        _SIGNED_THINKING_CACHE[key] = upstream_thinking_text
        _SIGNED_THINKING_CACHE.move_to_end(key)
        while len(_SIGNED_THINKING_CACHE) > _SIGNED_THINKING_MAX:
            _SIGNED_THINKING_CACHE.popitem(last=False)


def lookup_signed_thinking(session_id: str, signature: str) -> str | None:
    """Return the exact original upstream signed thinking text for `(session_id, signature)` if known."""
    if not session_id or not signature:
        return None
    key = _sig_cache_key(session_id, signature)
    with _SIGNED_THINKING_LOCK:
        val = _SIGNED_THINKING_CACHE.get(key)
        if val is not None:
            _SIGNED_THINKING_CACHE.move_to_end(key)
        return val


def _is_opaque_redacted_thinking_data(val: Any) -> bool:
    return isinstance(val, str) and bool(_OPAQUE_REDACTED_THINKING_RE.fullmatch(val.strip()))


def _is_suspicious_dict_key(k: Any) -> bool:
    """Inspect non-ASCII, long, or secret-prefixed JSON keys in tool payloads without overhead on normal keys."""
    if not isinstance(k, str) or not k.strip():
        return False
    if k.isascii() and k.isidentifier() and len(k) <= 16 and not k.startswith(("AKIA", "sk_", "hf_", "ghp_", "gho_")):
        return False
    return True


def _collect_tool_json_strings(obj: Any, out: list[str]) -> None:
    """Recursively collect EVERY string leaf inside arbitrary JSON tool payloads (tool_use.input,
    tool_calls.function.arguments). NEVER skips keys like 'name', 'id', 'source', 'role', 'type'
    or dicts containing {'type': 'image'}; skips ONLY verified genuine base64 image URIs."""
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


def _collect_schema_strings(obj: Any, out: list[str], *, parent_key: str = "") -> None:
    """Recursively collect string leaves inside OpenAI/Anthropic `tools`, `functions`, `response_format`,
    `tool_choice`, `stop`/`stop_sequences`, and `metadata`."""
    if isinstance(obj, str):
        st = obj.strip()
        if not st:
            return
        if parent_key == "type" and st in _SCHEMA_STRUCTURAL_TYPE_VALS:
            return
        out.append(st)
    elif isinstance(obj, list):
        for item in obj:
            _collect_schema_strings(item, out, parent_key=parent_key)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if k in {"cache_control", "additionalProperties", "strict"}:
                continue
            if _is_suspicious_dict_key(k):
                out.append(k)
            _collect_schema_strings(v, out, parent_key=str(k))


def _extract_tool_choice_text(raw_tc: Any) -> str:
    if isinstance(raw_tc, str):
        s = raw_tc.strip()
        return "" if s.lower() in _TRIVIAL_TOOL_CHOICE_STRS else s
    if isinstance(raw_tc, dict):
        # Skip trivial {"type": "auto"|"any"|"none"} with no extra payload
        ctype = str(raw_tc.get("type") or "").strip().lower()
        extra_keys = set(raw_tc.keys()) - {"type", "disable_parallel_tool_use"}
        if ctype in _TRIVIAL_TOOL_CHOICE_STRS and not extra_keys:
            return ""
        leaves: list[str] = []
        _collect_schema_strings(raw_tc, leaves)
        return "\n".join(leaves).strip()
    return ""


def _extract_stop_text(raw_stop: Any) -> str:
    if isinstance(raw_stop, str):
        return raw_stop.strip()
    if isinstance(raw_stop, list):
        parts = [s.strip() for s in raw_stop if isinstance(s, str) and s.strip()]
        return "\n".join(parts)
    return ""


def _extract_tools_and_schema_segments(body: dict[str, Any]) -> list[str]:
    """Extract inspectable text segments from `tools`, `functions`, `response_format`,
    `tool_choice`, `stop`, `stop_sequences`, `metadata`, and `user`.

    Produces deterministic segments in exact lockstep with `_cloak_tools_and_schema`.
    """
    segs: list[str] = []

    raw_tools = body.get("tools")
    if isinstance(raw_tools, list):
        for tool in raw_tools:
            leaves: list[str] = []
            _collect_schema_strings(tool, leaves)
            joined = "\n".join(leaves).strip()
            if joined:
                segs.append(joined)

    raw_functions = body.get("functions")
    if isinstance(raw_functions, list):
        for fn in raw_functions:
            leaves = []
            _collect_schema_strings(fn, leaves)
            joined = "\n".join(leaves).strip()
            if joined:
                segs.append(joined)

    raw_rf = body.get("response_format")
    if isinstance(raw_rf, dict):
        leaves = []
        _collect_schema_strings(raw_rf, leaves)
        joined = "\n".join(leaves).strip()
        if joined:
            segs.append(joined)

    tc_txt = _extract_tool_choice_text(body.get("tool_choice"))
    if tc_txt:
        segs.append(tc_txt)

    stop_txt = _extract_stop_text(body.get("stop"))
    if stop_txt:
        segs.append(stop_txt)

    stop_seq_txt = _extract_stop_text(body.get("stop_sequences"))
    if stop_seq_txt:
        segs.append(stop_seq_txt)

    raw_meta = body.get("metadata")
    if isinstance(raw_meta, dict):
        leaves = []
        _collect_schema_strings(raw_meta, leaves)
        joined = "\n".join(leaves).strip()
        if joined:
            segs.append(joined)

    raw_user = body.get("user")
    if isinstance(raw_user, str) and raw_user.strip():
        segs.append(raw_user.strip())

    return segs


def _cloak_tools_and_schema(
    body: dict[str, Any],
    meta_per_seg: list[tuple[Any, L1ScanOutput]],
    rt: GatewayRuntime,
    vault: SessionVault,
    numeric_profile: NumericCloakProfile = "auto_intent",
) -> tuple[dict[str, Any], float, int]:
    """Cloak any `tools`, `functions`, `response_format`, `tool_choice`, `stop`/`stop_sequences`,
    `metadata`, or `user` items whose inspected segment triggered CLOAK.

    Tool/function names are NEVER cloaked into non-ASCII Chinese strings (which violates OpenAI
    `^[a-zA-Z0-9_-]+$` and causes HTTP 400); sensitive tool names receive safe ASCII aliases (`pg_fn_N`)
    restored automatically on response!
    """
    cursor = 0
    total_ms = 0.0
    total_mappings = 0
    out_overrides: dict[str, Any] = {}

    def _cloak_tool_identifier_name(name_str: str) -> tuple[str, int]:
        l1_leaf = rt.l1.scan(name_str)
        has_hit = bool(
            l1_leaf.entity_hits
            or l1_leaf.pii_hits
            or l1_leaf.finance_num_hits
            or l1_leaf.credential_hits
            or l1_leaf.process_term_hits
            or l1_leaf.process_unit_hits
            or not name_str.isascii()
        )
        if not has_hit:
            return name_str, 0
        alias = get_or_create_ascii_tool_alias(vault, name_str)
        return alias, 1

    def _cloak_schema_obj(
        obj: Any,
        *,
        parent_key: str = "",
        in_tool_def: bool = False,
        depth: int = 0,
    ) -> tuple[Any, int, float]:
        if isinstance(obj, str):
            st = obj.strip()
            if not st or (parent_key == "type" and st in _SCHEMA_STRUCTURAL_TYPE_VALS):
                return obj, 0, 0.0
            # Keep OpenAI/Anthropic tool/function names strictly ASCII `^[a-zA-Z0-9_-]+$`!
            if in_tool_def and parent_key == "name" and depth <= 2:
                aliased, cnt = _cloak_tool_identifier_name(obj)
                return aliased, cnt, 0.0
            l1_leaf = rt.l1.scan(obj)
            c_res = rt.scaler.cloak_text(
                obj,
                l1_leaf,
                vault,
                numeric_profile=numeric_profile,
                append_delegation_brief=False,
                policy=settings.get_policy_snapshot(),
            )
            return c_res.cloaked_text, len(c_res.mappings), c_res.cloak_ms
        if isinstance(obj, list):
            new_l = []
            maps = 0
            ms = 0.0
            for it in obj:
                c_it, m_cnt, c_ms = _cloak_schema_obj(
                    it, parent_key=parent_key, in_tool_def=in_tool_def, depth=depth + 1
                )
                new_l.append(c_it)
                maps += m_cnt
                ms += c_ms
            return new_l, maps, ms
        if isinstance(obj, dict):
            new_d = {}
            maps = 0
            ms = 0.0
            for k, v in obj.items():
                if k in {"cache_control", "additionalProperties", "strict"}:
                    new_d[k] = v
                    continue
                ck = k
                if _is_suspicious_dict_key(k):
                    c_k, km, kms = _cloak_schema_obj(k, parent_key="key", in_tool_def=False, depth=depth + 1)
                    ck = c_k
                    maps += km
                    ms += kms
                child_in_tool = in_tool_def and k not in {"parameters", "input_schema", "properties"}
                c_v, vm, vms = _cloak_schema_obj(
                    v, parent_key=str(k), in_tool_def=child_in_tool, depth=depth + 1
                )
                new_d[ck] = c_v
                maps += vm
                ms += vms
            return new_d, maps, ms
        return obj, 0, 0.0

    def _process_item(item: Any, *, in_tool_def: bool = False) -> Any:
        nonlocal cursor, total_ms, total_mappings
        leaves: list[str] = []
        _collect_schema_strings(item, leaves)
        if not "\n".join(leaves).strip():
            return item
        if cursor >= len(meta_per_seg):
            raise _FailClosedZeroMappingError("schema_alignment_fail_closed")
        seg_res, _ = meta_per_seg[cursor]
        cursor += 1
        if seg_res.action == "PASS":
            return item
        cloaked_item, m_cnt, c_ms = _cloak_schema_obj(item, in_tool_def=in_tool_def, depth=0)
        if m_cnt == 0:
            raise _FailClosedZeroMappingError(seg_res.risk_category)
        total_mappings += m_cnt
        total_ms += c_ms
        return cloaked_item

    raw_tools = body.get("tools")
    if isinstance(raw_tools, list):
        out_overrides["tools"] = [_process_item(t, in_tool_def=True) for t in raw_tools]

    raw_functions = body.get("functions")
    if isinstance(raw_functions, list):
        out_overrides["functions"] = [_process_item(fn, in_tool_def=True) for fn in raw_functions]

    raw_rf = body.get("response_format")
    if isinstance(raw_rf, dict):
        out_overrides["response_format"] = _process_item(raw_rf, in_tool_def=False)

    raw_tc = body.get("tool_choice")
    tc_txt = _extract_tool_choice_text(raw_tc)
    if tc_txt:
        if cursor >= len(meta_per_seg):
            raise _FailClosedZeroMappingError("schema_alignment_fail_closed")
        seg_res, _ = meta_per_seg[cursor]
        cursor += 1
        if seg_res.action != "PASS":
            if isinstance(raw_tc, str):
                alias = get_or_create_ascii_tool_alias(vault, raw_tc)
                out_overrides["tool_choice"] = alias
                total_mappings += 1
            elif isinstance(raw_tc, dict):
                c_tc, m_cnt, c_ms = _cloak_schema_obj(raw_tc, in_tool_def=True, depth=0)
                if m_cnt == 0:
                    raise _FailClosedZeroMappingError(seg_res.risk_category)
                out_overrides["tool_choice"] = c_tc
                total_mappings += m_cnt
                total_ms += c_ms
        elif isinstance(raw_tc, dict):
            # Sync tool_choice target name if that tool name was aliased above
            tc_copy = json.loads(json.dumps(raw_tc, ensure_ascii=False))
            changed = False
            if isinstance(tc_copy.get("name"), str) and tc_copy["name"] in vault.entity_to_alias:
                tc_copy["name"] = vault.entity_to_alias[tc_copy["name"]]
                changed = True
            fn_obj = tc_copy.get("function")
            if isinstance(fn_obj, dict) and isinstance(fn_obj.get("name"), str) and fn_obj["name"] in vault.entity_to_alias:
                fn_obj["name"] = vault.entity_to_alias[fn_obj["name"]]
                changed = True
            if changed:
                out_overrides["tool_choice"] = tc_copy

    for stop_key in ("stop", "stop_sequences"):
        raw_stop = body.get(stop_key)
        if _extract_stop_text(raw_stop):
            if cursor >= len(meta_per_seg):
                raise _FailClosedZeroMappingError("schema_alignment_fail_closed")
            seg_res, seg_l1 = meta_per_seg[cursor]
            cursor += 1
            if seg_res.action != "PASS":
                if isinstance(raw_stop, str):
                    c_res = rt.scaler.cloak_text(
                        raw_stop,
                        seg_l1,
                        vault,
                        numeric_profile=numeric_profile,
                        append_delegation_brief=False,
                        policy=settings.get_policy_snapshot(),
                    )
                    if len(c_res.mappings) == 0:
                        raise _FailClosedZeroMappingError(seg_res.risk_category)
                    out_overrides[stop_key] = c_res.cloaked_text
                    total_mappings += len(c_res.mappings)
                    total_ms += c_res.cloak_ms
                elif isinstance(raw_stop, list):
                    c_list, m_cnt, c_ms = _cloak_schema_obj(raw_stop, parent_key=stop_key)
                    if m_cnt == 0:
                        raise _FailClosedZeroMappingError(seg_res.risk_category)
                    out_overrides[stop_key] = c_list
                    total_mappings += m_cnt
                    total_ms += c_ms

    raw_meta = body.get("metadata")
    if isinstance(raw_meta, dict):
        leaves_m: list[str] = []
        _collect_schema_strings(raw_meta, leaves_m)
        if "\n".join(leaves_m).strip():
            out_overrides["metadata"] = _process_item(raw_meta, in_tool_def=False)

    raw_user = body.get("user")
    if isinstance(raw_user, str) and raw_user.strip():
        if cursor >= len(meta_per_seg):
            raise _FailClosedZeroMappingError("schema_alignment_fail_closed")
        seg_res, seg_l1 = meta_per_seg[cursor]
        cursor += 1
        if seg_res.action != "PASS":
            c_res = rt.scaler.cloak_text(
                raw_user,
                seg_l1,
                vault,
                numeric_profile=numeric_profile,
                append_delegation_brief=False,
                policy=settings.get_policy_snapshot(),
            )
            if len(c_res.mappings) == 0:
                raise _FailClosedZeroMappingError(seg_res.risk_category)
            out_overrides["user"] = c_res.cloaked_text
            total_mappings += len(c_res.mappings)
            total_ms += c_res.cloak_ms

    return out_overrides, round(total_ms, 3), total_mappings


def _collect_json_strings(obj: Any, out: list[str]) -> None:
    """Collect text leaves from structured message content blocks (e.g. tool_result.content / system blocks).
    NEVER blanket-skip image dicts; skip ONLY verified base64 image/audio/PDF blobs so sibling keys & URLs are scanned!"""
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
                if k in {"type", "role", "tool_call_id", "tool_use_id", "is_error", "media_type", "cache_control"}:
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
        if ptype == "input_audio":
            for k, v in obj.items():
                if k in {"type", "format", "cache_control"}:
                    continue
                if k == "input_audio" and isinstance(v, dict):
                    for sk, sv in v.items():
                        if sk in {"data", "format"}:
                            continue
                        _collect_json_strings(sv, out)
                elif k == "data" and isinstance(v, str):
                    continue
                else:
                    _collect_json_strings(v, out)
            return
        if ptype == "document" and isinstance(obj.get("source"), dict):
            if isinstance(obj.get("title"), str) and obj["title"].strip():
                out.append(obj["title"])
            if isinstance(obj.get("context"), str) and obj["context"].strip():
                out.append(obj["context"])
            src = obj["source"]
            if src.get("type") == "text" and isinstance(src.get("data"), str):
                if src["data"].strip() and not _is_binary_image_data(src["data"]):
                    out.append(src["data"])
            elif src.get("type") == "content":
                _collect_json_strings(src.get("content"), out)
            elif _is_pdf_document_source(src):
                pdf_txt = _extract_document_block_text(obj)
                if pdf_txt and pdf_txt.strip():
                    out.append(pdf_txt)
            else:
                _collect_json_strings(src, out)
            return
        if ptype in {"file", "input_file"}:
            file_obj = obj.get("file") if ptype == "file" and isinstance(obj.get("file"), dict) else obj
            if isinstance(file_obj, dict):
                fname = file_obj.get("filename")
                if isinstance(fname, str) and fname.strip():
                    out.append(fname)
                raw_b, _, _ = _extract_openai_file_bytes(obj)
                if raw_b is not None:
                    doc_txt = _extract_document_block_text(obj)
                    if doc_txt and doc_txt.strip():
                        out.append(doc_txt)
                elif isinstance(file_obj.get("file_url"), str) and file_obj["file_url"].strip():
                    out.append(file_obj["file_url"])
            return
        for k, v in obj.items():
            # Only skip true protocol framing metadata keys, NEVER user data keys like name/id/source!
            if k in {"type", "role", "tool_call_id", "tool_use_id", "is_error", "media_type", "cache_control", "citations", "signature"}:
                continue
            _collect_json_strings(v, out)


def _extract_message_inspect_segments(msg: dict[str, Any]) -> list[str]:
    """Extract ALL inspectable text segments from a single OpenAI/Anthropic/Responses message in deterministic order.
    Invariant: EVERY append applies the exact same non-empty + non-binary-image predicate as `_cloak_next_seg`!"""
    segs: list[str] = []
    role = str(msg.get("role") or "").lower()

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
                if ptype in {"text", "input_text", "output_text"} and isinstance(part.get("text"), str):
                    _push_text(part["text"])
                elif ptype == "thinking" and isinstance(part.get("thinking"), str):
                    _push_text(part["thinking"])
                elif ptype == "redacted_thinking":
                    # Official Anthropic encrypted redacted_thinking block in assistant turn:
                    # skip opaque Anthropic base64 data to avoid smuggling false-403, while scanning any sibling keys!
                    if role == "assistant" and _is_opaque_redacted_thinking_data(part.get("data")):
                        for sk, sv in part.items():
                            if sk not in {"type", "data", "cache_control"}:
                                _collect_json_strings(sv, segs)
                    else:
                        _collect_json_strings(part, segs)
                elif ptype == "tool_use":
                    if isinstance(part.get("name"), str):
                        _push_text(part["name"])
                    _collect_tool_json_strings(part.get("input"), segs)
                elif ptype == "tool_result":
                    _collect_json_strings(part.get("content"), segs)
                elif ptype == "document" and isinstance(part.get("source"), dict):
                    if isinstance(part.get("title"), str):
                        _push_text(part["title"])
                    if isinstance(part.get("context"), str):
                        _push_text(part["context"])
                    src = part["source"]
                    if src.get("type") == "text" and isinstance(src.get("data"), str):
                        _push_text(src["data"])
                    elif src.get("type") == "content":
                        _collect_json_strings(src.get("content"), segs)
                    elif _is_pdf_document_source(src):
                        pdf_txt = _extract_document_block_text(part)
                        if pdf_txt:
                            _push_text(pdf_txt)
                    else:
                        _collect_json_strings(src, segs)
                elif ptype in {"file", "input_file"}:
                    file_obj = part.get("file") if ptype == "file" and isinstance(part.get("file"), dict) else part
                    if isinstance(file_obj, dict):
                        if isinstance(file_obj.get("filename"), str):
                            _push_text(file_obj["filename"])
                        raw_b, _, _ = _extract_openai_file_bytes(part)
                        if raw_b is not None:
                            doc_txt = _extract_document_block_text(part)
                            if doc_txt:
                                _push_text(doc_txt)
                        elif isinstance(file_obj.get("file_url"), str):
                            _push_text(file_obj["file_url"])
                else:
                    # Handles image_url, input_image, image, input_audio, and unknown blocks
                    _collect_json_strings(part, segs)

    if isinstance(msg.get("reasoning_content"), str):
        _push_text(msg["reasoning_content"])

    # OpenAI tool_calls & legacy function_call (inspect BOTH function.name AND function.arguments!)
    tool_calls = msg.get("tool_calls")
    if isinstance(tool_calls, list):
        for tc in tool_calls:
            if isinstance(tc, dict):
                fn = tc.get("function")
                if isinstance(fn, dict):
                    if isinstance(fn.get("name"), str):
                        _push_text(fn["name"])
                    if isinstance(fn.get("arguments"), str):
                        args_str = fn["arguments"]
                        try:
                            parsed = json.loads(args_str)
                        except json.JSONDecodeError:
                            _push_text(args_str)
                        else:
                            _collect_tool_json_strings(parsed, segs)

    fn_call = msg.get("function_call")
    if isinstance(fn_call, dict):
        if isinstance(fn_call.get("name"), str):
            _push_text(fn_call["name"])
        if isinstance(fn_call.get("arguments"), str):
            args_str = fn_call["arguments"]
            try:
                parsed = json.loads(args_str)
            except json.JSONDecodeError:
                _push_text(args_str)
            else:
                _collect_tool_json_strings(parsed, segs)

    return segs


def _extract_last_user_content(messages: list[dict[str, Any]]) -> tuple[int, str]:
    for idx in range(len(messages) - 1, -1, -1):
        if messages[idx].get("role") == "user":
            return idx, _content_to_plain_text(messages[idx].get("content", ""))
    return -1, ""


def _cloak_messages_with_inspected_detailed(
    messages: list[dict[str, Any]],
    per_seg: list[tuple[Any, L1ScanOutput]],
    rt: GatewayRuntime,
    vault: SessionVault,
    numeric_profile: NumericCloakProfile = "auto_intent",
) -> tuple[list[dict[str, Any]], float, int, bool]:
    """Single-pass per-segment cloaker reusing exact inspected `(InspectResult, L1ScanOutput)` pairs,
    preserving signed Anthropic thinking blocks, enforcing Fail-Closed zero-mapping PER SEGMENT
    (redacting unanchored assistant history turns, hard-blocking assistant prefill attacks!), and
    attaching PAPILLON delegation briefs ONLY to the final user turn.

    Returns `(cloaked_messages, total_ms, total_mappings, privacy_budget_escalated)`.
    """
    cursor = 0
    total_ms = 0.0
    total_mappings = 0
    budget_escalated = False
    current_role = ""
    current_is_last_msg = False
    allow_brief_here = False

    last_user_idx = -1
    for i in range(len(messages) - 1, -1, -1):
        if isinstance(messages[i], dict) and str(messages[i].get("role") or "").lower() == "user":
            last_user_idx = i
            break

    def _cloak_next_seg(
        text: str,
        *,
        append_brief: bool | None = None,
        is_tool_payload: bool = False,
    ) -> tuple[str, bool]:
        """Returns `(result_text, was_cloaked)`."""
        nonlocal cursor, total_ms, total_mappings, budget_escalated
        if not text or not text.strip() or _is_binary_image_data(text):
            return text, False
        if cursor >= len(per_seg):
            raise _FailClosedZeroMappingError("segment_alignment_fail_closed")
        seg_res, seg_l1 = per_seg[cursor]
        cursor += 1
        if seg_res.action == "PASS":
            return text, False
        eff_brief = allow_brief_here if append_brief is None else append_brief
        c_res = rt.scaler.cloak_text(
            text,
            seg_l1,
            vault,
            numeric_profile=numeric_profile,
            append_delegation_brief=eff_brief,
            policy=settings.get_policy_snapshot(),
        )
        if len(c_res.mappings) == 0:
            has_concrete_anchor = bool(
                seg_l1.entity_hits
                or seg_l1.pii_hits
                or seg_l1.finance_num_hits
                or seg_l1.credential_hits
                or seg_l1.process_term_hits
                or seg_l1.process_unit_hits
            )
            # Tightened V4.0 assistant zero-mapping policy:
            # - Assistant prefill (last message) or tool payload or concrete-anchor miss -> FAIL-CLOSED BLOCK (403)!
            # - Historical assistant reply with unanchored L2 semantic flag -> REDACT (never leak plaintext)!
            if (
                current_role == "assistant"
                and not current_is_last_msg
                and not is_tool_payload
                and not has_concrete_anchor
            ):
                total_mappings += 1
                return "[历史助手回复含未锚定敏感语义，已由 PrismGuard 脱敏省略]", True
            raise _FailClosedZeroMappingError(seg_res.risk_category)
        total_ms += c_res.cloak_ms
        total_mappings += len(c_res.mappings)
        if getattr(c_res, "privacy_budget_escalated", False):
            budget_escalated = True
        return c_res.cloaked_text, True

    def _cloak_tool_name_seg(name: str) -> str:
        """Advance segment cursor for a tool/function name; alias sensitive names strictly to ASCII `pg_fn_N`."""
        nonlocal cursor, total_mappings
        if not name or not name.strip() or _is_binary_image_data(name):
            return name
        if cursor >= len(per_seg):
            raise _FailClosedZeroMappingError("segment_alignment_fail_closed")
        seg_res, _ = per_seg[cursor]
        cursor += 1
        if seg_res.action == "PASS":
            if name in vault.entity_to_alias:
                return vault.entity_to_alias[name]
            return name
        alias = get_or_create_ascii_tool_alias(vault, name)
        total_mappings += 1
        return alias

    def _cloak_tool_json_leaves(obj: Any) -> Any:
        """Cloak EVERY string leaf (and suspicious keys) in arbitrary JSON tool payloads."""
        if isinstance(obj, str):
            return _cloak_next_seg(obj, append_brief=False, is_tool_payload=True)[0]
        if isinstance(obj, list):
            return [_cloak_tool_json_leaves(item) for item in obj]
        if isinstance(obj, dict):
            new_d = {}
            for k, v in obj.items():
                ck = (
                    _cloak_next_seg(k, append_brief=False, is_tool_payload=True)[0]
                    if _is_suspicious_dict_key(k)
                    else k
                )
                new_d[ck] = _cloak_tool_json_leaves(v)
            return new_d
        return obj

    def _cloak_json_leaves_inspected(obj: Any) -> Any:
        if isinstance(obj, str):
            return _cloak_next_seg(obj, append_brief=False)[0]
        if isinstance(obj, list):
            return [_cloak_json_leaves_inspected(item) for item in obj]
        if isinstance(obj, dict):
            ptype = obj.get("type")
            if ptype == "image" and isinstance(obj.get("source"), dict):
                src = obj["source"]
                is_b64_src = src.get("type") == "base64"
                new_d = {}
                for k, v in obj.items():
                    if k in {"type", "role", "tool_call_id", "tool_use_id", "is_error", "media_type", "cache_control"}:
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
            if ptype == "input_audio":
                new_d = {}
                for k, v in obj.items():
                    if k in {"type", "format", "cache_control"}:
                        new_d[k] = v
                    elif k == "input_audio" and isinstance(v, dict):
                        new_aud = {}
                        for sk, sv in v.items():
                            if sk in {"data", "format"}:
                                new_aud[sk] = sv
                            else:
                                new_aud[sk] = _cloak_json_leaves_inspected(sv)
                        new_d[k] = new_aud
                    elif k == "data" and isinstance(v, str):
                        new_d[k] = v
                    else:
                        new_d[k] = _cloak_json_leaves_inspected(v)
                return new_d
            if ptype == "document" and isinstance(obj.get("source"), dict):
                p2 = dict(obj)
                if isinstance(p2.get("title"), str):
                    p2["title"] = _cloak_next_seg(p2["title"], append_brief=False)[0]
                if isinstance(p2.get("context"), str):
                    p2["context"] = _cloak_next_seg(p2["context"], append_brief=False)[0]
                src = dict(obj["source"])
                if src.get("type") == "text" and isinstance(src.get("data"), str):
                    src["data"] = _cloak_next_seg(src["data"], append_brief=False)[0]
                    p2["source"] = src
                elif src.get("type") == "content":
                    src["content"] = _cloak_json_leaves_inspected(src.get("content"))
                    p2["source"] = src
                elif _is_pdf_document_source(src):
                    pdf_txt = _extract_document_block_text(obj)
                    if pdf_txt:
                        cloaked_pdf_txt, was_cloaked = _cloak_next_seg(pdf_txt, append_brief=False)
                        if was_cloaked:
                            p2["source"] = {
                                "type": "text",
                                "media_type": "text/plain",
                                "data": cloaked_pdf_txt,
                            }
                else:
                    p2["source"] = _cloak_json_leaves_inspected(src)
                return p2
            if ptype in {"file", "input_file"}:
                p2 = dict(obj)
                file_obj = dict(p2["file"]) if ptype == "file" and isinstance(p2.get("file"), dict) else p2
                fname = file_obj.get("filename")
                if isinstance(fname, str):
                    file_obj["filename"] = _cloak_next_seg(fname, append_brief=False)[0]
                raw_b, _, _ = _extract_openai_file_bytes(obj)
                if raw_b is not None:
                    doc_txt = _extract_document_block_text(obj)
                    if doc_txt:
                        cloaked_doc_txt, was_cloaked = _cloak_next_seg(doc_txt, append_brief=False)
                        if was_cloaked:
                            safe_name = str(file_obj.get("filename") or "document.pdf")
                            text_type = "input_text" if ptype == "input_file" else "text"
                            return {"type": text_type, "text": f"[Cloaked File: {safe_name}]\n{cloaked_doc_txt}"}
                elif isinstance(file_obj.get("file_url"), str):
                    file_obj["file_url"] = _cloak_next_seg(file_obj["file_url"], append_brief=False)[0]
                if ptype == "file" and isinstance(p2.get("file"), dict):
                    p2["file"] = file_obj
                return p2
            new_d = {}
            for k, v in obj.items():
                if k in {"type", "role", "tool_call_id", "tool_use_id", "is_error", "media_type", "cache_control", "citations", "signature"}:
                    new_d[k] = v
                else:
                    new_d[k] = _cloak_json_leaves_inspected(v)
            return new_d
        return obj

    out_messages: list[dict[str, Any]] = []
    for msg_idx, msg in enumerate(messages):
        copied = dict(msg)
        current_role = str(copied.get("role") or "").lower()
        current_is_last_msg = msg_idx == len(messages) - 1
        # NEVER append PAPILLON delegation brief to system, assistant, or historical turns!
        allow_brief_here = current_role == "user" and msg_idx == last_user_idx

        if isinstance(copied.get("name"), str):
            copied["name"] = _cloak_next_seg(copied["name"], append_brief=False)[0]
        content = copied.get("content")
        if isinstance(content, str):
            copied["content"] = _cloak_next_seg(content)[0]
        elif isinstance(content, dict):
            copied["content"] = _cloak_json_leaves_inspected(content)
        elif isinstance(content, list):
            new_parts: list[Any] = []
            for part in content:
                if isinstance(part, str):
                    new_parts.append(_cloak_next_seg(part)[0])
                elif isinstance(part, dict):
                    ptype = part.get("type")
                    if ptype in {"text", "input_text", "output_text"} and isinstance(part.get("text"), str):
                        p2 = dict(part)
                        p2["text"] = _cloak_next_seg(part["text"])[0]
                        new_parts.append(p2)
                    elif ptype == "thinking" and isinstance(part.get("thinking"), str):
                        p2 = dict(part)
                        orig_thinking = part["thinking"]
                        sig = p2.get("signature")
                        cached_signed = (
                            lookup_signed_thinking(vault.session_id, sig)
                            if (isinstance(sig, str) and sig)
                            else None
                        )
                        if cached_signed is not None:
                            # Advance cursor in lockstep, then substitute exact upstream-signed cloaked thinking text!
                            if orig_thinking and orig_thinking.strip() and not _is_binary_image_data(orig_thinking):
                                if cursor >= len(per_seg):
                                    raise _FailClosedZeroMappingError("segment_alignment_fail_closed")
                                seg_res, _ = per_seg[cursor]
                                cursor += 1
                                if seg_res.action != "PASS":
                                    total_mappings += 1
                            p2["thinking"] = cached_signed
                        else:
                            cloaked_t, _ = _cloak_next_seg(orig_thinking, append_brief=False)
                            p2["thinking"] = cloaked_t
                            # NEVER send mutated thinking text paired with an invalidated Anthropic signature!
                            if cloaked_t != orig_thinking and "signature" in p2:
                                p2.pop("signature", None)
                        new_parts.append(p2)
                    elif ptype == "redacted_thinking":
                        if current_role == "assistant" and _is_opaque_redacted_thinking_data(part.get("data")):
                            p2 = dict(part)
                            for sk, sv in part.items():
                                if sk not in {"type", "data", "cache_control"}:
                                    p2[sk] = _cloak_json_leaves_inspected(sv)
                            new_parts.append(p2)
                        else:
                            new_parts.append(_cloak_json_leaves_inspected(part))
                    elif ptype == "tool_use":
                        p2 = dict(part)
                        if isinstance(p2.get("name"), str):
                            p2["name"] = _cloak_tool_name_seg(p2["name"])
                        p2["input"] = _cloak_tool_json_leaves(part.get("input"))
                        new_parts.append(p2)
                    elif ptype == "tool_result":
                        p2 = dict(part)
                        p2["content"] = _cloak_json_leaves_inspected(part.get("content"))
                        new_parts.append(p2)
                    elif ptype == "document" and isinstance(part.get("source"), dict):
                        p2 = dict(part)
                        if isinstance(p2.get("title"), str):
                            p2["title"] = _cloak_next_seg(p2["title"], append_brief=False)[0]
                        if isinstance(p2.get("context"), str):
                            p2["context"] = _cloak_next_seg(p2["context"], append_brief=False)[0]
                        src = dict(part["source"])
                        if src.get("type") == "text" and isinstance(src.get("data"), str):
                            src["data"] = _cloak_next_seg(src["data"], append_brief=False)[0]
                            p2["source"] = src
                        elif src.get("type") == "content":
                            src["content"] = _cloak_json_leaves_inspected(src.get("content"))
                            p2["source"] = src
                        elif _is_pdf_document_source(src):
                            pdf_txt = _extract_document_block_text(part)
                            if pdf_txt:
                                cloaked_pdf_txt, was_cloaked = _cloak_next_seg(pdf_txt, append_brief=False)
                                if was_cloaked:
                                    p2["source"] = {
                                        "type": "text",
                                        "media_type": "text/plain",
                                        "data": cloaked_pdf_txt,
                                    }
                        else:
                            p2["source"] = _cloak_json_leaves_inspected(src)
                        new_parts.append(p2)
                    elif ptype in {"file", "input_file"}:
                        new_parts.append(_cloak_json_leaves_inspected(part))
                    else:
                        new_parts.append(_cloak_json_leaves_inspected(part))
                else:
                    new_parts.append(part)
            copied["content"] = new_parts

        if isinstance(copied.get("reasoning_content"), str):
            copied["reasoning_content"] = _cloak_next_seg(copied["reasoning_content"], append_brief=False)[0]

        if isinstance(copied.get("tool_calls"), list):
            new_tcs = []
            for tc in copied["tool_calls"]:
                if isinstance(tc, dict):
                    tc2 = dict(tc)
                    fn = tc2.get("function")
                    if isinstance(fn, dict):
                        fn2 = dict(fn)
                        if isinstance(fn2.get("name"), str):
                            fn2["name"] = _cloak_tool_name_seg(fn2["name"])
                        if isinstance(fn.get("arguments"), str):
                            raw_args = fn["arguments"]
                            try:
                                parsed = json.loads(raw_args)
                            except json.JSONDecodeError:
                                fn2["arguments"] = _cloak_next_seg(raw_args, append_brief=False, is_tool_payload=True)[0]
                            else:
                                c_obj = _cloak_tool_json_leaves(parsed)
                                fn2["arguments"] = json.dumps(c_obj, ensure_ascii=False)
                        tc2["function"] = fn2
                    new_tcs.append(tc2)
                else:
                    new_tcs.append(tc)
            copied["tool_calls"] = new_tcs

        if isinstance(copied.get("function_call"), dict):
            fc2 = dict(copied["function_call"])
            if isinstance(fc2.get("name"), str):
                fc2["name"] = _cloak_tool_name_seg(fc2["name"])
            if isinstance(fc2.get("arguments"), str):
                raw_fc_args = fc2["arguments"]
                try:
                    parsed_fc = json.loads(raw_fc_args)
                except json.JSONDecodeError:
                    fc2["arguments"] = _cloak_next_seg(raw_fc_args, append_brief=False, is_tool_payload=True)[0]
                else:
                    fc2["arguments"] = json.dumps(_cloak_tool_json_leaves(parsed_fc), ensure_ascii=False)
            copied["function_call"] = fc2

        out_messages.append(copied)

    # Invariant check: every inspected segment must have been visited in exact lockstep
    if per_seg and cursor != len(per_seg):
        raise _FailClosedZeroMappingError("segment_alignment_fail_closed")

    return out_messages, round(total_ms, 3), total_mappings, budget_escalated


def _cloak_messages_with_inspected(
    messages: list[dict[str, Any]],
    per_seg: list[tuple[Any, L1ScanOutput]],
    rt: GatewayRuntime,
    vault: SessionVault,
    numeric_profile: NumericCloakProfile = "auto_intent",
) -> tuple[list[dict[str, Any]], float, int]:
    """Backward-compatible 3-tuple wrapper around `_cloak_messages_with_inspected_detailed`."""
    out_messages, total_ms, total_mappings, _escalated = _cloak_messages_with_inspected_detailed(
        messages, per_seg, rt, vault, numeric_profile
    )
    return out_messages, total_ms, total_mappings
