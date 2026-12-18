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


class _SchemaCloaker:
    """Stateful single-pass cloaker for tools, functions, response_format, tool_choice, stop, metadata & user."""

    def __init__(
        self,
        meta_per_seg: list[tuple[Any, L1ScanOutput]],
        rt: GatewayRuntime,
        vault: SessionVault,
        numeric_profile: NumericCloakProfile,
    ) -> None:
        self.meta_per_seg = meta_per_seg
        self.rt = rt
        self.vault = vault
        self.numeric_profile = numeric_profile
        self.cursor = 0
        self.total_ms = 0.0
        self.total_mappings = 0

    def _next_seg(self) -> tuple[Any, L1ScanOutput]:
        if self.cursor >= len(self.meta_per_seg):
            raise _FailClosedZeroMappingError("schema_alignment_fail_closed")
        pair = self.meta_per_seg[self.cursor]
        self.cursor += 1
        return pair

    def _cloak_tool_identifier_name(self, name_str: str) -> tuple[str, int]:
        l1_leaf = self.rt.l1.scan(name_str)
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
        alias = get_or_create_ascii_tool_alias(self.vault, name_str)
        return alias, 1

    def _cloak_schema_str(
        self,
        obj: str,
        *,
        parent_key: str,
        in_tool_def: bool,
        depth: int,
    ) -> tuple[str, int, float]:
        st = obj.strip()
        if not st or (parent_key == "type" and st in _SCHEMA_STRUCTURAL_TYPE_VALS):
            return obj, 0, 0.0
        # Keep OpenAI/Anthropic tool/function names strictly ASCII `^[a-zA-Z0-9_-]+$`!
        if in_tool_def and parent_key == "name" and depth <= 2:
            aliased, cnt = self._cloak_tool_identifier_name(obj)
            return aliased, cnt, 0.0
        l1_leaf = self.rt.l1.scan(obj)
        c_res = self.rt.scaler.cloak_text(
            obj,
            l1_leaf,
            self.vault,
            numeric_profile=self.numeric_profile,
            append_delegation_brief=False,
            policy=settings.get_policy_snapshot(),
        )
        return c_res.cloaked_text, len(c_res.mappings), c_res.cloak_ms

    def _cloak_schema_dict(
        self,
        obj: dict[str, Any],
        *,
        in_tool_def: bool,
        depth: int,
    ) -> tuple[dict[str, Any], int, float]:
        new_d: dict[str, Any] = {}
        maps = 0
        ms = 0.0
        for k, v in obj.items():
            if k in {"cache_control", "additionalProperties", "strict"}:
                new_d[k] = v
                continue
            ck = k
            if _is_suspicious_dict_key(k):
                c_k, km, kms = self._cloak_schema_obj(k, parent_key="key", in_tool_def=False, depth=depth + 1)
                ck = c_k
                maps += km
                ms += kms
            child_in_tool = in_tool_def and k not in {"parameters", "input_schema", "properties"}
            c_v, vm, vms = self._cloak_schema_obj(
                v, parent_key=str(k), in_tool_def=child_in_tool, depth=depth + 1
            )
            new_d[ck] = c_v
            maps += vm
            ms += vms
        return new_d, maps, ms

    def _cloak_schema_obj(
        self,
        obj: Any,
        *,
        parent_key: str = "",
        in_tool_def: bool = False,
        depth: int = 0,
    ) -> tuple[Any, int, float]:
        if isinstance(obj, str):
            return self._cloak_schema_str(obj, parent_key=parent_key, in_tool_def=in_tool_def, depth=depth)
        if isinstance(obj, list):
            new_l: list[Any] = []
            maps = 0
            ms = 0.0
            for it in obj:
                c_it, m_cnt, c_ms = self._cloak_schema_obj(
                    it, parent_key=parent_key, in_tool_def=in_tool_def, depth=depth + 1
                )
                new_l.append(c_it)
                maps += m_cnt
                ms += c_ms
            return new_l, maps, ms
        if isinstance(obj, dict):
            return self._cloak_schema_dict(obj, in_tool_def=in_tool_def, depth=depth)
        return obj, 0, 0.0

    def _process_item(self, item: Any, *, in_tool_def: bool = False) -> Any:
        leaves: list[str] = []
        _collect_schema_strings(item, leaves)
        if not "\n".join(leaves).strip():
            return item
        seg_res, _ = self._next_seg()
        if seg_res.action == "PASS":
            return item
        cloaked_item, m_cnt, c_ms = self._cloak_schema_obj(item, in_tool_def=in_tool_def, depth=0)
        if m_cnt == 0:
            raise _FailClosedZeroMappingError(seg_res.risk_category)
        self.total_mappings += m_cnt
        self.total_ms += c_ms
        return cloaked_item

    def _sync_aliased_tool_choice(self, raw_tc: dict[str, Any]) -> dict[str, Any] | None:
        tc_copy = json.loads(json.dumps(raw_tc, ensure_ascii=False))
        changed = False
        if isinstance(tc_copy.get("name"), str) and tc_copy["name"] in self.vault.entity_to_alias:
            tc_copy["name"] = self.vault.entity_to_alias[tc_copy["name"]]
            changed = True
        fn_obj = tc_copy.get("function")
        if (
            isinstance(fn_obj, dict)
            and isinstance(fn_obj.get("name"), str)
            and fn_obj["name"] in self.vault.entity_to_alias
        ):
            fn_obj["name"] = self.vault.entity_to_alias[fn_obj["name"]]
            changed = True
        return tc_copy if changed else None

    def _process_tool_choice(self, raw_tc: Any) -> tuple[bool, Any]:
        if not _extract_tool_choice_text(raw_tc):
            return False, None
        seg_res, _ = self._next_seg()
        if seg_res.action != "PASS":
            if isinstance(raw_tc, str):
                alias = get_or_create_ascii_tool_alias(self.vault, raw_tc)
                self.total_mappings += 1
                return True, alias
            if isinstance(raw_tc, dict):
                c_tc, m_cnt, c_ms = self._cloak_schema_obj(raw_tc, in_tool_def=True, depth=0)
                if m_cnt == 0:
                    raise _FailClosedZeroMappingError(seg_res.risk_category)
                self.total_mappings += m_cnt
                self.total_ms += c_ms
                return True, c_tc
            return False, None
        if isinstance(raw_tc, dict):
            synced = self._sync_aliased_tool_choice(raw_tc)
            if synced is not None:
                return True, synced
        return False, None

    def _process_stop_value(self, stop_key: str, raw_stop: Any) -> tuple[bool, Any]:
        if not _extract_stop_text(raw_stop):
            return False, None
        seg_res, seg_l1 = self._next_seg()
        if seg_res.action == "PASS":
            return False, None
        if isinstance(raw_stop, str):
            c_res = self.rt.scaler.cloak_text(
                raw_stop,
                seg_l1,
                self.vault,
                numeric_profile=self.numeric_profile,
                append_delegation_brief=False,
                policy=settings.get_policy_snapshot(),
            )
            if len(c_res.mappings) == 0:
                raise _FailClosedZeroMappingError(seg_res.risk_category)
            self.total_mappings += len(c_res.mappings)
            self.total_ms += c_res.cloak_ms
            return True, c_res.cloaked_text
        if isinstance(raw_stop, list):
            c_list, m_cnt, c_ms = self._cloak_schema_obj(raw_stop, parent_key=stop_key)
            if m_cnt == 0:
                raise _FailClosedZeroMappingError(seg_res.risk_category)
            self.total_mappings += m_cnt
            self.total_ms += c_ms
            return True, c_list
        return False, None

    def _process_user_value(self, raw_user: Any) -> tuple[bool, Any]:
        if not isinstance(raw_user, str) or not raw_user.strip():
            return False, None
        seg_res, seg_l1 = self._next_seg()
        if seg_res.action == "PASS":
            return False, None
        c_res = self.rt.scaler.cloak_text(
            raw_user,
            seg_l1,
            self.vault,
            numeric_profile=self.numeric_profile,
            append_delegation_brief=False,
            policy=settings.get_policy_snapshot(),
        )
        if len(c_res.mappings) == 0:
            raise _FailClosedZeroMappingError(seg_res.risk_category)
        self.total_mappings += len(c_res.mappings)
        self.total_ms += c_res.cloak_ms
        return True, c_res.cloaked_text

    def cloak_body(self, body: dict[str, Any]) -> tuple[dict[str, Any], float, int]:
        out_overrides: dict[str, Any] = {}

        raw_tools = body.get("tools")
        if isinstance(raw_tools, list):
            out_overrides["tools"] = [self._process_item(t, in_tool_def=True) for t in raw_tools]

        raw_functions = body.get("functions")
        if isinstance(raw_functions, list):
            out_overrides["functions"] = [self._process_item(fn, in_tool_def=True) for fn in raw_functions]

        raw_rf = body.get("response_format")
        if isinstance(raw_rf, dict):
            out_overrides["response_format"] = self._process_item(raw_rf, in_tool_def=False)

        has_tc, tc_val = self._process_tool_choice(body.get("tool_choice"))
        if has_tc:
            out_overrides["tool_choice"] = tc_val

        for stop_key in ("stop", "stop_sequences"):
            has_stop, stop_val = self._process_stop_value(stop_key, body.get(stop_key))
            if has_stop:
                out_overrides[stop_key] = stop_val

        raw_meta = body.get("metadata")
        if isinstance(raw_meta, dict):
            leaves_m: list[str] = []
            _collect_schema_strings(raw_meta, leaves_m)
            if "\n".join(leaves_m).strip():
                out_overrides["metadata"] = self._process_item(raw_meta, in_tool_def=False)

        has_user, user_val = self._process_user_value(body.get("user"))
        if has_user:
            out_overrides["user"] = user_val

        return out_overrides, round(self.total_ms, 3), self.total_mappings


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
    return _SchemaCloaker(meta_per_seg, rt, vault, numeric_profile).cloak_body(body)


_FRAMING_META_KEYS: frozenset[str] = frozenset(
    {"type", "role", "tool_call_id", "tool_use_id", "is_error", "media_type", "cache_control", "citations", "signature"}
)
_IMAGE_SKIP_KEYS: frozenset[str] = frozenset(
    {"type", "role", "tool_call_id", "tool_use_id", "is_error", "media_type", "cache_control"}
)


def _push_inspect_text(s: str, out: list[str]) -> None:
    if s and s.strip() and not _is_binary_image_data(s):
        out.append(s)


def _collect_image_block_strings(obj: dict[str, Any], out: list[str]) -> None:
    src = obj["source"]
    is_b64_src = src.get("type") == "base64"
    for k, v in obj.items():
        if k in _IMAGE_SKIP_KEYS:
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


def _collect_audio_block_strings(obj: dict[str, Any], out: list[str]) -> None:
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


def _collect_document_block_strings(obj: dict[str, Any], out: list[str]) -> None:
    if isinstance(obj.get("title"), str):
        _push_inspect_text(obj["title"], out)
    if isinstance(obj.get("context"), str):
        _push_inspect_text(obj["context"], out)
    src = obj["source"]
    if src.get("type") == "text" and isinstance(src.get("data"), str):
        _push_inspect_text(src["data"], out)
    elif src.get("type") == "content":
        _collect_json_strings(src.get("content"), out)
    elif _is_pdf_document_source(src):
        pdf_txt = _extract_document_block_text(obj)
        if pdf_txt:
            _push_inspect_text(pdf_txt, out)
    else:
        _collect_json_strings(src, out)


def _collect_file_block_strings(obj: dict[str, Any], out: list[str]) -> None:
    ptype = obj.get("type")
    file_obj = obj.get("file") if ptype == "file" and isinstance(obj.get("file"), dict) else obj
    if not isinstance(file_obj, dict):
        return
    fname = file_obj.get("filename")
    if isinstance(fname, str):
        _push_inspect_text(fname, out)
    raw_b, _, _ = _extract_openai_file_bytes(obj)
    if raw_b is not None:
        doc_txt = _extract_document_block_text(obj)
        if doc_txt:
            _push_inspect_text(doc_txt, out)
    elif isinstance(file_obj.get("file_url"), str):
        _push_inspect_text(file_obj["file_url"], out)


def _collect_json_strings(obj: Any, out: list[str]) -> None:
    """Collect text leaves from structured message content blocks (e.g. tool_result.content / system blocks).
    NEVER blanket-skip image dicts; skip ONLY verified base64 image/audio/PDF blobs so sibling keys & URLs are scanned!"""
    if isinstance(obj, str):
        _push_inspect_text(obj, out)
        return
    if isinstance(obj, list):
        for item in obj:
            _collect_json_strings(item, out)
        return
    if not isinstance(obj, dict):
        return

    ptype = obj.get("type")
    if ptype == "image" and isinstance(obj.get("source"), dict):
        _collect_image_block_strings(obj, out)
        return
    if ptype == "input_audio":
        _collect_audio_block_strings(obj, out)
        return
    if ptype == "document" and isinstance(obj.get("source"), dict):
        _collect_document_block_strings(obj, out)
        return
    if ptype in {"file", "input_file"}:
        _collect_file_block_strings(obj, out)
        return
    for k, v in obj.items():
        # Only skip true protocol framing metadata keys, NEVER user data keys like name/id/source!
        if k in _FRAMING_META_KEYS:
            continue
        _collect_json_strings(v, out)


def _collect_openai_function_call_strings(fn: dict[str, Any], out: list[str]) -> None:
    if isinstance(fn.get("name"), str):
        _push_inspect_text(fn["name"], out)
    if isinstance(fn.get("arguments"), str):
        args_str = fn["arguments"]
        try:
            parsed = json.loads(args_str)
        except json.JSONDecodeError:
            _push_inspect_text(args_str, out)
        else:
            _collect_tool_json_strings(parsed, out)


def _extract_content_part_segments(part: Any, *, role: str, out: list[str]) -> None:
    if isinstance(part, str):
        _push_inspect_text(part, out)
        return
    if not isinstance(part, dict):
        return
    ptype = part.get("type")
    if ptype in {"text", "input_text", "output_text"} and isinstance(part.get("text"), str):
        _push_inspect_text(part["text"], out)
    elif ptype == "thinking" and isinstance(part.get("thinking"), str):
        _push_inspect_text(part["thinking"], out)
    elif ptype == "redacted_thinking":
        # Official Anthropic encrypted redacted_thinking block in assistant turn:
        # skip opaque Anthropic base64 data to avoid smuggling false-403, while scanning any sibling keys!
        if role == "assistant" and _is_opaque_redacted_thinking_data(part.get("data")):
            for sk, sv in part.items():
                if sk not in {"type", "data", "cache_control"}:
                    _collect_json_strings(sv, out)
        else:
            _collect_json_strings(part, out)
    elif ptype == "tool_use":
        if isinstance(part.get("name"), str):
            _push_inspect_text(part["name"], out)
        _collect_tool_json_strings(part.get("input"), out)
    elif ptype == "tool_result":
        _collect_json_strings(part.get("content"), out)
    elif ptype == "document" and isinstance(part.get("source"), dict):
        _collect_document_block_strings(part, out)
    elif ptype in {"file", "input_file"}:
        _collect_file_block_strings(part, out)
    else:
        # Handles image_url, input_image, image, input_audio, and unknown blocks
        _collect_json_strings(part, out)


def _extract_message_inspect_segments(msg: dict[str, Any]) -> list[str]:
    """Extract ALL inspectable text segments from a single OpenAI/Anthropic/Responses message in deterministic order.
    Invariant: EVERY append applies the exact same non-empty + non-binary-image predicate as `_cloak_next_seg`!"""
    segs: list[str] = []
    role = str(msg.get("role") or "").lower()

    if isinstance(msg.get("name"), str):
        _push_inspect_text(msg["name"], segs)

    content = msg.get("content")
    if isinstance(content, str):
        _push_inspect_text(content, segs)
    elif isinstance(content, dict):
        _collect_json_strings(content, segs)
    elif isinstance(content, list):
        for part in content:
            _extract_content_part_segments(part, role=role, out=segs)

    if isinstance(msg.get("reasoning_content"), str):
        _push_inspect_text(msg["reasoning_content"], segs)

    # OpenAI tool_calls & legacy function_call (inspect BOTH function.name AND function.arguments!)
    tool_calls = msg.get("tool_calls")
    if isinstance(tool_calls, list):
        for tc in tool_calls:
            if isinstance(tc, dict) and isinstance(tc.get("function"), dict):
                _collect_openai_function_call_strings(tc["function"], segs)

    fn_call = msg.get("function_call")
    if isinstance(fn_call, dict):
        _collect_openai_function_call_strings(fn_call, segs)

    return segs


def _extract_last_user_content(messages: list[dict[str, Any]]) -> tuple[int, str]:
    for idx in range(len(messages) - 1, -1, -1):
        if messages[idx].get("role") == "user":
            return idx, _content_to_plain_text(messages[idx].get("content", ""))
    return -1, ""


class _MessageCloaker:
    """Single-pass per-segment message cloaker aligned in exact lockstep with `_extract_message_inspect_segments`."""

    def __init__(
        self,
        per_seg: list[tuple[Any, L1ScanOutput]],
        rt: GatewayRuntime,
        vault: SessionVault,
        numeric_profile: NumericCloakProfile,
    ) -> None:
        self.per_seg = per_seg
        self.rt = rt
        self.vault = vault
        self.numeric_profile = numeric_profile
        self.cursor = 0
        self.total_ms = 0.0
        self.total_mappings = 0
        self.budget_escalated = False
        self.current_role = ""
        self.current_is_last_msg = False
        self.allow_brief_here = False

    def _cloak_next_seg(
        self,
        text: str,
        *,
        append_brief: bool | None = None,
        is_tool_payload: bool = False,
    ) -> tuple[str, bool]:
        """Returns `(result_text, was_cloaked)`."""
        if not text or not text.strip() or _is_binary_image_data(text):
            return text, False
        if self.cursor >= len(self.per_seg):
            raise _FailClosedZeroMappingError("segment_alignment_fail_closed")
        seg_res, seg_l1 = self.per_seg[self.cursor]
        self.cursor += 1
        if seg_res.action == "PASS":
            return text, False
        eff_brief = self.allow_brief_here if append_brief is None else append_brief
        c_res = self.rt.scaler.cloak_text(
            text,
            seg_l1,
            self.vault,
            numeric_profile=self.numeric_profile,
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
                self.current_role == "assistant"
                and not self.current_is_last_msg
                and not is_tool_payload
                and not has_concrete_anchor
            ):
                self.total_mappings += 1
                return "[历史助手回复含未锚定敏感语义，已由 PrismGuard 脱敏省略]", True
            raise _FailClosedZeroMappingError(seg_res.risk_category)
        self.total_ms += c_res.cloak_ms
        self.total_mappings += len(c_res.mappings)
        if getattr(c_res, "privacy_budget_escalated", False):
            self.budget_escalated = True
        return c_res.cloaked_text, True

    def _cloak_tool_name_seg(self, name: str) -> str:
        """Advance segment cursor for a tool/function name; alias sensitive names strictly to ASCII `pg_fn_N`."""
        if not name or not name.strip() or _is_binary_image_data(name):
            return name
        if self.cursor >= len(self.per_seg):
            raise _FailClosedZeroMappingError("segment_alignment_fail_closed")
        seg_res, _ = self.per_seg[self.cursor]
        self.cursor += 1
        if seg_res.action == "PASS":
            if name in self.vault.entity_to_alias:
                return self.vault.entity_to_alias[name]
            return name
        alias = get_or_create_ascii_tool_alias(self.vault, name)
        self.total_mappings += 1
        return alias

    def _cloak_tool_json_leaves(self, obj: Any) -> Any:
        """Cloak EVERY string leaf (and suspicious keys) in arbitrary JSON tool payloads."""
        if isinstance(obj, str):
            return self._cloak_next_seg(obj, append_brief=False, is_tool_payload=True)[0]
        if isinstance(obj, list):
            return [self._cloak_tool_json_leaves(item) for item in obj]
        if isinstance(obj, dict):
            new_d: dict[Any, Any] = {}
            for k, v in obj.items():
                ck = (
                    self._cloak_next_seg(k, append_brief=False, is_tool_payload=True)[0]
                    if _is_suspicious_dict_key(k)
                    else k
                )
                new_d[ck] = self._cloak_tool_json_leaves(v)
            return new_d
        return obj

    def _cloak_image_block(self, obj: dict[str, Any]) -> dict[str, Any]:
        src = obj["source"]
        is_b64_src = src.get("type") == "base64"
        new_d: dict[str, Any] = {}
        for k, v in obj.items():
            if k in _IMAGE_SKIP_KEYS:
                new_d[k] = v
            elif k == "source" and isinstance(v, dict):
                new_src: dict[str, Any] = {}
                for sk, sv in v.items():
                    if sk in {"type", "media_type"}:
                        new_src[sk] = sv
                    elif sk == "data" and is_b64_src and isinstance(sv, str) and _is_pure_base64_blob(sv):
                        new_src[sk] = sv
                    else:
                        new_src[sk] = self._cloak_json_leaves(sv)
                new_d[k] = new_src
            else:
                new_d[k] = self._cloak_json_leaves(v)
        return new_d

    def _cloak_audio_block(self, obj: dict[str, Any]) -> dict[str, Any]:
        new_d: dict[str, Any] = {}
        for k, v in obj.items():
            if k in {"type", "format", "cache_control"}:
                new_d[k] = v
            elif k == "input_audio" and isinstance(v, dict):
                new_aud: dict[str, Any] = {}
                for sk, sv in v.items():
                    new_aud[sk] = sv if sk in {"data", "format"} else self._cloak_json_leaves(sv)
                new_d[k] = new_aud
            elif k == "data" and isinstance(v, str):
                new_d[k] = v
            else:
                new_d[k] = self._cloak_json_leaves(v)
        return new_d

    def _cloak_document_block(self, obj: dict[str, Any]) -> dict[str, Any]:
        p2 = dict(obj)
        if isinstance(p2.get("title"), str):
            p2["title"] = self._cloak_next_seg(p2["title"], append_brief=False)[0]
        if isinstance(p2.get("context"), str):
            p2["context"] = self._cloak_next_seg(p2["context"], append_brief=False)[0]
        src = dict(obj["source"])
        if src.get("type") == "text" and isinstance(src.get("data"), str):
            src["data"] = self._cloak_next_seg(src["data"], append_brief=False)[0]
            p2["source"] = src
        elif src.get("type") == "content":
            src["content"] = self._cloak_json_leaves(src.get("content"))
            p2["source"] = src
        elif _is_pdf_document_source(src):
            pdf_txt = _extract_document_block_text(obj)
            if pdf_txt:
                cloaked_pdf_txt, was_cloaked = self._cloak_next_seg(pdf_txt, append_brief=False)
                if was_cloaked:
                    p2["source"] = {
                        "type": "text",
                        "media_type": "text/plain",
                        "data": cloaked_pdf_txt,
                    }
        else:
            p2["source"] = self._cloak_json_leaves(src)
        return p2

    def _cloak_file_block(self, obj: dict[str, Any]) -> dict[str, Any]:
        ptype = obj.get("type")
        p2 = dict(obj)
        file_obj = dict(p2["file"]) if ptype == "file" and isinstance(p2.get("file"), dict) else p2
        fname = file_obj.get("filename")
        if isinstance(fname, str):
            file_obj["filename"] = self._cloak_next_seg(fname, append_brief=False)[0]
        raw_b, _, _ = _extract_openai_file_bytes(obj)
        if raw_b is not None:
            doc_txt = _extract_document_block_text(obj)
            if doc_txt:
                cloaked_doc_txt, was_cloaked = self._cloak_next_seg(doc_txt, append_brief=False)
                if was_cloaked:
                    safe_name = str(file_obj.get("filename") or "document.pdf")
                    text_type = "input_text" if ptype == "input_file" else "text"
                    return {"type": text_type, "text": f"[Cloaked File: {safe_name}]\n{cloaked_doc_txt}"}
        elif isinstance(file_obj.get("file_url"), str):
            file_obj["file_url"] = self._cloak_next_seg(file_obj["file_url"], append_brief=False)[0]
        if ptype == "file" and isinstance(p2.get("file"), dict):
            p2["file"] = file_obj
        return p2

    def _cloak_json_leaves(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self._cloak_next_seg(obj, append_brief=False)[0]
        if isinstance(obj, list):
            return [self._cloak_json_leaves(item) for item in obj]
        if not isinstance(obj, dict):
            return obj

        ptype = obj.get("type")
        if ptype == "image" and isinstance(obj.get("source"), dict):
            return self._cloak_image_block(obj)
        if ptype == "input_audio":
            return self._cloak_audio_block(obj)
        if ptype == "document" and isinstance(obj.get("source"), dict):
            return self._cloak_document_block(obj)
        if ptype in {"file", "input_file"}:
            return self._cloak_file_block(obj)
        return {
            k: (v if k in _FRAMING_META_KEYS else self._cloak_json_leaves(v))
            for k, v in obj.items()
        }

    def _cloak_thinking_part(self, part: dict[str, Any]) -> dict[str, Any]:
        p2 = dict(part)
        orig_thinking = part["thinking"]
        sig = p2.get("signature")
        cached_signed = (
            lookup_signed_thinking(self.vault.session_id, sig)
            if (isinstance(sig, str) and sig)
            else None
        )
        if cached_signed is not None:
            # Advance cursor in lockstep, then substitute exact upstream-signed cloaked thinking text!
            if orig_thinking and orig_thinking.strip() and not _is_binary_image_data(orig_thinking):
                if self.cursor >= len(self.per_seg):
                    raise _FailClosedZeroMappingError("segment_alignment_fail_closed")
                seg_res, _ = self.per_seg[self.cursor]
                self.cursor += 1
                if seg_res.action != "PASS":
                    self.total_mappings += 1
            p2["thinking"] = cached_signed
            return p2
        cloaked_t, _ = self._cloak_next_seg(orig_thinking, append_brief=False)
        p2["thinking"] = cloaked_t
        # NEVER send mutated thinking text paired with an invalidated Anthropic signature!
        if cloaked_t != orig_thinking and "signature" in p2:
            p2.pop("signature", None)
        return p2

    def _cloak_content_part(self, part: Any) -> Any:
        if isinstance(part, str):
            return self._cloak_next_seg(part)[0]
        if not isinstance(part, dict):
            return part
        ptype = part.get("type")
        if ptype in {"text", "input_text", "output_text"} and isinstance(part.get("text"), str):
            p2 = dict(part)
            p2["text"] = self._cloak_next_seg(part["text"])[0]
            return p2
        if ptype == "thinking" and isinstance(part.get("thinking"), str):
            return self._cloak_thinking_part(part)
        if ptype == "redacted_thinking":
            if self.current_role == "assistant" and _is_opaque_redacted_thinking_data(part.get("data")):
                p2 = dict(part)
                for sk, sv in part.items():
                    if sk not in {"type", "data", "cache_control"}:
                        p2[sk] = self._cloak_json_leaves(sv)
                return p2
            return self._cloak_json_leaves(part)
        if ptype == "tool_use":
            p2 = dict(part)
            if isinstance(p2.get("name"), str):
                p2["name"] = self._cloak_tool_name_seg(p2["name"])
            p2["input"] = self._cloak_tool_json_leaves(part.get("input"))
            return p2
        if ptype == "tool_result":
            p2 = dict(part)
            p2["content"] = self._cloak_json_leaves(part.get("content"))
            return p2
        if ptype == "document" and isinstance(part.get("source"), dict):
            return self._cloak_document_block(part)
        return self._cloak_json_leaves(part)

    def _cloak_function_call_dict(self, fn: dict[str, Any]) -> dict[str, Any]:
        fn2 = dict(fn)
        if isinstance(fn2.get("name"), str):
            fn2["name"] = self._cloak_tool_name_seg(fn2["name"])
        if isinstance(fn.get("arguments"), str):
            raw_args = fn["arguments"]
            try:
                parsed = json.loads(raw_args)
            except json.JSONDecodeError:
                fn2["arguments"] = self._cloak_next_seg(raw_args, append_brief=False, is_tool_payload=True)[0]
            else:
                fn2["arguments"] = json.dumps(self._cloak_tool_json_leaves(parsed), ensure_ascii=False)
        return fn2

    def _cloak_single_message(self, msg: dict[str, Any]) -> dict[str, Any]:
        copied = dict(msg)
        if isinstance(copied.get("name"), str):
            copied["name"] = self._cloak_next_seg(copied["name"], append_brief=False)[0]

        content = copied.get("content")
        if isinstance(content, str):
            copied["content"] = self._cloak_next_seg(content)[0]
        elif isinstance(content, dict):
            copied["content"] = self._cloak_json_leaves(content)
        elif isinstance(content, list):
            copied["content"] = [self._cloak_content_part(part) for part in content]

        if isinstance(copied.get("reasoning_content"), str):
            copied["reasoning_content"] = self._cloak_next_seg(copied["reasoning_content"], append_brief=False)[0]

        if isinstance(copied.get("tool_calls"), list):
            new_tcs: list[Any] = []
            for tc in copied["tool_calls"]:
                if isinstance(tc, dict):
                    tc2 = dict(tc)
                    if isinstance(tc2.get("function"), dict):
                        tc2["function"] = self._cloak_function_call_dict(tc2["function"])
                    new_tcs.append(tc2)
                else:
                    new_tcs.append(tc)
            copied["tool_calls"] = new_tcs

        if isinstance(copied.get("function_call"), dict):
            copied["function_call"] = self._cloak_function_call_dict(copied["function_call"])

        return copied

    def cloak_messages(self, messages: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], float, int, bool]:
        last_user_idx = -1
        for i in range(len(messages) - 1, -1, -1):
            if isinstance(messages[i], dict) and str(messages[i].get("role") or "").lower() == "user":
                last_user_idx = i
                break

        out_messages: list[dict[str, Any]] = []
        for msg_idx, msg in enumerate(messages):
            self.current_role = str(msg.get("role") or "").lower()
            self.current_is_last_msg = msg_idx == len(messages) - 1
            # NEVER append PAPILLON delegation brief to system, assistant, or historical turns!
            self.allow_brief_here = self.current_role == "user" and msg_idx == last_user_idx
            out_messages.append(self._cloak_single_message(msg))

        # Invariant check: every inspected segment must have been visited in exact lockstep
        if self.per_seg and self.cursor != len(self.per_seg):
            raise _FailClosedZeroMappingError("segment_alignment_fail_closed")

        return out_messages, round(self.total_ms, 3), self.total_mappings, self.budget_escalated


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
    return _MessageCloaker(per_seg, rt, vault, numeric_profile).cloak_messages(messages)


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
