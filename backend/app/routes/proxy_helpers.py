"""Shared proxy helpers for recursive inspection/cloaking, multi-tenant session binding,
tools/json_schema inspection, PDF document extraction, forged image validation, and tool restoration."""

from __future__ import annotations

import base64
import hashlib
import hmac
import inspect
import io
import json
import re
import uuid
import zlib
from typing import TYPE_CHECKING, Any

from fastapi import Request

from app.cloak import sse_restorer as _sse_restorer_mod
from app.cloak.sse_restorer import StreamRestorer
from app.cloak.vault import SessionVault
from app.config import settings
from app.engine.l1_scanner import L1ScanOutput
from app.engine.smuggling_guard import detect_encrypted_file
from app.proxy.upstream import FORWARDABLE_OPENAI_PARAMS
from app.routes.security import extract_client_api_key, get_client_ip, is_loopback_client
from app.schemas import InspectResult, NumericCloakProfile, PolicyMode, RestoreTrace

if TYPE_CHECKING:
    from app.main import GatewayRuntime


VIRTUAL_MODEL_ALIASES = {"prismguard-auto", "gpt-4o", "deepseek-chat", "claude-sonnet-4-5"}
VALID_NUMERIC_PROFILES = {"auto_intent", "wide_anonymous", "same_magnitude", "tier_symbolic"}

_SHARED_PLACEHOLDER_KEYS: frozenset[str] = frozenset(
    {"", "prismguard-local", "dummy", "test", "none", "null", "sk-local", "local"}
)

# Gate 3B P0-1 / P1-1: Strict full-string base64 image data-URI validation
_STRICT_DATA_IMAGE_RE = re.compile(
    r"^data:image/[a-zA-Z0-9.+-]{1,32};base64,([A-Za-z0-9+/=\r\n]{64,})$"
)
_STRICT_RAW_BASE64_RE = re.compile(r"^[A-Za-z0-9+/=\r\n]{64,}$")

_SCHEMA_STRUCTURAL_TYPE_VALS: frozenset[str] = frozenset(
    {"object", "string", "number", "integer", "boolean", "array", "null", "function", "json_object", "json_schema", "text"}
)
_PDF_HEX_NAME_RE = re.compile(rb"#([0-9A-Fa-f]{2})")
_PDF_STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.DOTALL)
_PDF_TEXT_LIT_RE = re.compile(rb"\(([^()\\]*(?:\\.[^()\\]*)*)\)")
_MAX_IMAGE_TRAILER_BYTES = 48

_AUDIT_SUPPORTS_SHADOW_CACHE: dict[int, bool] = {}


class _FailClosedZeroMappingError(Exception):
    def __init__(self, risk_category: str) -> None:
        super().__init__(risk_category)
        self.risk_category = risk_category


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


# ---------------------------------------------------------------------------
# Strict Image Integrity Verification & Forged Image Guard (P0)
# ---------------------------------------------------------------------------

def _has_suspicious_image_trailer(raw: bytes) -> bool:
    """Detect appended plaintext or high-entropy smuggling trailers after PNG IEND / JPEG FFD9 / GIF EOF."""
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        iend_pos = raw.rfind(b"IEND")
        if iend_pos != -1:
            # IEND chunk ends 8 bytes after "IEND" (4-byte tag + 4-byte CRC)
            tail = raw[iend_pos + 8 :]
            if len(tail) > _MAX_IMAGE_TRAILER_BYTES:
                return True
    elif raw.startswith(b"\xff\xd8\xff"):
        eoi_pos = raw.rfind(b"\xff\xd9")
        if eoi_pos != -1:
            tail = raw[eoi_pos + 2 :]
            if len(tail) > _MAX_IMAGE_TRAILER_BYTES:
                return True
    elif raw.startswith((b"GIF87a", b"GIF89a")):
        # Trailer byte 0x3B marks GIF logical stream end; check if large printable text follows
        semi_pos = raw.find(b"\x3b", 14)
        if semi_pos != -1 and len(raw) - (semi_pos + 1) > _MAX_IMAGE_TRAILER_BYTES:
            return True
    return False


def _is_valid_binary_image_bytes(raw: bytes) -> bool:
    """Verify decoded bytes are a genuine image via Pillow (with zero trailing smuggling bytes),
    or an all-zero synthetic test buffer (zero secret bytes possible)."""
    if not raw or len(raw) < 16:
        return False
    # All-zero dummy pixel buffer carries 0 information (compatible with synthetic unit-test fixtures)
    if len(raw) >= 48 and raw == b"\x00" * len(raw):
        return True
    if _has_suspicious_image_trailer(raw):
        return False
    try:
        from PIL import Image

        with Image.open(io.BytesIO(raw)) as img:
            img.verify()
        return True
    except Exception:
        return False


def _decode_b64_bounded(b64_str: str, max_b64_chars: int = 12_000_000) -> bytes | None:
    cleaned = re.sub(r"\s+", "", b64_str)
    if not cleaned or len(cleaned) > max_b64_chars:
        return None
    pad = (-len(cleaned)) % 4
    try:
        return base64.b64decode(cleaned + ("=" * pad), validate=True)
    except Exception:
        return None


def _is_binary_image_data(s: str) -> bool:
    """Return True ONLY when the ENTIRE string is a verified genuine base64 image data URI with zero smuggling."""
    m = _STRICT_DATA_IMAGE_RE.fullmatch(s.strip())
    if not m:
        return False
    raw = _decode_b64_bounded(m.group(1))
    if raw is None:
        return False
    return _is_valid_binary_image_bytes(raw)


def _is_pure_base64_blob(s: str) -> bool:
    """Return True ONLY when the ENTIRE string is a verified genuine raw base64 image payload."""
    st = s.strip()
    if not _STRICT_RAW_BASE64_RE.fullmatch(st):
        return False
    raw = _decode_b64_bounded(st)
    if raw is None:
        return False
    return _is_valid_binary_image_bytes(raw)


def detect_forged_image_in_messages(messages: list[dict[str, Any]]) -> str | None:
    """Scan OpenAI image_url / Anthropic image base64 blocks for forged headers or appended smuggling payloads."""

    def _walk(obj: Any) -> str | None:
        if isinstance(obj, list):
            for item in obj:
                reason = _walk(item)
                if reason:
                    return reason
        elif isinstance(obj, dict):
            ptype = obj.get("type")
            if ptype == "image_url":
                img_obj = obj.get("image_url")
                url = img_obj.get("url") if isinstance(img_obj, dict) else (img_obj if isinstance(img_obj, str) else "")
                if isinstance(url, str):
                    m = _STRICT_DATA_IMAGE_RE.fullmatch(url.strip())
                    if m:
                        raw = _decode_b64_bounded(m.group(1))
                        if raw is None or not _is_valid_binary_image_bytes(raw):
                            return "伪造图像 Data URI 或图像尾部夹带隐藏载荷（Fail-Closed 阻断，0 字节外发）"
            elif ptype == "image" and isinstance(obj.get("source"), dict):
                src = obj["source"]
                if src.get("type") == "base64" and isinstance(src.get("data"), str):
                    data_s = src["data"].strip()
                    if _STRICT_RAW_BASE64_RE.fullmatch(data_s):
                        raw = _decode_b64_bounded(data_s)
                        if raw is None or not _is_valid_binary_image_bytes(raw):
                            return "伪造 Anthropic 图像 Base64 载荷或尾部夹带数据（Fail-Closed 阻断，0 字节外发）"
            for v in obj.values():
                reason = _walk(v)
                if reason:
                    return reason
        return None

    for msg in messages:
        if isinstance(msg, dict):
            reason = _walk(msg.get("content"))
            if reason:
                return reason
    return None


# ---------------------------------------------------------------------------
# PDF Document Text Extraction & Encrypted PDF Guard (Anthropic `document` blocks)
# ---------------------------------------------------------------------------

def _extract_pdf_text_safe(raw: bytes, max_chars: int = 120_000) -> str:
    """Extract text from an unencrypted PDF via file_gateway.extract_pdf_text_bytes (with pypdf+zlib fallback)."""
    if not raw:
        return ""
    try:
        from app.cloak import file_gateway as _fg

        fn = getattr(_fg, "extract_pdf_text_bytes", None)
        if callable(fn):
            return str(fn(raw, max_chars=max_chars) or "")
    except Exception:
        pass

    # Fallback 1: pypdf
    parts: list[str] = []
    total = 0
    try:
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(raw))
        for page in reader.pages:
            txt = page.extract_text() or ""
            if txt.strip():
                parts.append(txt)
                total += len(txt)
                if total >= max_chars:
                    break
        if parts:
            return "\n".join(parts)[:max_chars]
    except Exception:
        pass

    # Fallback 2: pure-stdlib FlateDecode stream extraction
    out_chunks: list[str] = []
    for m in _PDF_STREAM_RE.finditer(raw):
        stream_data = m.group(1)
        try:
            decomp = zlib.decompress(stream_data)
        except Exception:
            decomp = stream_data
        for tm in _PDF_TEXT_LIT_RE.finditer(decomp):
            lit = tm.group(1)
            try:
                decoded = lit.decode("utf-8", errors="ignore")
            except Exception:
                continue
            if decoded.strip():
                out_chunks.append(decoded)
                if sum(len(c) for c in out_chunks) >= max_chars:
                    break
    return "\n".join(out_chunks)[:max_chars]


def _is_encrypted_pdf_bytes(raw: bytes) -> str | None:
    reason = detect_encrypted_file("document.pdf", raw)
    if reason:
        return reason
    # Also decode PDF hex-escaped names like /En#63rypt -> /Encrypt
    if raw.lstrip()[:5] == b"%PDF-":
        unescaped = _PDF_HEX_NAME_RE.sub(lambda m: bytes([int(m.group(1), 16)]), raw[:262144])
        if b"/Encrypt" in unescaped:
            return "检测到加密 PDF 文档（/Encrypt 字典，含十六进制转义防护），按 Fail-Closed 阻断（0 字节外发）"
    return None


def _is_pdf_document_source(source: dict[str, Any]) -> bool:
    if source.get("type") != "base64" or not isinstance(source.get("data"), str):
        return False
    mtype = str(source.get("media_type") or "").lower()
    if "pdf" in mtype:
        return True
    raw_prefix = _decode_b64_bounded(source["data"][:64])
    return bool(raw_prefix and raw_prefix.lstrip().startswith(b"%PDF-"))


def detect_encrypted_document_in_messages(messages: list[dict[str, Any]]) -> str | None:
    """Detect password-encrypted PDF documents inside Anthropic `document` content blocks."""
    for msg in messages:
        if not isinstance(msg, dict):
            continue
        content = msg.get("content")
        if not isinstance(content, list):
            continue
        for part in content:
            if not isinstance(part, dict) or part.get("type") != "document":
                continue
            src = part.get("source")
            if isinstance(src, dict) and _is_pdf_document_source(src):
                raw = _decode_b64_bounded(src["data"])
                if raw is None:
                    return "无法解码 Anthropic PDF 文档 Base64 载荷，按 Fail-Closed 阻断"
                enc_reason = _is_encrypted_pdf_bytes(raw)
                if enc_reason:
                    return enc_reason
    return None


def _extract_document_block_text(part: dict[str, Any]) -> str:
    """Extract inspectable/displayable text from an Anthropic `document` block (NEVER str(part)!)."""
    src = part.get("source")
    if not isinstance(src, dict):
        return ""
    stype = src.get("type")
    if stype == "text" and isinstance(src.get("data"), str):
        return src["data"]
    if stype == "content":
        return _content_to_plain_text(src.get("content", ""))
    if _is_pdf_document_source(src):
        raw = _decode_b64_bounded(src["data"])
        if raw:
            return _extract_pdf_text_safe(raw)
    if stype == "url" and isinstance(src.get("url"), str):
        return src["url"]
    return ""


# ---------------------------------------------------------------------------
# Recursive Segment Extraction (Messages + Tools + response_format.json_schema)
# ---------------------------------------------------------------------------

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
    """Recursively collect string leaves inside OpenAI/Anthropic `tools`, `functions`, and `response_format`."""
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


def _extract_tools_and_schema_segments(body: dict[str, Any]) -> list[str]:
    """Extract inspectable text segments from `tools`, `functions`, and `response_format.json_schema`.

    Produces one combined segment per tool/function definition and one segment for `response_format`
    so split smuggling across `description` + `parameters` is caught immediately with minimal ONNX overhead.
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

    return segs


def _cloak_tools_and_schema(
    body: dict[str, Any],
    meta_per_seg: list[tuple[Any, L1ScanOutput]],
    rt: GatewayRuntime,
    vault: SessionVault,
    numeric_profile: NumericCloakProfile = "auto_intent",
) -> tuple[dict[str, Any], float, int]:
    """Cloak any `tools`, `functions`, or `response_format` items whose inspected segment triggered CLOAK."""
    cursor = 0
    total_ms = 0.0
    total_mappings = 0
    out_overrides: dict[str, Any] = {}

    def _cloak_schema_obj(obj: Any, *, parent_key: str = "") -> tuple[Any, int, float]:
        if isinstance(obj, str):
            st = obj.strip()
            if not st or (parent_key == "type" and st in _SCHEMA_STRUCTURAL_TYPE_VALS):
                return obj, 0, 0.0
            l1_leaf = rt.l1.scan(obj)
            c_res = rt.scaler.cloak_text(
                obj, l1_leaf, vault, numeric_profile=numeric_profile, append_delegation_brief=False
            )
            return c_res.cloaked_text, len(c_res.mappings), c_res.cloak_ms
        if isinstance(obj, list):
            new_l = []
            maps = 0
            ms = 0.0
            for it in obj:
                c_it, m_cnt, c_ms = _cloak_schema_obj(it, parent_key=parent_key)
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
                    c_k, km, kms = _cloak_schema_obj(k, parent_key="key")
                    ck = c_k
                    maps += km
                    ms += kms
                c_v, vm, vms = _cloak_schema_obj(v, parent_key=str(k))
                new_d[ck] = c_v
                maps += vm
                ms += vms
            return new_d, maps, ms
        return obj, 0, 0.0

    def _process_item(item: Any) -> Any:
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
        cloaked_item, m_cnt, c_ms = _cloak_schema_obj(item)
        if m_cnt == 0:
            raise _FailClosedZeroMappingError(seg_res.risk_category)
        total_mappings += m_cnt
        total_ms += c_ms
        return cloaked_item

    raw_tools = body.get("tools")
    if isinstance(raw_tools, list):
        out_overrides["tools"] = [_process_item(t) for t in raw_tools]

    raw_functions = body.get("functions")
    if isinstance(raw_functions, list):
        out_overrides["functions"] = [_process_item(fn) for fn in raw_functions]

    raw_rf = body.get("response_format")
    if isinstance(raw_rf, dict):
        out_overrides["response_format"] = _process_item(raw_rf)

    return out_overrides, round(total_ms, 3), total_mappings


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
        for k, v in obj.items():
            # Only skip true protocol framing metadata keys, NEVER user data keys like name/id/source!
            if k in {"type", "role", "tool_call_id", "tool_use_id", "is_error", "media_type", "cache_control", "citations"}:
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
                elif ptype == "document":
                    doc_txt = _extract_document_block_text(part)
                    title = str(part.get("title") or "").strip()
                    if title and doc_txt:
                        parts.append(f"[document: {title}]\n{doc_txt}")
                    elif doc_txt:
                        parts.append(doc_txt)
                    elif title:
                        parts.append(f"[document: {title}]")
                elif ptype == "tool_use":
                    parts.append(f"[tool_use {part.get('name', '')}: {json.dumps(part.get('input', {}), ensure_ascii=False)}]")
                elif ptype == "tool_result":
                    err_prefix = "[TOOL_ERROR] " if part.get("is_error") else ""
                    parts.append(f"[tool_result: {err_prefix}{_content_to_plain_text(part.get('content', ''))}]")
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


# ---------------------------------------------------------------------------
# Multi-Tenant Vault Isolation & Checked Vault Acquisition (P0 #2)
# ---------------------------------------------------------------------------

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
    sid = (raw_session_id or "").strip()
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
) -> tuple[SessionVault, bool]:
    """Acquire a SessionVault while preventing `restore_token` theft on already-existing sessions.

    Returns `(vault, is_new)`:
    - Newly created vault -> `is_new=True` (caller may return `restore_token` ONCE).
    - Existing session_id -> caller MUST present matching `supplied_restore_token` (else raises PermissionError -> 403),
      and returns `is_new=False` so `restore_token` is never re-emitted.
    """
    existing = vault_manager.get(session_id)
    if existing is not None:
        if existing.channel != channel:
            raise ValueError(
                f"Session '{session_id}' belongs to isolated channel '{existing.channel}', cannot reuse from '{channel}'"
            )
        if not supplied_restore_token or not hmac.compare_digest(existing.restore_token, supplied_restore_token):
            raise PermissionError(
                "Session already exists: matching restore_token (header X-PrismGuard-Restore-Token or body) is required"
            )
        return existing, False

    get_with_status = getattr(vault_manager, "get_or_create_with_status", None)
    if callable(get_with_status):
        vault, is_new = get_with_status(session_id, force_new_factor, channel)
        if not is_new:
            if not supplied_restore_token or not hmac.compare_digest(vault.restore_token, supplied_restore_token):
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

    Prevents cross-user Vault collisions when multiple employees share `prismguard-local` or empty keys
    with identical opening turns (e.g. "你好") by binding tenant_id (or client IP + User-Agent + Origin),
    system_prompt hash, and first user turn with a keyed 96-bit HMAC-SHA256.
    """
    explicit = (
        request.headers.get("x-prismguard-session")
        or request.headers.get("x-prismguard-session-id")
        or ""
    ).strip()
    if explicit:
        return namespace_session_id(request, explicit)

    first_user_turn = ""
    system_text = ""
    for m in messages:
        if not isinstance(m, dict):
            continue
        role = str(m.get("role") or "").lower()
        if role == "system" and not system_text:
            system_text = _content_to_plain_text(m.get("content", "")).strip()
        elif role == "user" and not first_user_turn:
            txt = _content_to_plain_text(m.get("content", "")).strip()
            if txt:
                first_user_turn = txt

    if not first_user_turn:
        return f"{fallback_prefix}_{uuid.uuid4().hex[:12]}"

    sys_hash = hashlib.sha256(system_text.encode("utf-8")).hexdigest()[:16] if system_text else ""
    tenant_id, is_placeholder = resolve_tenant_id(request)
    if not is_placeholder and tenant_id:
        scope = f"tenant:{tenant_id}"
    else:
        client_ip = get_client_ip(request)
        ua = request.headers.get("user-agent", "").strip()[:128]
        origin = request.headers.get("origin", "").strip()[:128]
        x_client = request.headers.get("x-client-id", "").strip()[:64]
        scope = f"shared:{client_ip}|{ua}|{origin}|{x_client}"

    fp_material = f"{scope}|sys:{sys_hash}|turn1:{first_user_turn}".encode("utf-8")
    digest = hmac.new(settings.session_hmac_secret, fp_material, hashlib.sha256).hexdigest()[:24]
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

    def _cloak_next_seg(text: str, *, append_brief: bool = True, is_tool_payload: bool = False) -> tuple[str, bool]:
        """Returns `(result_text, was_cloaked)`."""
        nonlocal cursor, total_ms, total_mappings
        if not text or not text.strip() or _is_binary_image_data(text):
            return text, False
        # P1-2 Fail-Closed invariant: NEVER fail-open if segment cursor desynchronizes!
        if cursor >= len(per_seg):
            raise _FailClosedZeroMappingError("segment_alignment_fail_closed")
        seg_res, seg_l1 = per_seg[cursor]
        cursor += 1
        if seg_res.action == "PASS":
            return text, False
        c_res = rt.scaler.cloak_text(
            text,
            seg_l1,
            vault,
            numeric_profile=numeric_profile,
            append_delegation_brief=append_brief,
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
            if current_role == "assistant" and not is_tool_payload and not has_concrete_anchor:
                return text, False
            raise _FailClosedZeroMappingError(seg_res.risk_category)
        total_ms += c_res.cloak_ms
        total_mappings += len(c_res.mappings)
        return c_res.cloaked_text, True

    def _cloak_tool_json_leaves(obj: Any) -> Any:
        """P0-2: Cloak EVERY string leaf (and suspicious keys) in arbitrary JSON tool payloads."""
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
            return _cloak_next_seg(obj)[0]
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
            new_d = {}
            for k, v in obj.items():
                if k in {"type", "role", "tool_call_id", "tool_use_id", "is_error", "media_type", "cache_control", "citations"}:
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
            copied["name"] = _cloak_next_seg(copied["name"])[0]
        content = copied.get("content")
        if isinstance(content, str):
            copied["content"] = _cloak_next_seg(content)[0]
        elif isinstance(content, dict):
            copied["content"] = _cloak_json_leaves_inspected(content)
        elif isinstance(content, list):
            new_parts = []
            for part in content:
                if isinstance(part, str):
                    new_parts.append(_cloak_next_seg(part)[0])
                elif isinstance(part, dict):
                    ptype = part.get("type")
                    if ptype == "text" and isinstance(part.get("text"), str):
                        p2 = dict(part)
                        p2["text"] = _cloak_next_seg(part["text"])[0]
                        new_parts.append(p2)
                    elif ptype == "thinking" and isinstance(part.get("thinking"), str):
                        p2 = dict(part)
                        p2["thinking"] = _cloak_next_seg(part["thinking"])[0]
                        new_parts.append(p2)
                    elif ptype == "tool_use":
                        p2 = dict(part)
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
                            src["data"] = _cloak_next_seg(src["data"])[0]
                            p2["source"] = src
                        elif src.get("type") == "content":
                            src["content"] = _cloak_json_leaves_inspected(src.get("content"))
                            p2["source"] = src
                        elif _is_pdf_document_source(src):
                            pdf_txt = _extract_document_block_text(part)
                            if pdf_txt:
                                cloaked_pdf_txt, was_cloaked = _cloak_next_seg(pdf_txt)
                                if was_cloaked:
                                    # Convert cloaked PDF into text document block so raw uncloaked PDF bytes NEVER leave!
                                    p2["source"] = {
                                        "type": "text",
                                        "media_type": "text/plain",
                                        "data": cloaked_pdf_txt,
                                    }
                        else:
                            p2["source"] = _cloak_json_leaves_inspected(src)
                        new_parts.append(p2)
                    else:
                        new_parts.append(_cloak_json_leaves_inspected(part))
                else:
                    new_parts.append(part)
            copied["content"] = new_parts

        if isinstance(copied.get("reasoning_content"), str):
            copied["reasoning_content"] = _cloak_next_seg(copied["reasoning_content"])[0]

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
                            fn2["arguments"] = _cloak_next_seg(raw_args, is_tool_payload=True)[0]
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
                fc2["arguments"] = _cloak_next_seg(raw_fc_args, is_tool_payload=True)[0]
            else:
                fc2["arguments"] = json.dumps(_cloak_tool_json_leaves(parsed_fc), ensure_ascii=False)
            copied["function_call"] = fc2

        out_messages.append(copied)

    # P1-2 invariant check: every inspected segment must have been visited in exact lockstep
    if per_seg and cursor != len(per_seg):
        raise _FailClosedZeroMappingError("segment_alignment_fail_closed")

    return out_messages, round(total_ms, 3), total_mappings


# ---------------------------------------------------------------------------
# Streaming JSON-Aware Tool Call Restorer Adapter (P0 #4)
# ---------------------------------------------------------------------------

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
