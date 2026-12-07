"""PrismGuard FastAPI Main Application (V3.0 Round-1 Hardened Universal Integration Edition).

Provides:
- Standard OpenAI-compatible POST /v1/chat/completions (recursive multi-turn + tool_calls cloaking) & GET /v1/models
- Standard Anthropic-compatible POST /v1/messages & POST /v1/messages/count_tokens (recursive tool_use/tool_result cloaking)
- Native MCP Server (Model Context Protocol 2025-03-26 JSON-RPC 2.0) over Streamable HTTP (POST/GET/DELETE /mcp)
- Direct REST APIs: /api/v1/inspect, /api/v1/cloak, /api/v1/restore, /api/engines/status, /api/integrations/snippets
- Hardened local CORS + Origin/Token CSRF guard on admin routes + copy-on-write Policy + Shared SQLite WAL Vault
"""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import json
import re
import sys
import threading
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator
from urllib.parse import urlparse

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from app.cloak.file_gateway import encode_cloaked_download_b64, process_document_cloak
from app.cloak.scaler import ConformalScaler
from app.cloak.sse_restorer import StreamRestorer
from app.cloak.vault import SessionVault, VaultManager
from app.config import BENCHMARKS_DIR, DATA_DIR, DEMO_DIR, FRONTEND_DIST_DIR, REPO_ROOT, RuntimePolicy, settings
from app.engine.decision import PolicyDecisionEngine
from app.engine.kb_store import KnowledgeBaseStore
from app.engine.l1_scanner import L1ScanOutput, L1Scanner
from app.engine.l2_semantic import L2SemanticEngine
from app.engine.oss_detectors import OpenSourceNEREngine
from app.engine.skeleton_arbiter import MonotonicSkeletonArbiter
from app.mcp_server import MCP_PROTOCOL_VERSION, MCP_RESOURCES, MCP_TOOLS, PrismMCPDispatcher
from app.proxy.audit import AuditStore
from app.proxy.upstream import UpstreamProxy, UpstreamStreamError
from app.schemas import (
    ConsoleStreamRequest,
    DirectCloakRequest,
    DirectInspectRequest,
    DirectRestoreRequest,
    DocumentCloakInlineRequest,
    KBCreateRequest,
    NumericCloakProfile,
    PolicyMode,
    PolicyUpdateRequest,
    RestoreTrace,
)


class GatewayRuntime:
    def __init__(self) -> None:
        self.kb = KnowledgeBaseStore()
        self.l1 = L1Scanner(self.kb)
        self.l2 = L2SemanticEngine(self.kb)
        self.oss_ner = OpenSourceNEREngine()
        self.arbiter = MonotonicSkeletonArbiter(settings)
        self.decision = PolicyDecisionEngine(self.l1, self.l2, self.oss_ner, self.arbiter)
        # Enable SQLite WAL shared vault so HTTP gateway, multi-workers, & stdio MCP share sessions!
        self.vaults = VaultManager(shared_db_path=DATA_DIR / "prismguard_vaults.db")
        self.scaler = ConformalScaler()
        self.audit = AuditStore()
        self.upstream = UpstreamProxy(settings)
        self.mcp = PrismMCPDispatcher(self)


_runtime_lock = threading.Lock()
runtime: GatewayRuntime | None = None


def get_runtime() -> GatewayRuntime:
    global runtime
    if runtime is None:
        with _runtime_lock:
            if runtime is None:
                runtime = GatewayRuntime()
    return runtime


@asynccontextmanager
async def lifespan(_app: FastAPI):
    rt = get_runtime()
    await rt.upstream.startup()
    try:
        yield
    finally:
        await rt.upstream.shutdown()


app = FastAPI(
    title="PrismGuard LLM Security Gateway",
    version="3.3.0",
    description="<100ms Semantic-Preserving Conformal-Cloaking Universal AI Security Gateway (OpenAI + Anthropic + MCP + Document/Encrypted/Multimodal Guard)",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins,
    allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$",
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["*"],
    expose_headers=[
        "Mcp-Session-Id",
        "MCP-Protocol-Version",
        "X-PrismGuard-Request-Id",
        "X-PrismGuard-Decision",
        "X-PrismGuard-Mode",
        "X-PrismGuard-Numeric-Profile",
        "X-PrismGuard-Multimodal-Images",
        "X-PrismGuard-Detect-Ms",
        "request-id",
    ],
)


# ---------------------------------------------------------------------------
# Security Guard for Admin/Management & MCP Routes (CSRF + DNS Rebinding + MCP 2025-03-26 Origin MUST)
# ---------------------------------------------------------------------------

_LOCAL_HOSTNAMES = {"localhost", "127.0.0.1", "::1", "testserver"}
_mcp_active_sessions_lock = threading.Lock()
_mcp_active_sessions: set[str] = set()
_VIRTUAL_MODEL_ALIASES = {"prismguard-auto", "gpt-4o", "deepseek-chat", "claude-sonnet-4-5"}
_VALID_NUMERIC_PROFILES = {"auto_intent", "wide_anonymous", "same_magnitude", "tier_symbolic"}


def _is_ip_literal(host: str | None) -> bool:
    if not host:
        return False
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _allowed_origin_hostnames() -> set[str]:
    hosts: set[str] = set(_LOCAL_HOSTNAMES)
    if settings.host and settings.host not in {"0.0.0.0", "::"}:
        hosts.add(settings.host.lower())
    for orig in settings.allowed_origins:
        p = urlparse(orig)
        if p.hostname:
            hosts.add(p.hostname.lower())
    return hosts


def _is_trusted_host(request_host: str) -> bool:
    if not request_host:
        return True
    parsed = urlparse(f"http://{request_host}")
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        return False
    # IP literals cannot be DNS-rebound; explicit allowlist & localhost are always trusted.
    if hostname in _allowed_origin_hostnames() or _is_ip_literal(hostname):
        return True
    return False


def _is_trusted_origin(origin: str, request_host: str) -> bool:
    parsed = urlparse(origin)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return False
    origin_norm = f"{parsed.scheme}://{parsed.netloc}".rstrip("/")
    if origin_norm in settings.allowed_origins:
        return True
    origin_host = (parsed.hostname or "").lower()
    if origin_host in {"localhost", "127.0.0.1", "::1"}:
        return True
    # Direct IP-literal deployment (e.g. http://64.83.34.29:8083) is immune to DNS rebinding
    if _is_ip_literal(origin_host) and parsed.netloc.lower() == request_host.lower():
        return True
    return False


def verify_admin_request(request: Request) -> None:
    """Reject DNS-rebound Hosts and cross-site browser CSRF requests to sensitive management APIs."""
    host = request.headers.get("host", "")
    if host and not _is_trusted_host(host):
        raise HTTPException(status_code=403, detail="Untrusted Host header denied (DNS rebinding protection)")
    origin = request.headers.get("origin")
    if origin and not _is_trusted_origin(origin, host):
        raise HTTPException(status_code=403, detail="Cross-origin management request denied by PrismGuard CSRF guard")
    if settings.admin_token:
        supplied = request.headers.get("x-prismguard-admin-token", "")
        if not hmac.compare_digest(supplied, settings.admin_token):
            raise HTTPException(status_code=401, detail="Missing or invalid X-PrismGuard-Admin-Token")


def verify_mcp_request(request: Request) -> None:
    """Enforce MCP 2025-03-26 Streamable HTTP security requirement: validate Origin & Host headers."""
    host = request.headers.get("host", "")
    if host and not _is_trusted_host(host):
        raise HTTPException(status_code=403, detail="MCP request denied: untrusted Host header (DNS rebinding guard)")
    origin = request.headers.get("origin")
    if origin and not _is_trusted_origin(origin, host):
        raise HTTPException(status_code=403, detail="MCP request denied: untrusted Origin header (MCP 2025-03-26)")
    if request.method == "POST":
        ctype = request.headers.get("content-type", "").lower()
        if ctype and not ctype.startswith("application/json"):
            raise HTTPException(
                status_code=415,
                detail="MCP POST requires Content-Type: application/json",
            )


# ---------------------------------------------------------------------------
# Recursive Message Text Extractor & Full-Structure Cloaker
# (Covers OpenAI content/tool_calls/function_call/reasoning_content +
#  Anthropic content/tool_use.input/tool_result.content/thinking; skips base64 images!)
# ---------------------------------------------------------------------------

class _FailClosedZeroMappingError(Exception):
    def __init__(self, risk_category: str) -> None:
        super().__init__(risk_category)
        self.risk_category = risk_category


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


def _sse_event(event_name: str, data: Any) -> str:
    return f"event: {event_name}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"


# ---------------------------------------------------------------------------
# 1. Health, Policy, Engine Status & Integrations Discovery APIs
# ---------------------------------------------------------------------------

def _resolve_demo_video() -> Path:
    v33 = DEMO_DIR / "PrismGuard_V33_Demo.mp4"
    if v33.is_file():
        return v33
    return DEMO_DIR / "PrismGuard_V31_Demo.mp4"


@app.get("/health")
@app.get("/api/health")
@app.get("/api/v1/health")
def health() -> dict[str, Any]:
    rt = get_runtime()
    pol = settings.get_policy_snapshot()
    demo_file = _resolve_demo_video()
    return {
        "status": "ok",
        "service": "PrismGuard Gateway",
        "version": "3.3.0",
        "mode": pol.mode,
        "upstream_effective_mode": rt.upstream.effective_mode(),
        "kb_entries": len(rt.kb.list_entries()),
        "active_sessions": rt.vaults.active_count(),
        "protocols": [
            "openai:/v1/chat/completions",
            "anthropic:/v1/messages",
            "anthropic:/v1/messages/count_tokens",
            "mcp:/mcp",
            "files:/api/v1/files/cloak",
        ],
        "oss_ner_backend": pol.oss_ner_backend,
        "arbiter_mode": pol.arbiter_mode,
        "numeric_cloak_profile": pol.numeric_cloak_profile,
        "multimodal_image_guard": pol.multimodal_image_guard,
        "file_gateway": True,
        "smuggling_encryption_guard": True,
        "demo_video_available": demo_file.is_file(),
    }


@app.get("/demo/prismguard-v33-demo.mp4")
@app.get("/demo/prismguard-v31-demo.mp4")
def serve_demo_video():
    demo_file = _resolve_demo_video()
    if not demo_file.is_file():
        raise HTTPException(status_code=404, detail="Demo video not available")
    return FileResponse(
        path=str(demo_file),
        media_type="video/mp4",
        filename="PrismGuard_V33_Demo.mp4",
        headers={"Cache-Control": "public, max-age=3600"},
    )


@app.get("/api/policy")
def get_policy() -> dict[str, Any]:
    return settings.public_policy_view()


@app.put("/api/policy", dependencies=[Depends(verify_admin_request)])
def update_policy(req: PolicyUpdateRequest) -> dict[str, Any]:
    updates = req.model_dump(exclude_none=True)
    if updates:
        settings.update_policy(updates)
    return settings.public_policy_view()


@app.get("/api/engines/status")
def engines_status() -> dict[str, Any]:
    rt = get_runtime()
    pol = settings.get_policy_snapshot()
    return {
        "l0_deterministic": {
            "enabled": True,
            "entropy_secret_guard": pol.entropy_secret_guard,
            "validators": [
                "Aho-Corasick C Automaton",
                "GB 11643-1999 MOD 11-2",
                "Luhn + Issuer Prefix Card Checksum",
                "Shannon Entropy Secret Guard",
                "Full Multiline PEM / DSN / JWT Rules",
            ],
        },
        "oss_ner": rt.oss_ner.status(pol.oss_ner_backend),
        "l2_semantic": {
            "enabled": pol.l2_enabled,
            "model": "bge-small-zh-v1.5-int8 (ONNX)",
            "block_sim_threshold": pol.l2_block_sim_threshold,
            "cloak_sim_threshold": pol.l2_cloak_sim_threshold,
        },
        "skeleton_arbiter": {
            "mode": pol.arbiter_mode,
            "monotonic_security": True,
            "zero_exposure_skeleton": True,
            "zero_egress_on_block": True,
            "can_downgrade_l0_lock": False,
        },
        "conformal_cloak": {
            "numeric_cloak_profile": pol.numeric_cloak_profile,
            "supported_profiles": [
                "auto_intent",
                "same_magnitude",
                "tier_symbolic",
                "wide_anonymous",
            ],
            "tier_guard_enabled": True,
            "papillon_symbolic_delegation": True,
        },
        "mcp": {
            "protocol_version": MCP_PROTOCOL_VERSION,
            "http_endpoint": "/mcp",
            "stdio_command": f"{sys.executable} -m app.mcp_server",
            "tools": [
                t["name"]
                for t in MCP_TOOLS
                if (t["name"] != "prism_restore" or settings.mcp_allow_restore_tool)
            ],
            "resources": [r["uri"] for r in MCP_RESOURCES],
            "allowed_roots": [str(p) for p in settings.mcp_allowed_roots],
        },
    }


@app.get("/api/integrations/snippets")
def integration_snippets(request: Request) -> dict[str, Any]:
    pol = settings.get_policy_snapshot()
    base = str(request.base_url).rstrip("/")
    backend_dir = str((REPO_ROOT / "backend").resolve())
    py_exec = sys.executable
    return {
        "base_url": base,
        "mcp_http_url": f"{base}/mcp",
        "openai_base_url": f"{base}/v1",
        "anthropic_base_url": base,
        "tools": [
            {
                "id": "cursor",
                "name": "Cursor / Windsurf",
                "protocol": "MCP Streamable HTTP + OpenAI Proxy",
                "config_file": "~/.cursor/mcp.json",
                "snippet": json.dumps(
                    {"mcpServers": {"prismguard": {"url": f"{base}/mcp"}}},
                    ensure_ascii=False,
                    indent=2,
                ),
                "note": f"也可在 Cursor Settings → Models → Override OpenAI Base URL 填入 {base}/v1 透明接管文本对话与历史 tool_calls/tool_result 递归保形。",
            },
            {
                "id": "claude_code",
                "name": "Claude Code CLI",
                "protocol": "MCP HTTP + Anthropic /v1/messages",
                "config_file": "Shell / claude mcp add",
                "snippet": (
                    f"# 方式 1：挂载原生 MCP 工具（推荐用于安全读文件与脱敏）\n"
                    f"claude mcp add --transport http prismguard \\\n"
                    f"  {base}/mcp\n\n"
                    f"# 方式 2：Anthropic 文本对话与 tool_result 透明保形代理\n"
                    f"export ANTHROPIC_BASE_URL={base}\n"
                    f"export ANTHROPIC_API_KEY=prismguard-local"
                ),
                "note": "支持 POST /v1/messages、POST /v1/messages/count_tokens 与多轮历史/tool_result 递归保形。",
            },
            {
                "id": "claude_desktop",
                "name": "Claude Desktop (本地 stdio MCP)",
                "protocol": "MCP stdio（UTF-8 隔离直连）",
                "config_file": "claude_desktop_config.json",
                "snippet": json.dumps(
                    {
                        "mcpServers": {
                            "prismguard": {
                                "command": py_exec,
                                "args": ["-m", "app.mcp_server"],
                                "cwd": backend_dir,
                                "env": {
                                    "PYTHONPATH": backend_dir,
                                    "PYTHONUTF8": "1",
                                },
                            }
                        }
                    },
                    ensure_ascii=False,
                    indent=2,
                ),
                "note": "完全离线本地进程通信，内置共享 SQLite WAL 保险库与严格文件白名单沙箱（拦截 .env/.git/私钥）。",
            },
            {
                "id": "cherry_studio",
                "name": "Cherry Studio / Chatbox / Cline",
                "protocol": "OpenAI /v1 + Anthropic + MCP",
                "config_file": "模型供应商设置 → 自定义 API 地址",
                "snippet": (
                    f"OpenAI Base URL: {base}/v1\n"
                    f"Anthropic Base URL: {base}\n"
                    f"MCP Streamable HTTP: {base}/mcp\n"
                    f"API Key: prismguard-local"
                ),
                "note": "内置 GET /v1/models 与 POST /v1/messages/count_tokens，主流桌面客户端一键校验通过。",
            },
            {
                "id": "python_sdk",
                "name": "OpenAI / Anthropic Python SDK",
                "protocol": "零侵入替换 base_url",
                "config_file": "任意 Python / Node.js 应用",
                "snippet": (
                    f"from openai import OpenAI\n\n"
                    f"client = OpenAI(\n"
                    f"    base_url=\"{base}/v1\",\n"
                    f"    api_key=\"prismguard-local\",\n"
                    f")\n"
                    f"resp = client.chat.completions.create(\n"
                    f"    model=\"{pol.upstream_model}\",\n"
                    f"    messages=[{{\"role\": \"user\", \"content\": \"慕尼黑星耀能源营收100亿元、成本80亿元，算毛利\"}}],\n"
                    f")\n"
                    f"print(resp.choices[0].message.content)"
                ),
                "note": "原有业务代码一行不动，全历史多轮消息同保险库保形，流式返回毫秒级逆运算还原。",
            },
        ],
    }


# ---------------------------------------------------------------------------
# 2. Native MCP Streamable HTTP Endpoint (MCP 2025-03-26 Compliant)
# ---------------------------------------------------------------------------

@app.get("/mcp", dependencies=[Depends(verify_mcp_request)])
def mcp_discovery(request: Request):
    # Per MCP 2025-03-26 Streamable HTTP spec: servers that do not expose an outbound GET SSE
    # stream MUST return 405 Method Not Allowed when client explicitly asks for text/event-stream!
    accept = request.headers.get("accept", "").lower()
    if "text/event-stream" in accept and "application/json" not in accept:
        return Response(status_code=405, headers={"Allow": "POST, DELETE, OPTIONS"})
    visible_tools = [
        t for t in MCP_TOOLS if (t["name"] != "prism_restore" or settings.mcp_allow_restore_tool)
    ]
    return {
        "name": "prismguard-mcp",
        "version": "3.3.0",
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "transport": "streamable-http",
        "endpoint": "/mcp",
        "tools": visible_tools,
        "resources": MCP_RESOURCES,
    }


@app.delete("/mcp", dependencies=[Depends(verify_mcp_request)])
def mcp_close_session(request: Request):
    sid = request.headers.get("mcp-session-id")
    if sid:
        with _mcp_active_sessions_lock:
            _mcp_active_sessions.discard(sid)
    return Response(status_code=204)


@app.post("/mcp", dependencies=[Depends(verify_mcp_request)])
async def mcp_http_endpoint(request: Request):
    rt = get_runtime()
    try:
        payload = await request.json()
    except Exception as exc:
        return JSONResponse(
            status_code=400,
            content={"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}},
        )

    mcp_session_id = request.headers.get("mcp-session-id") or f"mcps_{uuid.uuid4().hex[:12]}"
    with _mcp_active_sessions_lock:
        if len(_mcp_active_sessions) > 4096:
            _mcp_active_sessions.clear()
        _mcp_active_sessions.add(mcp_session_id)
    headers = {
        "Mcp-Session-Id": mcp_session_id,
        "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
    }

    if isinstance(payload, list):
        if not payload:
            return JSONResponse(
                status_code=400,
                content={"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: empty batch"}},
            )
        responses = []
        for item in payload:
            r = await rt.mcp.handle_message(item)
            if r is not None:
                responses.append(r)
        if not responses:
            return Response(status_code=202, headers=headers)
        return JSONResponse(content=responses, headers=headers)

    resp = await rt.mcp.handle_message(payload)
    if resp is None:
        return Response(status_code=202, headers=headers)
    return JSONResponse(content=resp, headers=headers)


# ---------------------------------------------------------------------------
# 3. Direct V3.0 Inspect / Cloak / Restore REST APIs
# ---------------------------------------------------------------------------

@app.post("/api/v1/inspect")
async def api_v1_inspect(req: DirectInspectRequest) -> dict[str, Any]:
    rt = get_runtime()
    pol = settings.get_policy_snapshot()
    res, _ = await rt.decision.inspect_async(
        req.text,
        pol,
        req.mode,
        arbiter_mode_override=req.arbiter_mode,
        async_client=rt.upstream.get_async_client(),
        simulate_hallucination_unlock=req.simulate_hallucination_unlock,
    )
    return res.model_dump()


@app.post("/api/v1/cloak")
async def api_v1_cloak(req: DirectCloakRequest):
    rt = get_runtime()
    pol = settings.get_policy_snapshot()
    session_id = req.session_id or f"api_{uuid.uuid4().hex[:10]}"
    res, l1_out = await rt.decision.inspect_async(
        req.text, pol, req.mode, async_client=rt.upstream.get_async_client()
    )
    if res.action == "BLOCK":
        return JSONResponse(
            status_code=403,
            content={
                "action": "BLOCK",
                "request_id": res.request_id,
                "risk_category": res.risk_category,
                "egress_bytes": 0,
                "reason": res.safe_reason,
                "arbiter": res.arbiter.model_dump(),
            },
        )
    if res.action == "PASS":
        return {
            "action": "PASS",
            "session_id": session_id,
            "cloaked_text": req.text,
            "scale_factor": None,
            "mappings": [],
            "latency": res.latency.model_dump(),
            "arbiter": res.arbiter.model_dump(),
        }
    eff_num_profile: NumericCloakProfile = req.numeric_profile or pol.numeric_cloak_profile
    try:
        vault = await asyncio.to_thread(rt.vaults.get_or_create, session_id, False, "api")
    except ValueError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    cloak_res = rt.scaler.cloak_text(req.text, l1_out, vault, numeric_profile=eff_num_profile)
    if len(cloak_res.mappings) == 0:
        return JSONResponse(
            status_code=403,
            content={
                "action": "BLOCK",
                "request_id": res.request_id,
                "risk_category": res.risk_category,
                "egress_bytes": 0,
                "reason": "改写机密无明确替换锚点，按 Fail-Closed 阻断外发（0 字节）",
            },
        )
    await asyncio.to_thread(rt.vaults.persist, vault)
    return {
        "action": "CLOAK",
        "session_id": session_id,
        "restore_token": vault.restore_token,
        "cloaked_text": cloak_res.cloaked_text,
        "scale_factor": cloak_res.scale_factor,
        "numeric_profile": cloak_res.numeric_profile,
        "effective_profile": cloak_res.effective_profile,
        "magnitude_tier": cloak_res.magnitude_tier,
        "reporting_intent": cloak_res.reporting_intent,
        "mappings": [m.model_dump() for m in cloak_res.mappings],
        "latency": res.latency.model_dump(),
        "arbiter": res.arbiter.model_dump(),
    }


@app.post("/api/v1/restore", dependencies=[Depends(verify_admin_request)])
async def api_v1_restore(req: DirectRestoreRequest) -> dict[str, Any]:
    rt = get_runtime()
    vault = await asyncio.to_thread(rt.vaults.get, req.session_id)
    if vault is None:
        raise HTTPException(status_code=404, detail=f"Session vault '{req.session_id}' not found")
    # P2-1: Reject direct restore of internal proxy sessions & enforce restore_token across all mcp/api vaults
    if vault.channel == "proxy":
        raise HTTPException(status_code=403, detail="Direct restore of internal proxy session vaults is forbidden")
    if not req.restore_token or not hmac.compare_digest(vault.restore_token, req.restore_token):
        raise HTTPException(status_code=403, detail="Missing or invalid restore_token for session vault")
    restorer = StreamRestorer(vault)
    o1, t1 = restorer.feed(req.text)
    o2, t2 = restorer.flush()
    traces = t1 + t2
    return {
        "session_id": req.session_id,
        "restored_text": o1 + o2,
        "restore_count": len(traces),
        "traces": [t.model_dump() for t in traces],
    }


# ---------------------------------------------------------------------------
# 4. Standard OpenAI-Compatible Proxy: GET /v1/models & POST /v1/chat/completions
# ---------------------------------------------------------------------------

def _serialize_doc_cloak(out) -> JSONResponse | dict[str, Any]:
    if out.action == "BLOCK":
        return JSONResponse(
            status_code=403,
            content={
                "action": "BLOCK",
                "filename": out.filename,
                "file_format": out.file_format,
                "segments_scanned": out.segments_scanned,
                "request_id": out.inspect_result.request_id,
                "risk_category": out.inspect_result.risk_category,
                "egress_bytes": 0,
                "reason": out.inspect_result.safe_reason,
                "preview_original": out.preview_original,
                "preview_cloaked": out.preview_cloaked,
                "latency": out.inspect_result.latency.model_dump(),
                "arbiter": out.inspect_result.arbiter.model_dump(),
            },
        )
    return {
        "action": out.action,
        "filename": out.filename,
        "cloaked_filename": out.cloaked_filename,
        "file_format": out.file_format,
        "segments_scanned": out.segments_scanned,
        "session_id": out.session_id,
        "restore_token": out.restore_token,
        "scale_factor": out.scale_factor,
        "numeric_profile": out.numeric_profile,
        "effective_profile": out.effective_profile,
        "magnitude_tier": out.magnitude_tier,
        "reporting_intent": out.reporting_intent,
        "mapping_count": out.mapping_count,
        "mappings": [m.model_dump() for m in (out.mappings or [])],
        "preview_original": out.preview_original,
        "preview_cloaked": out.preview_cloaked,
        "content_type": out.content_type,
        "cloaked_base64": encode_cloaked_download_b64(out.cloaked_bytes),
        "cloak_ms": out.cloak_ms,
        "latency": out.inspect_result.latency.model_dump(),
        "arbiter": out.inspect_result.arbiter.model_dump(),
    }


@app.post("/api/v1/files/cloak")
async def api_v1_files_cloak(
    file: UploadFile = File(...),
    mode: str | None = Form(default=None),
    numeric_profile: str | None = Form(default=None),
    session_id: str | None = Form(default=None),
):
    rt = get_runtime()
    pol = settings.get_policy_snapshot()
    raw = await file.read()
    mode_ov: PolicyMode | None = mode if mode in {"strict", "smart_cloak"} else None  # type: ignore[assignment]
    prof_ov: NumericCloakProfile | None = (
        numeric_profile if numeric_profile in _VALID_NUMERIC_PROFILES else None  # type: ignore[assignment]
    )

    def _run():
        def _get_vault(sid: str) -> SessionVault:
            return rt.vaults.get_or_create(sid, False, "file")

        out = process_document_cloak(
            filename=file.filename or "document.txt",
            raw_bytes=raw,
            decision_engine=rt.decision,
            scaler=rt.scaler,
            vault_getter=_get_vault,
            policy=pol,
            mode_override=mode_ov,
            numeric_profile=prof_ov,
            session_id=session_id,
        )
        if out.action == "CLOAK" and out.session_id:
            v = rt.vaults.get(out.session_id)
            if v is not None:
                rt.vaults.persist(v)
        rt.audit.record(
            req_id=out.inspect_result.request_id,
            session_id=out.session_id or f"doc_{uuid.uuid4().hex[:8]}",
            mode=out.inspect_result.mode,
            action=out.action,
            risk_category=out.inspect_result.risk_category,
            l1_ms=out.inspect_result.latency.l1_ms,
            l2_ms=out.inspect_result.latency.l2_ms,
            cloak_ms=out.cloak_ms,
            total_detect_ms=out.inspect_result.latency.total_detect_ms,
            upstream_mode=f"file:{out.file_format}",
            prompt_preview=f"[FILE {out.filename}] {out.preview_original[:120]}",
            cloaked_preview=out.preview_cloaked[:160],
            hits_summary=[h.model_dump() for h in out.inspect_result.hits],
        )
        return out

    try:
        out = await asyncio.to_thread(_run)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"文档解析失败: {exc}") from exc
    return _serialize_doc_cloak(out)


@app.post("/api/v1/files/cloak-inline")
async def api_v1_files_cloak_inline(req: DocumentCloakInlineRequest):
    rt = get_runtime()
    pol = settings.get_policy_snapshot()
    raw = req.content_text.encode("utf-8")

    def _run():
        def _get_vault(sid: str) -> SessionVault:
            return rt.vaults.get_or_create(sid, False, "file")

        out = process_document_cloak(
            filename=req.filename,
            raw_bytes=raw,
            decision_engine=rt.decision,
            scaler=rt.scaler,
            vault_getter=_get_vault,
            policy=pol,
            mode_override=req.mode,
            numeric_profile=req.numeric_profile,
            session_id=req.session_id,
        )
        if out.action == "CLOAK" and out.session_id:
            v = rt.vaults.get(out.session_id)
            if v is not None:
                rt.vaults.persist(v)
        return out

    try:
        out = await asyncio.to_thread(_run)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _serialize_doc_cloak(out)


@app.get("/v1/models")
def openai_list_models() -> dict[str, Any]:
    pol = settings.get_policy_snapshot()
    now = int(time.time())
    model_ids = [
        pol.upstream_model,
        "prismguard-auto",
        "gpt-4o",
        "deepseek-chat",
        "claude-sonnet-4-5",
    ]
    seen: set[str] = set()
    data = []
    for mid in model_ids:
        if mid in seen:
            continue
        seen.add(mid)
        data.append({"id": mid, "object": "model", "created": now, "owned_by": "prismguard"})
    return {"object": "list", "data": data}


@app.post("/v1/chat/completions")
async def openai_chat_completions(request: Request):
    rt = get_runtime()
    pol = settings.get_policy_snapshot()
    try:
        body = await request.json()
        if not isinstance(body, dict):
            raise ValueError("JSON body must be an object")
    except Exception as exc:
        return JSONResponse(status_code=400, content={"error": {"type": "invalid_request_error", "message": f"Invalid JSON: {exc}"}})

    messages: list[dict[str, Any]] = body.get("messages") or []
    if not isinstance(messages, list):
        return JSONResponse(status_code=400, content={"error": {"type": "invalid_request_error", "message": "'messages' must be an array"}})

    stream: bool = bool(body.get("stream", False))
    model: str | None = body.get("model") if isinstance(body.get("model"), str) else None
    temperature: float = _safe_float(body.get("temperature"), 0.2)
    max_tokens: int = _safe_int(body.get("max_completion_tokens") if body.get("max_completion_tokens") is not None else body.get("max_tokens"), 4096)

    session_id = request.headers.get("x-prismguard-session") or f"s_{uuid.uuid4().hex[:10]}"
    mode_hdr = request.headers.get("x-prismguard-mode")
    mode_override: PolicyMode | None = mode_hdr if mode_hdr in {"strict", "smart_cloak"} else None
    num_prof_hdr = request.headers.get("x-prismguard-numeric-profile")
    eff_num_profile: NumericCloakProfile = (
        num_prof_hdr if num_prof_hdr in _VALID_NUMERIC_PROFILES else pol.numeric_cloak_profile  # type: ignore[assignment]
    )
    upstream_hdr = request.headers.get("x-prismguard-upstream")

    _, last_user_text = _extract_last_user_content(messages)
    img_guard_hdr = request.headers.get("x-prismguard-image-guard")
    eff_img_guard = img_guard_hdr if img_guard_hdr in {"audit", "block", "allow"} else pol.multimodal_image_guard
    multimodal_img_count = _count_multimodal_images(messages)
    if multimodal_img_count > 0 and eff_img_guard == "block":
        req_id = f"req_{uuid.uuid4().hex[:12]}"
        await asyncio.to_thread(
            rt.audit.record,
            req_id=req_id,
            session_id=session_id,
            mode=mode_override or pol.mode,
            action="BLOCK",
            risk_category="multimodal_image_bypass",
            l1_ms=0.05,
            l2_ms=0.0,
            cloak_ms=0.0,
            total_detect_ms=0.05,
            upstream_mode="none (multimodal image blocked)",
            prompt_preview=f"[MULTIMODAL IMAGE x{multimodal_img_count}] {last_user_text[:120]}",
            cloaked_preview="[BLOCKED AT INGRESS - MULTIMODAL IMAGE GUARD - 0 BYTES EGRESS]",
            hits_summary=[{"category": "multimodal_image_bypass", "count": multimodal_img_count}],
        )
        return JSONResponse(
            status_code=403,
            headers={
                "X-PrismGuard-Request-Id": req_id,
                "X-PrismGuard-Decision": "BLOCK",
                "X-PrismGuard-Mode": mode_override or pol.mode,
                "X-PrismGuard-Multimodal-Images": str(multimodal_img_count),
                "X-PrismGuard-Detect-Ms": "0.05",
            },
            content={
                "error": {
                    "type": "prismguard_multimodal_blocked",
                    "message": f"多模态图像 Fail-Closed 守卫已拦截 {multimodal_img_count} 张未脱敏图片外发（防止截图绕过文本网关，0 字节外发）",
                    "request_id": req_id,
                    "risk_category": "multimodal_image_bypass",
                    "image_count": multimodal_img_count,
                }
            },
        )

    # Inspect EACH message/tool_call turn independently (zero cross-turn public-keyword poisoning!)
    inspect_segments: list[str] = []
    for m in messages:
        if isinstance(m, dict):
            inspect_segments.extend(_extract_message_inspect_segments(m))

    inspect_res, per_seg = await rt.decision.inspect_many_with_l1_async(
        inspect_segments,
        pol,
        mode_override,
        async_client=rt.upstream.get_async_client(),
    )
    eff_upstream = rt.upstream.effective_mode(upstream_hdr)

    base_headers = {
        "X-PrismGuard-Request-Id": inspect_res.request_id,
        "X-PrismGuard-Decision": inspect_res.action,
        "X-PrismGuard-Mode": inspect_res.mode,
        "X-PrismGuard-Detect-Ms": str(inspect_res.latency.total_detect_ms),
    }
    if multimodal_img_count > 0:
        base_headers["X-PrismGuard-Multimodal-Images"] = str(multimodal_img_count)

    if inspect_res.action == "BLOCK":
        await asyncio.to_thread(
            rt.audit.record,
            req_id=inspect_res.request_id,
            session_id=session_id,
            mode=inspect_res.mode,
            action="BLOCK",
            risk_category=inspect_res.risk_category,
            l1_ms=inspect_res.latency.l1_ms,
            l2_ms=inspect_res.latency.l2_ms,
            cloak_ms=0.0,
            total_detect_ms=inspect_res.latency.total_detect_ms,
            upstream_mode="none (blocked)",
            prompt_preview=last_user_text,
            cloaked_preview="[BLOCKED AT INGRESS - 0 BYTES EGRESS]",
            hits_summary=[h.model_dump() for h in inspect_res.hits],
        )
        return JSONResponse(
            status_code=403,
            headers=base_headers,
            content={
                "error": {
                    "type": "prismguard_blocked",
                    "message": inspect_res.safe_reason,
                    "request_id": inspect_res.request_id,
                    "risk_category": inspect_res.risk_category,
                    "latency_ms": inspect_res.latency.model_dump(),
                }
            },
        )

    forward_messages = [dict(m) for m in messages if isinstance(m, dict)]
    restorer: StreamRestorer | None = None
    cloaked_preview = last_user_text
    cloak_ms = 0.0

    if inspect_res.action == "CLOAK" and forward_messages:
        try:
            vault = await asyncio.to_thread(rt.vaults.get_or_create, session_id, False, "proxy")
        except ValueError as exc:
            base_headers["X-PrismGuard-Decision"] = "BLOCK"
            return JSONResponse(
                status_code=403,
                headers=base_headers,
                content={"error": {"type": "prismguard_session_conflict", "message": str(exc)}},
            )
        try:
            forward_messages, cloak_ms, total_mappings = await asyncio.to_thread(
                _cloak_messages_with_inspected, forward_messages, per_seg, rt, vault, eff_num_profile
            )
            if total_mappings == 0:
                raise _FailClosedZeroMappingError(inspect_res.risk_category)
        except _FailClosedZeroMappingError as fc_err:
            inspect_res.action = "BLOCK"
            inspect_res.risk_category = fc_err.risk_category
            base_headers["X-PrismGuard-Decision"] = "BLOCK"
            await asyncio.to_thread(
                rt.audit.record,
                req_id=inspect_res.request_id,
                session_id=session_id,
                mode=inspect_res.mode,
                action="BLOCK",
                risk_category=inspect_res.risk_category,
                l1_ms=inspect_res.latency.l1_ms,
                l2_ms=inspect_res.latency.l2_ms,
                cloak_ms=cloak_ms,
                total_detect_ms=inspect_res.latency.total_detect_ms,
                upstream_mode="none (fail-closed zero-mapping)",
                prompt_preview=last_user_text,
                cloaked_preview="[BLOCKED FAIL-CLOSED - 0 MAPPINGS]",
                hits_summary=[h.model_dump() for h in inspect_res.hits],
            )
            return JSONResponse(
                status_code=403,
                headers=base_headers,
                content={
                    "error": {
                        "type": "prismguard_blocked",
                        "message": "检出无明确替换锚点的改写机密，按 Fail-Closed 升级阻断（外发 0 字节）",
                        "request_id": inspect_res.request_id,
                        "risk_category": inspect_res.risk_category,
                    }
                },
            )
        await asyncio.to_thread(rt.vaults.persist, vault)
        inspect_res.latency.cloak_ms = cloak_ms
        inspect_res.latency.total_detect_ms = round(inspect_res.latency.total_detect_ms + cloak_ms, 3)
        base_headers["X-PrismGuard-Detect-Ms"] = str(inspect_res.latency.total_detect_ms)
        base_headers["X-PrismGuard-Numeric-Profile"] = vault.numeric_profile
        _, cloaked_preview = _extract_last_user_content(forward_messages)
        restorer = StreamRestorer(vault)

    await asyncio.to_thread(
        rt.audit.record,
        req_id=inspect_res.request_id,
        session_id=session_id,
        mode=inspect_res.mode,
        action=inspect_res.action,
        risk_category=inspect_res.risk_category,
        l1_ms=inspect_res.latency.l1_ms,
        l2_ms=inspect_res.latency.l2_ms,
        cloak_ms=cloak_ms,
        total_detect_ms=inspect_res.latency.total_detect_ms,
        upstream_mode=eff_upstream,
        prompt_preview=last_user_text,
        cloaked_preview=cloaked_preview,
        hits_summary=[h.model_dump() for h in inspect_res.hits],
    )

    created_ts = int(time.time())
    resp_model = model or pol.upstream_model
    # P1-3: Map virtual alias models advertised by /v1/models to the real configured live upstream model
    upstream_model_id = (
        pol.upstream_model if (not model or model in _VIRTUAL_MODEL_ALIASES) else model
    )

    if stream:
        async def _openai_sse_gen() -> AsyncIterator[str]:
            total_restores = 0
            # Emit OpenAI-standard initial role delta chunk
            init_chunk = {
                "id": f"chatcmpl-{inspect_res.request_id}",
                "object": "chat.completion.chunk",
                "created": created_ts,
                "model": resp_model,
                "choices": [{"index": 0, "delta": {"role": "assistant", "content": ""}, "finish_reason": None}],
            }
            yield f"data: {json.dumps(init_chunk, ensure_ascii=False)}\n\n"

            try:
                async for delta in rt.upstream.stream_chat_deltas(
                    forward_messages,
                    model=upstream_model_id,
                    session_id=session_id,
                    upstream_mode_override=upstream_hdr,
                    temperature=temperature,
                    max_tokens=max_tokens,
                    allow_fallback_mock=False,
                ):
                    if restorer is not None:
                        out_txt, traces = restorer.feed(delta)
                        total_restores += len(traces)
                    else:
                        out_txt = delta
                    if out_txt:
                        chunk = {
                            "id": f"chatcmpl-{inspect_res.request_id}",
                            "object": "chat.completion.chunk",
                            "created": created_ts,
                            "model": resp_model,
                            "choices": [{"index": 0, "delta": {"content": out_txt}, "finish_reason": None}],
                        }
                        yield f"data: {json.dumps(chunk, ensure_ascii=False)}\n\n"
            except UpstreamStreamError as uerr:
                err_chunk = {
                    "id": f"chatcmpl-{inspect_res.request_id}",
                    "object": "chat.completion.chunk",
                    "created": created_ts,
                    "model": resp_model,
                    "choices": [{"index": 0, "delta": {}, "finish_reason": "error"}],
                    "error": {
                        "type": "prismguard_upstream_error",
                        "code": uerr.reason_code,
                        "message": str(uerr),
                    },
                }
                yield f"data: {json.dumps(err_chunk, ensure_ascii=False)}\n\n"
                yield "data: [DONE]\n\n"
                return

            if restorer is not None:
                rem, traces = restorer.flush()
                total_restores += len(traces)
                if rem:
                    chunk = {
                        "id": f"chatcmpl-{inspect_res.request_id}",
                        "object": "chat.completion.chunk",
                        "created": created_ts,
                        "model": resp_model,
                        "choices": [{"index": 0, "delta": {"content": rem}, "finish_reason": None}],
                    }
                    yield f"data: {json.dumps(chunk, ensure_ascii=False)}\n\n"

            if total_restores > 0:
                await asyncio.to_thread(rt.audit.update_restore_count, inspect_res.request_id, total_restores)

            stop_chunk = {
                "id": f"chatcmpl-{inspect_res.request_id}",
                "object": "chat.completion.chunk",
                "created": created_ts,
                "model": resp_model,
                "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
            }
            yield f"data: {json.dumps(stop_chunk, ensure_ascii=False)}\n\n"
            yield "data: [DONE]\n\n"

        return StreamingResponse(_openai_sse_gen(), media_type="text/event-stream", headers=base_headers)

    try:
        raw_reply = await rt.upstream.complete_chat(
            forward_messages,
            model=upstream_model_id,
            session_id=session_id,
            upstream_mode_override=upstream_hdr,
            temperature=temperature,
            max_tokens=max_tokens,
            allow_fallback_mock=False,
        )
    except UpstreamStreamError as uerr:
        return JSONResponse(
            status_code=502,
            headers=base_headers,
            content={
                "error": {
                    "type": "prismguard_upstream_error",
                    "code": uerr.reason_code,
                    "message": str(uerr),
                    "request_id": inspect_res.request_id,
                }
            },
        )
    if restorer is not None:
        out1, tr1 = restorer.feed(raw_reply)
        out2, tr2 = restorer.flush()
        final_reply = out1 + out2
        await asyncio.to_thread(rt.audit.update_restore_count, inspect_res.request_id, len(tr1) + len(tr2))
    else:
        final_reply = raw_reply

    in_tok = max(1, sum(len(s) for s in inspect_segments) // 2)
    out_tok = max(1, len(final_reply) // 2)
    return JSONResponse(
        headers=base_headers,
        content={
            "id": f"chatcmpl-{inspect_res.request_id}",
            "object": "chat.completion",
            "created": created_ts,
            "model": resp_model,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": final_reply},
                    "finish_reason": "stop",
                }
            ],
            "usage": {"prompt_tokens": in_tok, "completion_tokens": out_tok, "total_tokens": in_tok + out_tok},
            "prismguard": {
                "decision": inspect_res.action,
                "detect_ms": inspect_res.latency.total_detect_ms,
                "cloaked_request_preview": cloaked_preview,
                "arbiter": inspect_res.arbiter.model_dump(),
            },
        },
    )


# ---------------------------------------------------------------------------
# 5. Standard Anthropic Messages API Proxy: /v1/messages & /v1/messages/count_tokens
# ---------------------------------------------------------------------------

@app.post("/v1/messages/count_tokens")
async def anthropic_count_tokens(request: Request):
    try:
        body = await request.json()
        if not isinstance(body, dict):
            raise ValueError("JSON body must be an object")
    except Exception as exc:
        return JSONResponse(status_code=400, content={"type": "error", "error": {"type": "invalid_request_error", "message": str(exc)}})

    segs: list[str] = []
    if body.get("system") is not None:
        _collect_json_strings(body.get("system"), segs)
    for m in body.get("messages") or []:
        if isinstance(m, dict):
            segs.extend(_extract_message_inspect_segments(m))
    est_tokens = max(1, sum(len(s) for s in segs) // 2)
    return {"input_tokens": est_tokens}


@app.post("/v1/messages")
async def anthropic_messages_proxy(request: Request):
    rt = get_runtime()
    pol = settings.get_policy_snapshot()
    try:
        body = await request.json()
        if not isinstance(body, dict):
            raise ValueError("JSON body must be an object")
    except Exception as exc:
        return JSONResponse(status_code=400, content={"type": "error", "error": {"type": "invalid_request_error", "message": f"Invalid JSON: {exc}"}})

    raw_messages = body.get("messages") or []
    if not isinstance(raw_messages, list):
        return JSONResponse(status_code=400, content={"type": "error", "error": {"type": "invalid_request_error", "message": "'messages' must be an array"}})

    raw_system = body.get("system")
    stream: bool = bool(body.get("stream", False))
    model: str = str(body.get("model") or pol.upstream_model)
    temperature: float = _safe_float(body.get("temperature"), 0.2)
    max_tokens: int = _safe_int(body.get("max_tokens"), 1200)

    session_id = request.headers.get("x-prismguard-session") or f"anth_{uuid.uuid4().hex[:10]}"
    mode_hdr = request.headers.get("x-prismguard-mode")
    mode_override: PolicyMode | None = mode_hdr if mode_hdr in {"strict", "smart_cloak"} else None
    num_prof_hdr = request.headers.get("x-prismguard-numeric-profile")
    eff_num_profile: NumericCloakProfile = (
        num_prof_hdr if num_prof_hdr in _VALID_NUMERIC_PROFILES else pol.numeric_cloak_profile  # type: ignore[assignment]
    )
    upstream_hdr = request.headers.get("x-prismguard-upstream")

    unified_messages: list[dict[str, Any]] = []
    if raw_system is not None:
        unified_messages.append({"role": "system", "content": raw_system})
    for m in raw_messages:
        if isinstance(m, dict):
            unified_messages.append({"role": m.get("role", "user"), "content": m.get("content", "")})

    _, last_user_text = _extract_last_user_content(unified_messages)
    img_guard_hdr = request.headers.get("x-prismguard-image-guard")
    eff_img_guard = img_guard_hdr if img_guard_hdr in {"audit", "block", "allow"} else pol.multimodal_image_guard
    multimodal_img_count = _count_multimodal_images(unified_messages)
    if multimodal_img_count > 0 and eff_img_guard == "block":
        req_id = f"req_{uuid.uuid4().hex[:12]}"
        await asyncio.to_thread(
            rt.audit.record,
            req_id=req_id,
            session_id=session_id,
            mode=mode_override or pol.mode,
            action="BLOCK",
            risk_category="multimodal_image_bypass",
            l1_ms=0.05,
            l2_ms=0.0,
            cloak_ms=0.0,
            total_detect_ms=0.05,
            upstream_mode="none (anthropic multimodal image blocked)",
            prompt_preview=f"[MULTIMODAL IMAGE x{multimodal_img_count}] {last_user_text[:120]}",
            cloaked_preview="[BLOCKED AT INGRESS - MULTIMODAL IMAGE GUARD - 0 BYTES EGRESS]",
            hits_summary=[{"category": "multimodal_image_bypass", "count": multimodal_img_count}],
        )
        return JSONResponse(
            status_code=403,
            headers={
                "request-id": req_id,
                "X-PrismGuard-Request-Id": req_id,
                "X-PrismGuard-Decision": "BLOCK",
                "X-PrismGuard-Mode": mode_override or pol.mode,
                "X-PrismGuard-Multimodal-Images": str(multimodal_img_count),
                "X-PrismGuard-Detect-Ms": "0.05",
            },
            content={
                "type": "error",
                "error": {
                    "type": "permission_error",
                    "message": f"[PrismGuard Multimodal BLOCK] 已拦截 {multimodal_img_count} 张未脱敏图片外发（防止截图绕过文本网关，0 字节外发）",
                },
            },
        )

    inspect_segments: list[str] = []
    for m in unified_messages:
        inspect_segments.extend(_extract_message_inspect_segments(m))

    inspect_res, per_seg = await rt.decision.inspect_many_with_l1_async(
        inspect_segments,
        pol,
        mode_override,
        async_client=rt.upstream.get_async_client(),
    )
    eff_upstream = rt.upstream.effective_mode(upstream_hdr)

    base_headers = {
        "request-id": inspect_res.request_id,
        "X-PrismGuard-Request-Id": inspect_res.request_id,
        "X-PrismGuard-Decision": inspect_res.action,
        "X-PrismGuard-Mode": inspect_res.mode,
        "X-PrismGuard-Detect-Ms": str(inspect_res.latency.total_detect_ms),
    }
    if multimodal_img_count > 0:
        base_headers["X-PrismGuard-Multimodal-Images"] = str(multimodal_img_count)

    if inspect_res.action == "BLOCK":
        await asyncio.to_thread(
            rt.audit.record,
            req_id=inspect_res.request_id,
            session_id=session_id,
            mode=inspect_res.mode,
            action="BLOCK",
            risk_category=inspect_res.risk_category,
            l1_ms=inspect_res.latency.l1_ms,
            l2_ms=inspect_res.latency.l2_ms,
            cloak_ms=0.0,
            total_detect_ms=inspect_res.latency.total_detect_ms,
            upstream_mode="none (anthropic blocked)",
            prompt_preview=last_user_text,
            cloaked_preview="[BLOCKED AT INGRESS - 0 BYTES EGRESS]",
            hits_summary=[h.model_dump() for h in inspect_res.hits],
        )
        return JSONResponse(
            status_code=403,
            headers=base_headers,
            content={
                "type": "error",
                "error": {
                    "type": "permission_error",
                    "message": f"[PrismGuard BLOCK] {inspect_res.safe_reason}",
                },
            },
        )

    forward_messages = [dict(m) for m in unified_messages]
    restorer: StreamRestorer | None = None
    cloaked_preview = last_user_text
    cloak_ms = 0.0

    if inspect_res.action == "CLOAK" and forward_messages:
        try:
            vault = await asyncio.to_thread(rt.vaults.get_or_create, session_id, False, "proxy")
        except ValueError as exc:
            base_headers["X-PrismGuard-Decision"] = "BLOCK"
            return JSONResponse(
                status_code=403,
                headers=base_headers,
                content={"error": {"type": "prismguard_session_conflict", "message": str(exc)}},
            )
        try:
            forward_messages, cloak_ms, total_mappings = await asyncio.to_thread(
                _cloak_messages_with_inspected, forward_messages, per_seg, rt, vault, eff_num_profile
            )
            if total_mappings == 0:
                raise _FailClosedZeroMappingError(inspect_res.risk_category)
        except _FailClosedZeroMappingError as fc_err:
            inspect_res.action = "BLOCK"
            inspect_res.risk_category = fc_err.risk_category
            base_headers["X-PrismGuard-Decision"] = "BLOCK"
            await asyncio.to_thread(
                rt.audit.record,
                req_id=inspect_res.request_id,
                session_id=session_id,
                mode=inspect_res.mode,
                action="BLOCK",
                risk_category=inspect_res.risk_category,
                l1_ms=inspect_res.latency.l1_ms,
                l2_ms=inspect_res.latency.l2_ms,
                cloak_ms=cloak_ms,
                total_detect_ms=inspect_res.latency.total_detect_ms,
                upstream_mode="none (anthropic fail-closed)",
                prompt_preview=last_user_text,
                cloaked_preview="[BLOCKED FAIL-CLOSED - 0 MAPPINGS]",
                hits_summary=[h.model_dump() for h in inspect_res.hits],
            )
            return JSONResponse(
                status_code=403,
                headers=base_headers,
                content={
                    "type": "error",
                    "error": {
                        "type": "permission_error",
                        "message": "[PrismGuard BLOCK] 检出无明确替换锚点的改写机密，按 Fail-Closed 阻断外发（0 字节）",
                    },
                },
            )
        await asyncio.to_thread(rt.vaults.persist, vault)
        inspect_res.latency.cloak_ms = cloak_ms
        inspect_res.latency.total_detect_ms = round(inspect_res.latency.total_detect_ms + cloak_ms, 3)
        base_headers["X-PrismGuard-Detect-Ms"] = str(inspect_res.latency.total_detect_ms)
        base_headers["X-PrismGuard-Numeric-Profile"] = vault.numeric_profile
        _, cloaked_preview = _extract_last_user_content(forward_messages)
        restorer = StreamRestorer(vault)

    upstream_messages = [
        {"role": m["role"], "content": _content_to_plain_text(m.get("content", ""))}
        for m in forward_messages
    ]

    await asyncio.to_thread(
        rt.audit.record,
        req_id=inspect_res.request_id,
        session_id=session_id,
        mode=inspect_res.mode,
        action=inspect_res.action,
        risk_category=inspect_res.risk_category,
        l1_ms=inspect_res.latency.l1_ms,
        l2_ms=inspect_res.latency.l2_ms,
        cloak_ms=cloak_ms,
        total_detect_ms=inspect_res.latency.total_detect_ms,
        upstream_mode=f"anthropic:{eff_upstream}",
        prompt_preview=last_user_text,
        cloaked_preview=cloaked_preview,
        hits_summary=[h.model_dump() for h in inspect_res.hits],
    )

    msg_id = f"msg_{inspect_res.request_id}"
    in_tok = max(1, sum(len(s) for s in inspect_segments) // 2)

    if stream:
        async def _anthropic_sse_gen() -> AsyncIterator[str]:
            total_restores = 0
            out_chars = 0
            yield _sse_event(
                "message_start",
                {
                    "type": "message_start",
                    "message": {
                        "id": msg_id,
                        "type": "message",
                        "role": "assistant",
                        "content": [],
                        "model": model,
                        "stop_reason": None,
                        "stop_sequence": None,
                        "usage": {"input_tokens": in_tok, "output_tokens": 0},
                    },
                },
            )
            yield _sse_event(
                "content_block_start",
                {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
            )

            try:
                async for delta in rt.upstream.stream_chat_deltas(
                    upstream_messages,
                    model=pol.upstream_model,
                    session_id=session_id,
                    upstream_mode_override=upstream_hdr,
                    temperature=temperature,
                    max_tokens=max_tokens,
                    allow_fallback_mock=False,
                ):
                    if restorer is not None:
                        out_txt, traces = restorer.feed(delta)
                        total_restores += len(traces)
                    else:
                        out_txt = delta
                    if out_txt:
                        out_chars += len(out_txt)
                        yield _sse_event(
                            "content_block_delta",
                            {
                                "type": "content_block_delta",
                                "index": 0,
                                "delta": {"type": "text_delta", "text": out_txt},
                            },
                        )
            except UpstreamStreamError as uerr:
                yield _sse_event(
                    "error",
                    {
                        "type": "error",
                        "error": {"type": "api_error", "code": uerr.reason_code, "message": str(uerr)},
                    },
                )
                return

            if restorer is not None:
                rem, traces = restorer.flush()
                total_restores += len(traces)
                if rem:
                    out_chars += len(rem)
                    yield _sse_event(
                        "content_block_delta",
                        {
                            "type": "content_block_delta",
                            "index": 0,
                            "delta": {"type": "text_delta", "text": rem},
                        },
                    )

            if total_restores > 0:
                await asyncio.to_thread(rt.audit.update_restore_count, inspect_res.request_id, total_restores)

            yield _sse_event("content_block_stop", {"type": "content_block_stop", "index": 0})
            yield _sse_event(
                "message_delta",
                {
                    "type": "message_delta",
                    "delta": {"stop_reason": "end_turn", "stop_sequence": None},
                    "usage": {"output_tokens": max(1, out_chars // 2)},
                },
            )
            yield _sse_event("message_stop", {"type": "message_stop"})

        return StreamingResponse(_anthropic_sse_gen(), media_type="text/event-stream", headers=base_headers)

    try:
        raw_reply = await rt.upstream.complete_chat(
            upstream_messages,
            model=pol.upstream_model,
            session_id=session_id,
            upstream_mode_override=upstream_hdr,
            temperature=temperature,
            max_tokens=max_tokens,
            allow_fallback_mock=False,
        )
    except UpstreamStreamError as uerr:
        return JSONResponse(
            status_code=502,
            headers=base_headers,
            content={
                "type": "error",
                "error": {"type": "api_error", "code": uerr.reason_code, "message": str(uerr)},
            },
        )
    if restorer is not None:
        o1, t1 = restorer.feed(raw_reply)
        o2, t2 = restorer.flush()
        final_reply = o1 + o2
        await asyncio.to_thread(rt.audit.update_restore_count, inspect_res.request_id, len(t1) + len(t2))
    else:
        final_reply = raw_reply

    # Strict pure Anthropic JSON schema (PrismGuard telemetry lives cleanly in X-PrismGuard-* headers!)
    return JSONResponse(
        headers=base_headers,
        content={
            "id": msg_id,
            "type": "message",
            "role": "assistant",
            "model": model,
            "content": [{"type": "text", "text": final_reply}],
            "stop_reason": "end_turn",
            "stop_sequence": None,
            "usage": {"input_tokens": in_tok, "output_tokens": max(1, len(final_reply) // 2)},
        },
    )


# ---------------------------------------------------------------------------
# 6. 3-Column Console Perspective Stream: POST /api/console/stream
# ---------------------------------------------------------------------------

@app.post("/api/console/stream")
async def console_stream(req: ConsoleStreamRequest):
    rt = get_runtime()
    pol = settings.get_policy_snapshot()
    session_id = req.session_id or f"console_{uuid.uuid4().hex[:8]}"
    http_client = rt.upstream.get_async_client()

    # P0-4: Inspect system_prompt and user prompt independently, keeping BOTH (res, l1_out) pairs!
    sys_raw = (req.system_prompt or "").strip()
    sys_res = None
    l1_sys: L1ScanOutput | None = None
    if sys_raw:
        sys_res, l1_sys = await rt.decision.inspect_async(sys_raw, pol, req.mode, async_client=http_client)
    usr_res, l1_out = await rt.decision.inspect_async(req.prompt, pol, req.mode, async_client=http_client)
    inspect_res = usr_res
    if sys_res is not None:
        if sys_res.action == "BLOCK":
            inspect_res = sys_res
        elif sys_res.action == "CLOAK" and inspect_res.action == "PASS":
            inspect_res = inspect_res.model_copy(update={"action": "CLOAK", "risk_category": sys_res.risk_category})

    eff_upstream = rt.upstream.effective_mode(req.upstream_mode)

    async def _gen() -> AsyncIterator[str]:
        if inspect_res.action == "BLOCK":
            await asyncio.to_thread(
                rt.audit.record,
                req_id=inspect_res.request_id,
                session_id=session_id,
                mode=inspect_res.mode,
                action="BLOCK",
                risk_category=inspect_res.risk_category,
                l1_ms=inspect_res.latency.l1_ms,
                l2_ms=inspect_res.latency.l2_ms,
                cloak_ms=0.0,
                total_detect_ms=inspect_res.latency.total_detect_ms,
                upstream_mode="none (blocked)",
                prompt_preview=req.prompt,
                cloaked_preview="[BLOCKED AT INGRESS - 0 BYTES EGRESS]",
                hits_summary=[h.model_dump() for h in inspect_res.hits],
            )
            yield _sse_event("inspect", inspect_res.model_dump())
            yield _sse_event(
                "blocked",
                {"request_id": inspect_res.request_id, "reason": inspect_res.reason, "egress_bytes": 0},
            )
            yield _sse_event("done", {"request_id": inspect_res.request_id, "restore_count": 0})
            return

        eff_num_profile: NumericCloakProfile = req.numeric_profile or pol.numeric_cloak_profile
        default_sys = (
            "你是企业资深光伏经营与技术分析助手。请基于用户提供的信息进行严谨、简洁的中文分析与数值计算，"
            "保留用户使用的金额单位（如亿元、万元、元/W），给出清晰的分点结论。"
        )
        send_sys = sys_raw or default_sys
        restorer: StreamRestorer | None = None
        cloaked_prompt = req.prompt
        cloak_payload_info: dict[str, Any] = {
            "cloaked_text": req.prompt,
            "scale_factor": None,
            "mappings": [],
            "upstream_mode": eff_upstream,
            "numeric_profile": eff_num_profile,
            "effective_profile": "wide_anonymous",
            "magnitude_tier": "",
            "reporting_intent": False,
        }

        if inspect_res.action == "CLOAK":
            try:
                vault = await asyncio.to_thread(rt.vaults.get_or_create, session_id, False, "proxy")
            except ValueError as exc:
                yield _sse_event("inspect", inspect_res.model_dump())
                yield _sse_event("blocked", {"request_id": inspect_res.request_id, "reason": str(exc), "egress_bytes": 0})
                yield _sse_event("done", {"request_id": inspect_res.request_id, "restore_count": 0})
                return
            fail_closed_zero = False
            cloak_ms_tot = 0.0
            cloak_mappings: list[Any] = []
            scale_factor_out: float | None = None
            effective_profile_out = vault.numeric_profile
            magnitude_tier_out = vault.magnitude_tier
            reporting_intent_out = False

            if sys_raw and sys_res is not None and sys_res.action == "CLOAK" and l1_sys is not None:
                csys = await asyncio.to_thread(
                    rt.scaler.cloak_text,
                    sys_raw,
                    l1_sys,
                    vault,
                    numeric_profile=eff_num_profile,
                    append_delegation_brief=False,
                )
                if len(csys.mappings) == 0:
                    fail_closed_zero = True
                else:
                    send_sys = csys.cloaked_text
                    cloak_ms_tot += csys.cloak_ms
                    scale_factor_out = csys.scale_factor
                    effective_profile_out = csys.effective_profile
                    magnitude_tier_out = csys.magnitude_tier

            if not fail_closed_zero and usr_res.action == "CLOAK":
                cloak_res = await asyncio.to_thread(
                    rt.scaler.cloak_text,
                    req.prompt,
                    l1_out,
                    vault,
                    numeric_profile=eff_num_profile,
                    append_delegation_brief=True,
                )
                if len(cloak_res.mappings) == 0:
                    fail_closed_zero = True
                else:
                    cloaked_prompt = cloak_res.cloaked_text
                    cloak_ms_tot += cloak_res.cloak_ms
                    cloak_mappings = [m.model_dump() for m in cloak_res.mappings]
                    scale_factor_out = cloak_res.scale_factor
                    effective_profile_out = cloak_res.effective_profile
                    magnitude_tier_out = cloak_res.magnitude_tier
                    reporting_intent_out = cloak_res.reporting_intent

            if fail_closed_zero:
                inspect_res.action = "BLOCK"
                inspect_res.reason = "检出无明确替换锚点的改写商密，按 Fail-Closed 升级阻断（0 字节外发）"
                await asyncio.to_thread(
                    rt.audit.record,
                    req_id=inspect_res.request_id,
                    session_id=session_id,
                    mode=inspect_res.mode,
                    action="BLOCK",
                    risk_category=inspect_res.risk_category,
                    l1_ms=inspect_res.latency.l1_ms,
                    l2_ms=inspect_res.latency.l2_ms,
                    cloak_ms=round(cloak_ms_tot, 3),
                    total_detect_ms=inspect_res.latency.total_detect_ms,
                    upstream_mode="none (fail-closed)",
                    prompt_preview=req.prompt,
                    cloaked_preview="[BLOCKED FAIL-CLOSED - 0 MAPPINGS]",
                    hits_summary=[h.model_dump() for h in inspect_res.hits],
                )
                yield _sse_event("inspect", inspect_res.model_dump())
                yield _sse_event(
                    "blocked",
                    {"request_id": inspect_res.request_id, "reason": inspect_res.reason, "egress_bytes": 0},
                )
                yield _sse_event("done", {"request_id": inspect_res.request_id, "restore_count": 0})
                return

            if not sys_raw and effective_profile_out == "tier_symbolic":
                send_sys = (
                    "你是企业资深光伏经营与战略汇报顾问。请严格结合用户报文中的“体量档位”与精确比率"
                    "撰写有区分度的管理层定性评价与建议；凡涉及具体金额处，请严格原样保留形如 [[FIN_1]]、"
                    "[[FIN_DIFF]]、[[FIN_DIFF_WAN]]、[[FIN_INC10]] 的占位符，切勿自行编造数字或改写占位符。"
                )

            await asyncio.to_thread(rt.vaults.persist, vault)
            inspect_res.latency.cloak_ms = round(cloak_ms_tot, 3)
            inspect_res.latency.total_detect_ms = round(inspect_res.latency.total_detect_ms + cloak_ms_tot, 3)
            cloak_payload_info = {
                "cloaked_text": cloaked_prompt,
                "scale_factor": scale_factor_out,
                "mappings": cloak_mappings,
                "upstream_mode": eff_upstream,
                "numeric_profile": eff_num_profile,
                "effective_profile": effective_profile_out,
                "magnitude_tier": magnitude_tier_out,
                "reporting_intent": reporting_intent_out,
            }
            restorer = StreamRestorer(vault)

        messages: list[dict[str, Any]] = [
            {"role": "system", "content": send_sys},
            {"role": "user", "content": cloaked_prompt},
        ]

        await asyncio.to_thread(
            rt.audit.record,
            req_id=inspect_res.request_id,
            session_id=session_id,
            mode=inspect_res.mode,
            action=inspect_res.action,
            risk_category=inspect_res.risk_category,
            l1_ms=inspect_res.latency.l1_ms,
            l2_ms=inspect_res.latency.l2_ms,
            cloak_ms=inspect_res.latency.cloak_ms,
            total_detect_ms=inspect_res.latency.total_detect_ms,
            upstream_mode=eff_upstream,
            prompt_preview=req.prompt,
            cloaked_preview=cloaked_prompt,
            hits_summary=[h.model_dump() for h in inspect_res.hits],
        )

        yield _sse_event("inspect", inspect_res.model_dump())
        yield _sse_event("cloaked_request", cloak_payload_info)

        all_traces: list[RestoreTrace] = []
        raw_chars = 0
        restored_chars = 0
        upstream_t0 = time.perf_counter()
        upstream_status = "ok"
        upstream_error_msg: str | None = None
        try:
            async for raw_delta in rt.upstream.stream_chat_deltas(
                messages,
                session_id=session_id,
                upstream_mode_override=req.upstream_mode,
                max_tokens=6144,
                allow_fallback_mock=False,
            ):
                raw_chars += len(raw_delta)
                yield _sse_event("upstream_chunk", {"delta": raw_delta})
                if restorer is not None:
                    restored_delta, traces = restorer.feed(raw_delta)
                    if traces:
                        all_traces.extend(traces)
                        yield _sse_event("restore_traces", {"traces": [t.model_dump() for t in traces]})
                    if restored_delta:
                        restored_chars += len(restored_delta)
                        yield _sse_event("restored_chunk", {"delta": restored_delta})
                else:
                    restored_chars += len(raw_delta)
                    yield _sse_event("restored_chunk", {"delta": raw_delta})
        except UpstreamStreamError as uerr:
            upstream_status = "error"
            upstream_error_msg = str(uerr)
            yield _sse_event(
                "upstream_error",
                {
                    "request_id": inspect_res.request_id,
                    "code": uerr.reason_code,
                    "message": str(uerr),
                    "reasoning_chars": uerr.reasoning_chars,
                },
            )

        if restorer is not None and upstream_status == "ok":
            rem, traces = restorer.flush()
            if traces:
                all_traces.extend(traces)
                yield _sse_event("restore_traces", {"traces": [t.model_dump() for t in traces]})
            if rem:
                restored_chars += len(rem)
                yield _sse_event("restored_chunk", {"delta": rem})

        if all_traces:
            await asyncio.to_thread(rt.audit.update_restore_count, inspect_res.request_id, len(all_traces))

        upstream_ms = round((time.perf_counter() - upstream_t0) * 1000.0, 2)
        sym_restored = sorted({t.cloaked_text for t in all_traces if t.kind == "symbolic_slot"})
        expected_sym = (
            sorted(restorer.vault.symbolic_slots.keys())
            if (restorer is not None and cloak_payload_info.get("effective_profile") == "tier_symbolic")
            else []
        )
        sym_missing = [s for s in expected_sym if s not in sym_restored]
        if upstream_status == "ok" and expected_sym and not sym_restored:
            upstream_status = "symbolic_slot_ignored"

        yield _sse_event(
            "done",
            {
                "request_id": inspect_res.request_id,
                "restore_count": len(all_traces),
                "upstream_mode": eff_upstream,
                "upstream_status": upstream_status,
                "upstream_error": upstream_error_msg,
                "upstream_ms": upstream_ms,
                "raw_chars": raw_chars,
                "restored_chars": restored_chars,
                "symbolic_slots_expected": expected_sym,
                "symbolic_slots_restored": sym_restored,
                "symbolic_slots_missing": sym_missing,
            },
        )

    return StreamingResponse(_gen(), media_type="text/event-stream")


# ---------------------------------------------------------------------------
# 7. Knowledge Base Hot-Reload API (Protected by Admin CSRF Guard)
# ---------------------------------------------------------------------------

@app.get("/api/kb/entries", dependencies=[Depends(verify_admin_request)])
def list_kb_entries(category: str | None = None) -> dict[str, Any]:
    rt = get_runtime()
    entries = rt.kb.list_entries(category)  # type: ignore[arg-type]
    return {"total": len(entries), "entries": [e.model_dump() for e in entries]}


@app.post("/api/kb/entries", dependencies=[Depends(verify_admin_request)])
def create_kb_entry(req: KBCreateRequest) -> dict[str, Any]:
    rt = get_runtime()
    try:
        entry = rt.kb.add_entry(req.category, req.text, req.note)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    reload_stats = rt.decision.reload_all()
    return {"entry": entry.model_dump(), "reload": reload_stats}


@app.delete("/api/kb/entries/{entry_id}", dependencies=[Depends(verify_admin_request)])
def delete_kb_entry(entry_id: str) -> dict[str, Any]:
    rt = get_runtime()
    ok = rt.kb.delete_entry(entry_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Entry not found")
    reload_stats = rt.decision.reload_all()
    return {"deleted": entry_id, "reload": reload_stats}


@app.post("/api/kb/upload", dependencies=[Depends(verify_admin_request)])
async def upload_kb_file(file: UploadFile = File(...)) -> dict[str, Any]:
    rt = get_runtime()
    raw = await file.read()
    try:
        items = rt.kb.parse_uploaded_bytes(file.filename or "upload.csv", raw)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"解析上传文件失败: {exc}") from exc
    added = rt.kb.add_many(items)
    reload_stats = await asyncio.to_thread(rt.decision.reload_all)
    return {
        "filename": file.filename,
        "parsed_count": len(items),
        "added_count": len(added),
        "added": [e.model_dump() for e in added],
        "reload": reload_stats,
    }


@app.post("/api/kb/reset", dependencies=[Depends(verify_admin_request)])
def reset_kb() -> dict[str, Any]:
    rt = get_runtime()
    rt.kb.reset_defaults()
    reload_stats = rt.decision.reload_all()
    return {"total": len(rt.kb.list_entries()), "reload": reload_stats}


# ---------------------------------------------------------------------------
# 8. Audit & Benchmark APIs
# ---------------------------------------------------------------------------

@app.get("/api/audit/logs", dependencies=[Depends(verify_admin_request)])
def get_audit_logs(limit: int = 40, action: str | None = None) -> dict[str, Any]:
    rt = get_runtime()
    logs = rt.audit.list_logs(limit=min(limit, 200), action=action)
    return {"logs": [l.model_dump() for l in logs]}


@app.get("/api/audit/metrics")
def get_audit_metrics() -> dict[str, Any]:
    rt = get_runtime()
    return rt.audit.get_metrics()


@app.get("/api/benchmark/latest")
def get_benchmark_latest() -> dict[str, Any]:
    report_path = BENCHMARKS_DIR / "report_latest.json"
    if not report_path.exists():
        return {"available": False, "message": "尚未运行 benchmarks/run_eval.py"}
    return json.loads(report_path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# 9. Single-Port Frontend Static Hosting (frontend/dist)
# ---------------------------------------------------------------------------

if FRONTEND_DIST_DIR.exists():
    assets_dir = FRONTEND_DIST_DIR / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}")
    async def serve_spa(full_path: str):
        if (
            full_path.startswith("api/")
            or full_path.startswith("v1/")
            or full_path.startswith("demo/")
            or full_path == "mcp"
            or full_path.startswith("mcp/")
        ):
            raise HTTPException(status_code=404, detail="API route not found")
        # P0-1: Canonical path confinement prevents Windows drive-letter & traversal arbitrary file read!
        dist_root = FRONTEND_DIST_DIR.resolve()
        if full_path:
            if "\x00" in full_path or "\\" in full_path or ":" in full_path:
                raise HTTPException(status_code=403, detail="Forbidden path")
            try:
                raw_p = Path(full_path)
                if raw_p.is_absolute() or ".." in raw_p.parts:
                    raise HTTPException(status_code=403, detail="Forbidden path")
                candidate = (dist_root / full_path).resolve()
                candidate.relative_to(dist_root)
                is_reg = candidate.is_file()
            except HTTPException:
                raise
            except (ValueError, OSError):
                raise HTTPException(status_code=403, detail="Forbidden path")
            if is_reg:
                return FileResponse(str(candidate))
        return FileResponse(str(dist_root / "index.html"))
