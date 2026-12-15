"""OpenAI Responses API Proxy Route (`POST /v1/responses` — OpenAI SDK v2, Codex CLI & Agents SDK).

Supports:
- `input` as plain string OR structured item array (`message`, `input_text`, `input_image`, `input_file`,
  `function_call`, `function_call_output`)
- `instructions`, `tools`, `tool_choice`, `previous_response_id` (linked to tenant-scoped SQLite WAL Vault session!)
- `stream: true | false` with authentic OpenAI Responses SSE event lifecycle:
  `response.created`, `response.in_progress`, `response.output_item.added`, `response.content_part.added`,
  `response.output_text.delta`, `response.output_text.done`, `response.content_part.done`,
  `response.function_call_arguments.delta`, `response.function_call_arguments.done`,
  `response.output_item.done`, `response.completed`
- Direct upstream `/v1/responses` passthrough with transparent fallback to `/v1/chat/completions` / local Mock SSE
  when upstream providers do not implement `/v1/responses` (HTTP 404/405/501)
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import sqlite3
import threading
import time
import uuid
from contextlib import closing
from pathlib import Path
from typing import Any, AsyncIterator

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, StreamingResponse

from app.cloak.sse_restorer import StreamRestorer
from app.cloak.vault import SessionVault
from app.config import DATA_DIR, settings
from app.proxy.upstream import UpstreamStreamError
from app.routes.proxy_helpers import (
    VALID_NUMERIC_PROFILES,
    ToolCallStreamRestorerAdapter,
    _FailClosedZeroMappingError,
    _cloak_messages_with_inspected,
    _cloak_tools_and_schema,
    _count_multimodal_images,
    _derive_conversation_session_id,
    _extract_last_user_content,
    _extract_message_inspect_segments,
    _extract_tools_and_schema_segments,
    _safe_float,
    _safe_int,
    _sse_event,
    apply_shadow_mode,
    audit_record_safe,
    detect_encrypted_document_in_messages,
    detect_forged_image_in_messages,
    make_tool_call_restorer,
    resolve_tenant_id,
    resolve_upstream_model,
    restore_text_with_vault,
    restore_tool_arguments,
    restore_tool_calls,
    restore_tool_name,
    sanitize_session_id_header,
)
from app.routes.security import (
    enforce_rate_limit,
    get_client_ip,
    is_loopback_client,
    resolve_effective_image_guard,
    resolve_effective_mode,
    resolve_upstream_override,
    verify_client_auth,
)
from app.schemas import NumericCloakProfile

router = APIRouter()

_RESP_SESSION_TTL_SEC = 7200.0
_RESP_SESSION_MAX_ROWS = 4096


def _response_tenant_ns(request: Request) -> str:
    tenant_id, _ = resolve_tenant_id(request)
    if tenant_id:
        return tenant_id
    if is_loopback_client(request):
        return "loopback"
    client_ip = get_client_ip(request)
    tag = hmac.new(
        settings.session_hmac_secret,
        f"resp-ip:{client_ip}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:16]
    return f"ip_{tag}"


class _ResponseSessionLinkStore:
    """Multi-worker SQLite WAL mapping `response_id -> (tenant_ns, session_id)` for `previous_response_id`."""

    def __init__(self, db_path: Path | None = None) -> None:
        env_db = os.environ.get("PRISM_RESPONSES_DB_PATH", "").strip()
        self.db_path = db_path or (Path(env_db) if env_db else (DATA_DIR / "prismguard_responses.db"))
        self._lock = threading.RLock()
        self._init_db()

    def _connect(self, *, isolation_level: str | None = "") -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0, isolation_level=isolation_level)
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _init_db(self) -> None:
        try:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            with self._lock, closing(self._connect()) as conn:
                cur = conn.execute("PRAGMA journal_mode;").fetchone()
                if not cur or str(cur[0]).lower() != "wal":
                    conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("PRAGMA synchronous=NORMAL;")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS response_sessions (
                        response_id TEXT PRIMARY KEY,
                        tenant_ns TEXT NOT NULL,
                        session_id TEXT NOT NULL,
                        expires_at REAL NOT NULL
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_resp_sess_exp ON response_sessions(expires_at)"
                )
                conn.commit()
        except Exception:
            pass

    def bind(self, response_id: str, tenant_ns: str, session_id: str) -> None:
        now = time.time()
        exp = now + _RESP_SESSION_TTL_SEC
        try:
            with self._lock, closing(self._connect(isolation_level=None)) as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    conn.execute("DELETE FROM response_sessions WHERE expires_at <= ?", (now,))
                    cnt_row = conn.execute("SELECT COUNT(*) FROM response_sessions").fetchone()
                    if cnt_row is not None and int(cnt_row[0]) >= _RESP_SESSION_MAX_ROWS:
                        conn.execute(
                            """
                            DELETE FROM response_sessions
                            WHERE response_id NOT IN (
                                SELECT response_id FROM response_sessions
                                ORDER BY expires_at DESC
                                LIMIT ?
                            )
                            """,
                            (_RESP_SESSION_MAX_ROWS - 1,),
                        )
                    conn.execute(
                        """
                        INSERT INTO response_sessions (response_id, tenant_ns, session_id, expires_at)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(response_id) DO UPDATE SET
                            tenant_ns = excluded.tenant_ns,
                            session_id = excluded.session_id,
                            expires_at = excluded.expires_at
                        """,
                        (response_id, tenant_ns, session_id, exp),
                    )
                    conn.execute("COMMIT")
                except Exception:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK")
                    raise
        except Exception:
            pass

    def resolve(self, response_id: str, tenant_ns: str) -> str | None:
        now = time.time()
        try:
            with self._lock, closing(self._connect()) as conn:
                row = conn.execute(
                    "SELECT tenant_ns, session_id, expires_at FROM response_sessions WHERE response_id = ?",
                    (response_id,),
                ).fetchone()
            if row is None:
                return None
            if float(row[2]) <= now:
                return None
            if str(row[0]) != tenant_ns:
                return None
            return str(row[1])
        except Exception:
            return None


_resp_session_links = _ResponseSessionLinkStore()


def _normalize_responses_input_to_messages(
    raw_input: Any,
    instructions: str | None,
) -> tuple[list[dict[str, Any]], list[tuple[str, int]]]:
    """Convert Responses API `instructions` + `input` into unified messages for inspection/cloaking.

    Returns `(messages, provenance)` where `provenance` helps reconstruct native Responses API `input`
    items when forwarding to native `/v1/responses` upstream.
    """
    messages: list[dict[str, Any]] = []
    provenance: list[tuple[str, int]] = []  # ("instructions" | "input_str" | "input_item", index)

    if isinstance(instructions, str) and instructions.strip():
        messages.append({"role": "system", "content": instructions})
        provenance.append(("instructions", -1))

    if isinstance(raw_input, str):
        messages.append({"role": "user", "content": raw_input})
        provenance.append(("input_str", 0))
        return messages, provenance

    if isinstance(raw_input, list):
        for idx, item in enumerate(raw_input):
            if isinstance(item, str):
                messages.append({"role": "user", "content": item})
                provenance.append(("input_item_str", idx))
            elif isinstance(item, dict):
                itype = str(item.get("type") or "").strip().lower()
                if itype == "function_call_output":
                    out_val = item.get("output", "")
                    out_text = out_val if isinstance(out_val, str) else json.dumps(out_val, ensure_ascii=False)
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": str(item.get("call_id") or f"call_{idx}"),
                            "content": out_text,
                        }
                    )
                    provenance.append(("function_call_output", idx))
                elif itype == "function_call":
                    args = item.get("arguments", "{}")
                    args_str = args if isinstance(args, str) else json.dumps(args, ensure_ascii=False)
                    messages.append(
                        {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": str(item.get("call_id") or item.get("id") or f"call_{idx}"),
                                    "type": "function",
                                    "function": {
                                        "name": str(item.get("name") or ""),
                                        "arguments": args_str,
                                    },
                                }
                            ],
                        }
                    )
                    provenance.append(("function_call", idx))
                elif itype in {"input_text", "input_image", "input_file", "input_audio", "text", "image_url", "file"}:
                    messages.append({"role": "user", "content": [item]})
                    provenance.append(("input_part", idx))
                else:
                    # Standard Responses message item `{"type": "message", "role": "user", "content": ...}`
                    role = str(item.get("role") or "user")
                    if role == "developer":
                        role = "system"
                    messages.append({"role": role, "content": item.get("content", "")})
                    provenance.append(("message_item", idx))
    return messages, provenance


def _translate_responses_tools_to_chat(raw_tools: Any) -> list[dict[str, Any]] | None:
    """Translate Responses API flat function tools into OpenAI Chat Completions `tools[]` format."""
    if not isinstance(raw_tools, list) or not raw_tools:
        return None
    out: list[dict[str, Any]] = []
    for t in raw_tools:
        if not isinstance(t, dict):
            continue
        if t.get("type") == "function" and isinstance(t.get("function"), dict):
            out.append(t)
        elif t.get("type") == "function" and isinstance(t.get("name"), str):
            fn: dict[str, Any] = {"name": t["name"]}
            if isinstance(t.get("description"), str):
                fn["description"] = t["description"]
            if isinstance(t.get("parameters"), dict):
                fn["parameters"] = t["parameters"]
            out.append({"type": "function", "function": fn})
    return out or None


def _translate_responses_messages_to_chat(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Convert normalized Responses API messages (`input_text`/`input_image`/`input_file`) into Chat Completions format."""
    chat_msgs: list[dict[str, Any]] = []
    for m in messages:
        m2 = dict(m)
        content = m2.get("content")
        if isinstance(content, list):
            new_parts: list[Any] = []
            for p in content:
                if isinstance(p, dict):
                    pt = p.get("type")
                    if pt in {"input_text", "output_text"}:
                        new_parts.append({"type": "text", "text": str(p.get("text", ""))})
                    elif pt == "input_image":
                        url = p.get("image_url")
                        if isinstance(url, str):
                            new_parts.append({"type": "image_url", "image_url": {"url": url}})
                        elif isinstance(url, dict):
                            new_parts.append({"type": "image_url", "image_url": url})
                    elif pt == "input_file":
                        f_obj = {k: v for k, v in p.items() if k != "type"}
                        new_parts.append({"type": "file", "file": f_obj})
                    else:
                        new_parts.append(p)
                else:
                    new_parts.append(p)
            # Collapse text-only lists to plain string for broader Chat Completions compatibility
            if new_parts and all(isinstance(x, dict) and x.get("type") == "text" for x in new_parts):
                m2["content"] = "\n".join(str(x.get("text", "")) for x in new_parts)
            else:
                m2["content"] = new_parts
        chat_msgs.append(m2)
    return chat_msgs


def _rebuild_native_responses_payload(
    orig_body: dict[str, Any],
    cloaked_messages: list[dict[str, Any]],
    provenance: list[tuple[str, int]],
    schema_overrides: dict[str, Any],
    upstream_model_id: str,
) -> dict[str, Any]:
    """Reconstruct a cloaked native OpenAI `/v1/responses` JSON payload."""
    payload = dict(orig_body)
    payload["model"] = upstream_model_id

    raw_input = orig_body.get("input")
    rebuilt_items: list[Any] = list(raw_input) if isinstance(raw_input, list) else []
    new_instructions = orig_body.get("instructions")

    for msg, (kind, idx) in zip(cloaked_messages, provenance):
        if kind == "instructions":
            new_instructions = msg.get("content")
        elif kind == "input_str":
            payload["input"] = msg.get("content", "")
        elif kind == "input_item_str" and 0 <= idx < len(rebuilt_items):
            rebuilt_items[idx] = msg.get("content", "")
        elif kind == "function_call_output" and 0 <= idx < len(rebuilt_items):
            it = dict(rebuilt_items[idx])
            it["output"] = msg.get("content", "")
            rebuilt_items[idx] = it
        elif kind == "function_call" and 0 <= idx < len(rebuilt_items):
            it = dict(rebuilt_items[idx])
            tcs = msg.get("tool_calls") or []
            if tcs and isinstance(tcs[0], dict):
                fn = tcs[0].get("function") or {}
                if fn.get("name"):
                    it["name"] = fn["name"]
                if fn.get("arguments") is not None:
                    it["arguments"] = fn["arguments"]
            rebuilt_items[idx] = it
        elif kind == "input_part" and 0 <= idx < len(rebuilt_items):
            c = msg.get("content")
            if isinstance(c, list) and c:
                rebuilt_items[idx] = c[0]
        elif kind == "message_item" and 0 <= idx < len(rebuilt_items):
            it = dict(rebuilt_items[idx])
            it["content"] = msg.get("content", "")
            rebuilt_items[idx] = it

    if new_instructions is not None:
        payload["instructions"] = new_instructions
    if isinstance(raw_input, list):
        payload["input"] = rebuilt_items

    for k in ("tools", "tool_choice", "metadata", "user"):
        if k in schema_overrides:
            payload[k] = schema_overrides[k]
    return payload


def _restore_responses_object(resp_obj: dict[str, Any], vault: SessionVault | None) -> tuple[dict[str, Any], int]:
    """Restore cloaked entities/numbers inside a non-streaming or `response.completed` OpenAI Responses object."""
    if vault is None or not isinstance(resp_obj, dict):
        return resp_obj, 0
    out = json.loads(json.dumps(resp_obj, ensure_ascii=False))
    total = 0

    output_items = out.get("output")
    collected_texts: list[str] = []
    if isinstance(output_items, list):
        for item in output_items:
            if not isinstance(item, dict):
                continue
            itype = item.get("type")
            if itype == "message" and isinstance(item.get("content"), list):
                for part in item["content"]:
                    if isinstance(part, dict) and isinstance(part.get("text"), str):
                        restored, tr = restore_text_with_vault(part["text"], vault)
                        part["text"] = restored
                        total += len(tr)
                        collected_texts.append(restored)
            elif itype == "function_call":
                if isinstance(item.get("name"), str) and item["name"]:
                    r_name, nm_cnt = restore_tool_name(item["name"], vault)
                    item["name"] = r_name
                    total += nm_cnt
                if isinstance(item.get("arguments"), str) and item["arguments"]:
                    r_args, tr = restore_tool_arguments(item["arguments"], vault)
                    item["arguments"] = r_args
                    total += len(tr)
            elif itype == "reasoning" and isinstance(item.get("summary"), list):
                for s_part in item["summary"]:
                    if isinstance(s_part, dict) and isinstance(s_part.get("text"), str):
                        restored, tr = restore_text_with_vault(s_part["text"], vault)
                        s_part["text"] = restored
                        total += len(tr)

    if isinstance(out.get("output_text"), str):
        if collected_texts:
            out["output_text"] = "".join(collected_texts)
        else:
            r_ot, tr = restore_text_with_vault(out["output_text"], vault)
            out["output_text"] = r_ot
            total += len(tr)
    return out, total


def _build_response_shell(
    *,
    response_id: str,
    created_ts: int,
    model: str,
    status: str,
    output: list[dict[str, Any]],
    output_text: str,
    usage: dict[str, Any] | None = None,
    previous_response_id: str | None = None,
) -> dict[str, Any]:
    obj: dict[str, Any] = {
        "id": response_id,
        "object": "response",
        "created_at": created_ts,
        "status": status,
        "model": model,
        "output": output,
        "output_text": output_text,
        "previous_response_id": previous_response_id,
        "error": None,
        "incomplete_details": None,
    }
    if usage is not None:
        obj["usage"] = usage
    return obj


@router.post(
    "/v1/responses",
    dependencies=[Depends(verify_client_auth), Depends(enforce_rate_limit)],
)
async def openai_responses_proxy(request: Request):
    """Inspected & Conformal-Cloaked OpenAI Responses API Proxy (`POST /v1/responses`)."""
    from app.main import get_runtime

    rt = get_runtime()
    pol = settings.get_policy_snapshot()
    try:
        body = await request.json()
        if not isinstance(body, dict):
            raise ValueError("JSON body must be an object")
    except Exception as exc:
        return JSONResponse(
            status_code=400,
            content={"error": {"type": "invalid_request_error", "message": f"Invalid JSON: {exc}"}},
        )

    raw_input = body.get("input")
    if raw_input is None or (not isinstance(raw_input, (str, list))):
        return JSONResponse(
            status_code=400,
            content={"error": {"type": "invalid_request_error", "message": "'input' must be a string or array of items"}},
        )

    instructions = body.get("instructions") if isinstance(body.get("instructions"), str) else None
    stream = bool(body.get("stream", False))
    model = str(body.get("model") or pol.upstream_model)
    prev_resp_id = str(body.get("previous_response_id") or "").strip() or None
    temperature = _safe_float(body.get("temperature"), 0.2) if body.get("temperature") is not None else None
    max_tokens = (
        _safe_int(body.get("max_output_tokens"), 4096)
        if body.get("max_output_tokens") is not None
        else (_safe_int(body.get("max_tokens"), 4096) if body.get("max_tokens") is not None else None)
    )

    unified_messages, provenance = _normalize_responses_input_to_messages(raw_input, instructions)

    # Link `previous_response_id` to its tenant-scoped Vault session_id so multi-turn scale factor k stays locked!
    tenant_ns = _response_tenant_ns(request)
    linked_sid = (
        await asyncio.to_thread(_resp_session_links.resolve, prev_resp_id, tenant_ns)
        if prev_resp_id
        else None
    )
    if linked_sid:
        session_id = linked_sid
    else:
        session_id = _derive_conversation_session_id(request, unified_messages, fallback_prefix="resp")
    safe_session_hdr = sanitize_session_id_header(session_id)

    eff_mode = resolve_effective_mode(request, request.headers.get("x-prismguard-mode"), pol.mode)
    num_prof_hdr = request.headers.get("x-prismguard-numeric-profile")
    eff_num_profile: NumericCloakProfile = (
        num_prof_hdr if num_prof_hdr in VALID_NUMERIC_PROFILES else pol.numeric_cloak_profile  # type: ignore[assignment]
    )
    upstream_hdr = resolve_upstream_override(request, request.headers.get("x-prismguard-upstream"), pol)

    _, last_user_text = _extract_last_user_content(unified_messages)
    eff_img_guard = resolve_effective_image_guard(
        request, request.headers.get("x-prismguard-image-guard"), pol.multimodal_image_guard
    )
    multimodal_img_count = await asyncio.to_thread(_count_multimodal_images, unified_messages)
    shadow_would_override = ""

    # 1. Encrypted PDF / document check (including input_file!)
    enc_doc_reason = await asyncio.to_thread(detect_encrypted_document_in_messages, unified_messages)
    if enc_doc_reason:
        if eff_mode == "shadow":
            shadow_would_override = "BLOCK"
        else:
            req_id = f"req_{uuid.uuid4().hex[:12]}"
            await asyncio.to_thread(
                audit_record_safe,
                rt.audit,
                req_id=req_id,
                session_id=session_id,
                mode=eff_mode,
                action="BLOCK",
                risk_category="encrypted_file_bypass",
                l1_ms=0.2,
                l2_ms=0.0,
                cloak_ms=0.0,
                total_detect_ms=0.2,
                upstream_mode="none (responses encrypted file blocked)",
                prompt_preview=f"[ENCRYPTED FILE] {last_user_text[:120]}",
                cloaked_preview="[BLOCKED AT INGRESS - ENCRYPTED FILE - 0 BYTES EGRESS]",
                hits_summary=[{"category": "encrypted_file_bypass", "text": "", "source": "L1_REGEX"}],
            )
            return JSONResponse(
                status_code=403,
                headers={
                    "X-PrismGuard-Request-Id": req_id,
                    "X-PrismGuard-Decision": "BLOCK",
                    "X-PrismGuard-Mode": eff_mode,
                    "X-PrismGuard-Session": safe_session_hdr,
                    "X-PrismGuard-Detect-Ms": "0.2",
                },
                content={
                    "error": {
                        "type": "prismguard_blocked",
                        "message": enc_doc_reason,
                        "request_id": req_id,
                        "risk_category": "encrypted_file_bypass",
                    }
                },
            )

    # 2. Forged image/audio & metadata stego check
    forged_img_reason = await asyncio.to_thread(
        detect_forged_image_in_messages, unified_messages, l1_scanner=rt.l1
    )
    if forged_img_reason:
        if eff_mode == "shadow":
            shadow_would_override = "BLOCK"
        else:
            req_id = f"req_{uuid.uuid4().hex[:12]}"
            await asyncio.to_thread(
                audit_record_safe,
                rt.audit,
                req_id=req_id,
                session_id=session_id,
                mode=eff_mode,
                action="BLOCK",
                risk_category="encoded_smuggling_bypass",
                l1_ms=0.2,
                l2_ms=0.0,
                cloak_ms=0.0,
                total_detect_ms=0.2,
                upstream_mode="none (responses forged media blocked)",
                prompt_preview=f"[FORGED MEDIA] {last_user_text[:120]}",
                cloaked_preview="[BLOCKED AT INGRESS - FORGED MEDIA - 0 BYTES EGRESS]",
                hits_summary=[{"category": "encoded_smuggling_bypass", "text": "", "source": "L1_REGEX"}],
            )
            return JSONResponse(
                status_code=403,
                headers={
                    "X-PrismGuard-Request-Id": req_id,
                    "X-PrismGuard-Decision": "BLOCK",
                    "X-PrismGuard-Mode": eff_mode,
                    "X-PrismGuard-Session": safe_session_hdr,
                    "X-PrismGuard-Detect-Ms": "0.2",
                },
                content={
                    "error": {
                        "type": "prismguard_blocked",
                        "message": forged_img_reason,
                        "request_id": req_id,
                        "risk_category": "encoded_smuggling_bypass",
                    }
                },
            )

    # 3. Multimodal image/scanned-PDF block guard
    if multimodal_img_count > 0 and eff_img_guard == "block":
        if eff_mode == "shadow":
            shadow_would_override = "BLOCK"
        else:
            req_id = f"req_{uuid.uuid4().hex[:12]}"
            await asyncio.to_thread(
                audit_record_safe,
                rt.audit,
                req_id=req_id,
                session_id=session_id,
                mode=eff_mode,
                action="BLOCK",
                risk_category="multimodal_image_bypass",
                l1_ms=0.05,
                l2_ms=0.0,
                cloak_ms=0.0,
                total_detect_ms=0.05,
                upstream_mode="none (responses multimodal blocked)",
                prompt_preview=f"[MULTIMODAL x{multimodal_img_count}] {last_user_text[:120]}",
                cloaked_preview="[BLOCKED AT INGRESS - MULTIMODAL GUARD - 0 BYTES EGRESS]",
                hits_summary=[{"category": "multimodal_image_bypass", "count": multimodal_img_count}],
            )
            return JSONResponse(
                status_code=403,
                headers={
                    "X-PrismGuard-Request-Id": req_id,
                    "X-PrismGuard-Decision": "BLOCK",
                    "X-PrismGuard-Mode": eff_mode,
                    "X-PrismGuard-Session": safe_session_hdr,
                    "X-PrismGuard-Multimodal-Images": str(multimodal_img_count),
                    "X-PrismGuard-Detect-Ms": "0.05",
                },
                content={
                    "error": {
                        "type": "prismguard_multimodal_blocked",
                        "message": f"多模态图像 Fail-Closed 守卫已拦截 {multimodal_img_count} 张未脱敏图片/扫描件外发（0 字节外发）",
                        "request_id": req_id,
                        "risk_category": "multimodal_image_bypass",
                        "image_count": multimodal_img_count,
                    }
                },
            )

    # 4. Full V4.0 Inspection (isolating `meta_segments` from chat turns + passing `segment_roles`)
    msg_segments: list[str] = []
    msg_roles: list[str] = []
    for m in unified_messages:
        m_role = str(m.get("role") or "user").strip().lower()
        m_segs = _extract_message_inspect_segments(m)
        msg_segments.extend(m_segs)
        msg_roles.extend([m_role] * len(m_segs))
    meta_segments = _extract_tools_and_schema_segments(body)
    inspect_segments = msg_segments + meta_segments

    inspect_res, per_seg = await rt.decision.inspect_many_with_l1_async(
        msg_segments,
        pol,
        eff_mode,
        async_client=rt.upstream.get_async_client(),
        meta_segments=meta_segments,
        segment_roles=msg_roles,
    )
    inspect_res, shadow_would_action = apply_shadow_mode(inspect_res, eff_mode)
    if shadow_would_override and eff_mode == "shadow":
        shadow_would_action = shadow_would_override
    msg_per_seg = per_seg[: len(msg_segments)]
    meta_per_seg = per_seg[len(msg_segments) :]

    eff_upstream = rt.upstream.effective_mode(upstream_hdr)
    response_id = f"resp_{inspect_res.request_id}"

    base_headers: dict[str, str] = {
        "X-PrismGuard-Request-Id": inspect_res.request_id,
        "X-PrismGuard-Decision": inspect_res.action,
        "X-PrismGuard-Mode": inspect_res.mode,
        "X-PrismGuard-Session": safe_session_hdr,
        "X-PrismGuard-Detect-Ms": str(inspect_res.latency.total_detect_ms),
    }
    if multimodal_img_count > 0:
        base_headers["X-PrismGuard-Multimodal-Images"] = str(multimodal_img_count)
    if eff_mode == "shadow":
        base_headers["X-PrismGuard-Shadow"] = "true"
        base_headers["X-PrismGuard-Shadow-Would-Action"] = shadow_would_action or "PASS"

    if inspect_res.action == "BLOCK":
        await asyncio.to_thread(
            audit_record_safe,
            rt.audit,
            req_id=inspect_res.request_id,
            session_id=session_id,
            mode=inspect_res.mode,
            action="BLOCK",
            risk_category=inspect_res.risk_category,
            l1_ms=inspect_res.latency.l1_ms,
            l2_ms=inspect_res.latency.l2_ms,
            cloak_ms=0.0,
            total_detect_ms=inspect_res.latency.total_detect_ms,
            upstream_mode="none (responses blocked)",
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
                    "code": "content_filter_blocked",
                    "message": inspect_res.safe_reason,
                    "request_id": inspect_res.request_id,
                    "risk_category": inspect_res.risk_category,
                }
            },
        )

    # 5. Conformal Cloaking
    forward_messages = [dict(m) for m in unified_messages]
    schema_overrides: dict[str, Any] = {}
    vault_for_restore: SessionVault | None = None
    restorer: StreamRestorer | None = None
    cloaked_preview = last_user_text
    cloak_ms = 0.0

    if inspect_res.action == "CLOAK" and (forward_messages or meta_segments):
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
            msg_cloak_ms = 0.0
            msg_mappings = 0
            if forward_messages and msg_per_seg:
                forward_messages, msg_cloak_ms, msg_mappings = await asyncio.to_thread(
                    _cloak_messages_with_inspected, forward_messages, msg_per_seg, rt, vault, eff_num_profile
                )
            schema_cloak_ms = 0.0
            schema_mappings = 0
            if meta_segments and meta_per_seg:
                schema_overrides, schema_cloak_ms, schema_mappings = await asyncio.to_thread(
                    _cloak_tools_and_schema, body, meta_per_seg, rt, vault, eff_num_profile
                )
            cloak_ms = round(msg_cloak_ms + schema_cloak_ms, 3)
            if (msg_mappings + schema_mappings) == 0:
                raise _FailClosedZeroMappingError(inspect_res.risk_category)
        except _FailClosedZeroMappingError as fc_err:
            inspect_res.action = "BLOCK"
            inspect_res.risk_category = fc_err.risk_category
            base_headers["X-PrismGuard-Decision"] = "BLOCK"
            await asyncio.to_thread(
                audit_record_safe,
                rt.audit,
                req_id=inspect_res.request_id,
                session_id=session_id,
                mode=inspect_res.mode,
                action="BLOCK",
                risk_category=inspect_res.risk_category,
                l1_ms=inspect_res.latency.l1_ms,
                l2_ms=inspect_res.latency.l2_ms,
                cloak_ms=cloak_ms,
                total_detect_ms=inspect_res.latency.total_detect_ms,
                upstream_mode="none (responses fail-closed)",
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
        vault_for_restore = vault
        restorer = StreamRestorer(vault)

    # Bind response_id -> session_id for follow-up `previous_response_id` turns!
    await asyncio.to_thread(_resp_session_links.bind, response_id, tenant_ns, session_id)

    await asyncio.to_thread(
        audit_record_safe,
        rt.audit,
        req_id=inspect_res.request_id,
        session_id=session_id,
        mode=inspect_res.mode,
        action=inspect_res.action,
        risk_category=inspect_res.risk_category,
        l1_ms=inspect_res.latency.l1_ms,
        l2_ms=inspect_res.latency.l2_ms,
        cloak_ms=cloak_ms,
        total_detect_ms=inspect_res.latency.total_detect_ms,
        upstream_mode=f"responses:{eff_upstream}",
        prompt_preview=last_user_text,
        cloaked_preview=cloaked_preview,
        hits_summary=[h.model_dump() for h in inspect_res.hits],
        shadow_would_action=shadow_would_action or None,
    )

    created_ts = int(time.time())
    upstream_model_id = resolve_upstream_model(model, pol.upstream_model)
    chat_messages = _translate_responses_messages_to_chat(forward_messages)
    chat_extra: dict[str, Any] = {}
    chat_tools = _translate_responses_tools_to_chat(schema_overrides.get("tools", body.get("tools")))
    if chat_tools is not None:
        chat_extra["tools"] = chat_tools
    if "tool_choice" in schema_overrides:
        chat_extra["tool_choice"] = schema_overrides["tool_choice"]
    elif body.get("tool_choice") is not None:
        chat_extra["tool_choice"] = body["tool_choice"]
    if body.get("top_p") is not None:
        chat_extra["top_p"] = _safe_float(body.get("top_p"), 1.0)
    if "user" in schema_overrides:
        chat_extra["user"] = schema_overrides["user"]
    elif isinstance(body.get("user"), str):
        chat_extra["user"] = body["user"]

    # Try native upstream POST /v1/responses when in live mode (and not monkey-patched),
    # transparently falling back to translated /v1/chat/completions on HTTP 404/405/501!
    def _is_method_monkeypatched(obj: Any, name: str) -> bool:
        if name not in getattr(obj, "__dict__", {}):
            return False
        inst_val = obj.__dict__[name]
        cls_val = getattr(type(obj), name, None)
        if cls_val is None:
            return True
        return getattr(inst_val, "__func__", None) is not cls_val

    can_try_native_responses = (
        eff_upstream == "live"
        and not _is_method_monkeypatched(rt.upstream, "complete_chat")
        and not _is_method_monkeypatched(rt.upstream, "stream_chat_deltas")
    )

    if can_try_native_responses and not stream:
        native_payload = _rebuild_native_responses_payload(
            body, forward_messages, provenance, schema_overrides, upstream_model_id
        )
        native_payload["stream"] = False
        try:
            client = rt.upstream.get_async_client()
            base_url = settings.policy.upstream_base_url.rstrip("/")
            hdrs = rt.upstream._build_headers(base_url, session_id)
            r_up = await client.post(f"{base_url}/responses", json=native_payload, headers=hdrs)
            if r_up.status_code == 200:
                raw_resp = r_up.json()
                up_resp_id = str(raw_resp.get("id") or response_id)
                await asyncio.to_thread(_resp_session_links.bind, up_resp_id, tenant_ns, session_id)
                restored_obj, total_restores = _restore_responses_object(raw_resp, vault_for_restore)
                if total_restores > 0:
                    await asyncio.to_thread(rt.audit.update_restore_count, inspect_res.request_id, total_restores)
                return JSONResponse(headers=base_headers, content=restored_obj)
            if r_up.status_code not in {404, 405, 501}:
                http_status = r_up.status_code if 400 <= r_up.status_code < 500 else 502
                return JSONResponse(
                    status_code=http_status,
                    headers=base_headers,
                    content={
                        "error": {
                            "type": "prismguard_upstream_error",
                            "code": f"http_{r_up.status_code}",
                            "message": f"Upstream Responses API HTTP {r_up.status_code}",
                            "request_id": inspect_res.request_id,
                        }
                    },
                )
        except Exception:
            # Fall through cleanly to translated /v1/chat/completions
            pass

    if can_try_native_responses and stream:
        native_payload = _rebuild_native_responses_payload(
            body, forward_messages, provenance, schema_overrides, upstream_model_id
        )
        native_payload["stream"] = True
        client = rt.upstream.get_async_client()
        base_url = settings.policy.upstream_base_url.rstrip("/")
        hdrs = rt.upstream._build_headers(base_url, session_id)
        try:
            native_cm = client.stream("POST", f"{base_url}/responses", json=native_payload, headers=hdrs)
            r_up = await native_cm.__aenter__()
        except Exception:
            native_cm = None
            r_up = None

        if r_up is not None and r_up.status_code == 200:
            async def _native_responses_sse_gen() -> AsyncIterator[str]:
                total_restores = 0
                stream_errored = False
                tool_restorers_native: dict[str, ToolCallStreamRestorerAdapter] = {}
                cur_event_name = ""
                data_buf: list[str] = []

                def _item_key(ev_d: dict[str, Any]) -> str:
                    iid = ev_d.get("item_id")
                    if isinstance(iid, str) and iid:
                        return iid
                    return f"idx_{ev_d.get('output_index', 0)}"

                try:
                    async for raw_line in r_up.aiter_lines():
                        if await request.is_disconnected():
                            break
                        if raw_line.startswith("event:"):
                            cur_event_name = raw_line[6:].strip()
                            continue
                        if raw_line.startswith("data:"):
                            data_buf.append(raw_line[5:].strip())
                            continue
                        if raw_line.strip() != "":
                            continue
                        if not data_buf:
                            cur_event_name = ""
                            continue
                        raw_data = "\n".join(data_buf)
                        data_buf = []
                        if raw_data == "[DONE]":
                            yield "data: [DONE]\n\n"
                            cur_event_name = ""
                            continue
                        try:
                            ev_data = json.loads(raw_data)
                        except json.JSONDecodeError:
                            if cur_event_name:
                                yield f"event: {cur_event_name}\ndata: {raw_data}\n\n"
                            else:
                                yield f"data: {raw_data}\n\n"
                            cur_event_name = ""
                            continue

                        ev_type = str(ev_data.get("type") or cur_event_name or "")
                        emit_name = cur_event_name or ev_type or "message"
                        cur_event_name = ""

                        if ev_type == "response.output_text.delta" and isinstance(ev_data.get("delta"), str):
                            if restorer is not None and ev_data["delta"]:
                                out_d, traces = restorer.feed(ev_data["delta"])
                                total_restores += len(traces)
                                if not out_d:
                                    continue
                                ev_data["delta"] = out_d
                            yield _sse_event(emit_name, ev_data)
                            continue

                        if ev_type == "response.output_text.done":
                            if restorer is not None:
                                rem, traces = restorer.flush()
                                total_restores += len(traces)
                                if rem:
                                    yield _sse_event(
                                        "response.output_text.delta",
                                        {
                                            "type": "response.output_text.delta",
                                            "item_id": ev_data.get("item_id", ""),
                                            "output_index": ev_data.get("output_index", 0),
                                            "content_index": ev_data.get("content_index", 0),
                                            "delta": rem,
                                        },
                                    )
                            if vault_for_restore is not None and isinstance(ev_data.get("text"), str):
                                r_txt, tr = restore_text_with_vault(ev_data["text"], vault_for_restore)
                                ev_data["text"] = r_txt
                                _ = tr
                            yield _sse_event(emit_name, ev_data)
                            continue

                        if ev_type == "response.output_item.added" and isinstance(ev_data.get("item"), dict):
                            item = dict(ev_data["item"])
                            if item.get("type") == "function_call":
                                if isinstance(item.get("name"), str):
                                    r_nm, cnt = restore_tool_name(item["name"], vault_for_restore)
                                    item["name"] = r_nm
                                    total_restores += cnt
                                if vault_for_restore is not None:
                                    ikey = str(item.get("id") or f"idx_{ev_data.get('output_index', 0)}")
                                    tool_restorers_native[ikey] = make_tool_call_restorer(vault_for_restore)
                            ev_data["item"] = item
                            yield _sse_event(emit_name, ev_data)
                            continue

                        if ev_type == "response.function_call_arguments.delta" and isinstance(ev_data.get("delta"), str):
                            if vault_for_restore is not None and ev_data["delta"]:
                                ikey = _item_key(ev_data)
                                t_rest = tool_restorers_native.get(ikey)
                                if t_rest is None:
                                    t_rest = make_tool_call_restorer(vault_for_restore)
                                    tool_restorers_native[ikey] = t_rest
                                out_arg, cnt = t_rest.feed(ev_data["delta"])
                                total_restores += cnt
                                if not out_arg:
                                    continue
                                ev_data["delta"] = out_arg
                            yield _sse_event(emit_name, ev_data)
                            continue

                        if ev_type == "response.function_call_arguments.done":
                            ikey = _item_key(ev_data)
                            t_rest = tool_restorers_native.pop(ikey, None)
                            if t_rest is not None:
                                rem_arg, cnt = t_rest.flush()
                                total_restores += cnt
                                if rem_arg:
                                    yield _sse_event(
                                        "response.function_call_arguments.delta",
                                        {
                                            "type": "response.function_call_arguments.delta",
                                            "item_id": ev_data.get("item_id", ""),
                                            "output_index": ev_data.get("output_index", 0),
                                            "delta": rem_arg,
                                        },
                                    )
                            if vault_for_restore is not None and isinstance(ev_data.get("arguments"), str):
                                r_args, _ = restore_tool_arguments(ev_data["arguments"], vault_for_restore)
                                ev_data["arguments"] = r_args
                            yield _sse_event(emit_name, ev_data)
                            continue

                        if ev_type == "response.content_part.done" and isinstance(ev_data.get("part"), dict):
                            part = dict(ev_data["part"])
                            if vault_for_restore is not None and isinstance(part.get("text"), str):
                                part["text"], _ = restore_text_with_vault(part["text"], vault_for_restore)
                            ev_data["part"] = part
                            yield _sse_event(emit_name, ev_data)
                            continue

                        if ev_type == "response.output_item.done" and isinstance(ev_data.get("item"), dict):
                            item = dict(ev_data["item"])
                            if item.get("type") == "function_call":
                                if isinstance(item.get("name"), str):
                                    item["name"], _ = restore_tool_name(item["name"], vault_for_restore)
                                if vault_for_restore is not None and isinstance(item.get("arguments"), str):
                                    item["arguments"], _ = restore_tool_arguments(item["arguments"], vault_for_restore)
                            elif item.get("type") == "message" and isinstance(item.get("content"), list) and vault_for_restore is not None:
                                new_c = []
                                for cp in item["content"]:
                                    if isinstance(cp, dict) and isinstance(cp.get("text"), str):
                                        cp2 = dict(cp)
                                        cp2["text"], _ = restore_text_with_vault(cp2["text"], vault_for_restore)
                                        new_c.append(cp2)
                                    else:
                                        new_c.append(cp)
                                item["content"] = new_c
                            ev_data["item"] = item
                            yield _sse_event(emit_name, ev_data)
                            continue

                        if ev_type == "response.completed" and isinstance(ev_data.get("response"), dict):
                            # Flush any unflushed streaming restorers before emitting response.completed
                            if restorer is not None:
                                rem, traces = restorer.flush()
                                total_restores += len(traces)
                                if rem:
                                    yield _sse_event(
                                        "response.output_text.delta",
                                        {
                                            "type": "response.output_text.delta",
                                            "item_id": f"msg_{inspect_res.request_id}",
                                            "output_index": 0,
                                            "content_index": 0,
                                            "delta": rem,
                                        },
                                    )
                            for ikey, t_rest in list(tool_restorers_native.items()):
                                rem_arg, cnt = t_rest.flush()
                                total_restores += cnt
                                if rem_arg:
                                    yield _sse_event(
                                        "response.function_call_arguments.delta",
                                        {
                                            "type": "response.function_call_arguments.delta",
                                            "item_id": ikey,
                                            "output_index": 0,
                                            "delta": rem_arg,
                                        },
                                    )
                            tool_restorers_native.clear()
                            up_resp_id = str(ev_data["response"].get("id") or response_id)
                            await asyncio.to_thread(_resp_session_links.bind, up_resp_id, tenant_ns, session_id)
                            restored_obj, _ = _restore_responses_object(ev_data["response"], vault_for_restore)
                            ev_data["response"] = restored_obj
                            yield _sse_event(emit_name, ev_data)
                            continue

                        yield _sse_event(emit_name, ev_data)
                except Exception:
                    stream_errored = True
                    yield _sse_event(
                        "error",
                        {
                            "type": "error",
                            "error": {
                                "type": "prismguard_upstream_error",
                                "code": "upstream_stream_interrupted",
                                "message": "Upstream Responses API stream interrupted",
                            },
                        },
                    )
                finally:
                    if native_cm is not None:
                        try:
                            await native_cm.__aexit__(None, None, None)
                        except Exception:
                            pass
                    if not stream_errored and total_restores > 0:
                        try:
                            await asyncio.to_thread(
                                rt.audit.update_restore_count, inspect_res.request_id, total_restores
                            )
                        except Exception:
                            pass

            return StreamingResponse(_native_responses_sse_gen(), media_type="text/event-stream", headers=base_headers)

        if r_up is not None and native_cm is not None:
            status_code = r_up.status_code
            try:
                await native_cm.__aexit__(None, None, None)
            except Exception:
                pass
            if status_code not in {404, 405, 501}:
                http_status = status_code if 400 <= status_code < 500 else 502
                return JSONResponse(
                    status_code=http_status,
                    headers=base_headers,
                    content={
                        "error": {
                            "type": "prismguard_upstream_error",
                            "code": f"http_{status_code}",
                            "message": f"Upstream Responses API HTTP {status_code}",
                            "request_id": inspect_res.request_id,
                        }
                    },
                )

    if stream:
        async def _responses_sse_gen() -> AsyncIterator[str]:
            total_restores = 0
            msg_item_id = f"msg_{inspect_res.request_id}"
            text_started = False
            text_parts: list[str] = []
            tool_items: dict[int, dict[str, Any]] = {}
            tool_restorers: dict[int, ToolCallStreamRestorerAdapter] = {}
            tool_arg_bufs: dict[int, list[str]] = {}
            upstream_usage: dict[str, Any] | None = None
            stream_errored = False

            try:
                # 1. response.created & response.in_progress
                shell_created = _build_response_shell(
                    response_id=response_id,
                    created_ts=created_ts,
                    model=model,
                    status="in_progress",
                    output=[],
                    output_text="",
                    previous_response_id=prev_resp_id,
                )
                yield _sse_event("response.created", {"type": "response.created", "response": shell_created})
                yield _sse_event("response.in_progress", {"type": "response.in_progress", "response": shell_created})

                try:
                    async for ev in rt.upstream.stream_chat_events(
                        chat_messages,
                        model=upstream_model_id,
                        session_id=session_id,
                        upstream_mode_override=upstream_hdr,
                        temperature=temperature,
                        max_tokens=max_tokens,
                        allow_fallback_mock=False,
                        extra_params=chat_extra,
                    ):
                        if await request.is_disconnected():
                            break
                        if ev.type == "content_delta" and ev.text:
                            if restorer is not None:
                                out_txt, traces = restorer.feed(ev.text)
                                total_restores += len(traces)
                            else:
                                out_txt = ev.text
                            if out_txt:
                                if not text_started:
                                    text_started = True
                                    yield _sse_event(
                                        "response.output_item.added",
                                        {
                                            "type": "response.output_item.added",
                                            "output_index": 0,
                                            "item": {
                                                "id": msg_item_id,
                                                "type": "message",
                                                "status": "in_progress",
                                                "role": "assistant",
                                                "content": [],
                                            },
                                        },
                                    )
                                    yield _sse_event(
                                        "response.content_part.added",
                                        {
                                            "type": "response.content_part.added",
                                            "item_id": msg_item_id,
                                            "output_index": 0,
                                            "content_index": 0,
                                            "part": {"type": "output_text", "text": "", "annotations": []},
                                        },
                                    )
                                text_parts.append(out_txt)
                                yield _sse_event(
                                    "response.output_text.delta",
                                    {
                                        "type": "response.output_text.delta",
                                        "item_id": msg_item_id,
                                        "output_index": 0,
                                        "content_index": 0,
                                        "delta": out_txt,
                                    },
                                )
                        elif ev.type == "tool_call_delta" and ev.tool_call is not None:
                            tc = ev.tool_call
                            tc_idx = int(tc.get("index", 0) or 0)
                            fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
                            if tc_idx not in tool_items:
                                call_id = str(tc.get("id") or f"call_{uuid.uuid4().hex[:12]}")
                                item_id = f"fc_{call_id}"
                                raw_name = str(fn.get("name") or "")
                                r_name, nm_cnt = restore_tool_name(raw_name, vault_for_restore)
                                total_restores += nm_cnt
                                out_idx = (1 if text_started else 0) + len(tool_items)
                                tool_items[tc_idx] = {
                                    "id": item_id,
                                    "type": "function_call",
                                    "status": "in_progress",
                                    "call_id": call_id,
                                    "name": r_name,
                                    "arguments": "",
                                    "_output_index": out_idx,
                                }
                                tool_arg_bufs[tc_idx] = []
                                if vault_for_restore is not None:
                                    tool_restorers[tc_idx] = make_tool_call_restorer(vault_for_restore)
                                yield _sse_event(
                                    "response.output_item.added",
                                    {
                                        "type": "response.output_item.added",
                                        "output_index": out_idx,
                                        "item": {
                                            "id": item_id,
                                            "type": "function_call",
                                            "status": "in_progress",
                                            "call_id": call_id,
                                            "name": r_name,
                                            "arguments": "",
                                        },
                                    },
                                )
                            raw_arg = fn.get("arguments")
                            if isinstance(raw_arg, str) and raw_arg:
                                if tc_idx in tool_restorers:
                                    r_arg, cnt = tool_restorers[tc_idx].feed(raw_arg)
                                    total_restores += cnt
                                else:
                                    r_arg = raw_arg
                                if r_arg:
                                    tool_arg_bufs[tc_idx].append(r_arg)
                                    t_meta = tool_items[tc_idx]
                                    yield _sse_event(
                                        "response.function_call_arguments.delta",
                                        {
                                            "type": "response.function_call_arguments.delta",
                                            "item_id": t_meta["id"],
                                            "output_index": t_meta["_output_index"],
                                            "delta": r_arg,
                                        },
                                    )
                        elif ev.type == "usage" and ev.usage is not None:
                            upstream_usage = ev.usage
                except UpstreamStreamError as uerr:
                    stream_errored = True
                    yield _sse_event(
                        "error",
                        {
                            "type": "error",
                            "error": {
                                "type": "prismguard_upstream_error",
                                "code": uerr.reason_code,
                                "message": str(uerr),
                            },
                        },
                    )
                    return

                # Flush restorer buffers
                if restorer is not None:
                    rem, traces = restorer.flush()
                    total_restores += len(traces)
                    if rem:
                        if not text_started:
                            text_started = True
                            yield _sse_event(
                                "response.output_item.added",
                                {
                                    "type": "response.output_item.added",
                                    "output_index": 0,
                                    "item": {
                                        "id": msg_item_id,
                                        "type": "message",
                                        "status": "in_progress",
                                        "role": "assistant",
                                        "content": [],
                                    },
                                },
                            )
                            yield _sse_event(
                                "response.content_part.added",
                                {
                                    "type": "response.content_part.added",
                                    "item_id": msg_item_id,
                                    "output_index": 0,
                                    "content_index": 0,
                                    "part": {"type": "output_text", "text": "", "annotations": []},
                                },
                            )
                        text_parts.append(rem)
                        yield _sse_event(
                            "response.output_text.delta",
                            {
                                "type": "response.output_text.delta",
                                "item_id": msg_item_id,
                                "output_index": 0,
                                "content_index": 0,
                                "delta": rem,
                            },
                        )

                final_output: list[dict[str, Any]] = []
                full_text = "".join(text_parts)
                if text_started:
                    yield _sse_event(
                        "response.output_text.done",
                        {
                            "type": "response.output_text.done",
                            "item_id": msg_item_id,
                            "output_index": 0,
                            "content_index": 0,
                            "text": full_text,
                        },
                    )
                    part_done = {"type": "output_text", "text": full_text, "annotations": []}
                    yield _sse_event(
                        "response.content_part.done",
                        {
                            "type": "response.content_part.done",
                            "item_id": msg_item_id,
                            "output_index": 0,
                            "content_index": 0,
                            "part": part_done,
                        },
                    )
                    msg_item_done = {
                        "id": msg_item_id,
                        "type": "message",
                        "status": "completed",
                        "role": "assistant",
                        "content": [part_done],
                    }
                    yield _sse_event(
                        "response.output_item.done",
                        {"type": "response.output_item.done", "output_index": 0, "item": msg_item_done},
                    )
                    final_output.append(msg_item_done)

                for tc_idx in sorted(tool_items):
                    t_meta = tool_items[tc_idx]
                    if tc_idx in tool_restorers:
                        rem_arg, cnt = tool_restorers[tc_idx].flush()
                        total_restores += cnt
                        if rem_arg:
                            tool_arg_bufs[tc_idx].append(rem_arg)
                            yield _sse_event(
                                "response.function_call_arguments.delta",
                                {
                                    "type": "response.function_call_arguments.delta",
                                    "item_id": t_meta["id"],
                                    "output_index": t_meta["_output_index"],
                                    "delta": rem_arg,
                                },
                            )
                    full_args = "".join(tool_arg_bufs.get(tc_idx, []))
                    yield _sse_event(
                        "response.function_call_arguments.done",
                        {
                            "type": "response.function_call_arguments.done",
                            "item_id": t_meta["id"],
                            "output_index": t_meta["_output_index"],
                            "arguments": full_args,
                        },
                    )
                    fc_done = {
                        "id": t_meta["id"],
                        "type": "function_call",
                        "status": "completed",
                        "call_id": t_meta["call_id"],
                        "name": t_meta["name"],
                        "arguments": full_args,
                    }
                    yield _sse_event(
                        "response.output_item.done",
                        {
                            "type": "response.output_item.done",
                            "output_index": t_meta["_output_index"],
                            "item": fc_done,
                        },
                    )
                    final_output.append(fc_done)

                in_tok = max(1, sum(len(s) for s in inspect_segments) // 2)
                out_tok = max(1, (len(full_text) + sum(len("".join(v)) for v in tool_arg_bufs.values())) // 2)
                usage_obj = (
                    {
                        "input_tokens": int(upstream_usage.get("prompt_tokens", in_tok)),
                        "output_tokens": int(upstream_usage.get("completion_tokens", out_tok)),
                        "total_tokens": int(upstream_usage.get("total_tokens", in_tok + out_tok)),
                    }
                    if upstream_usage
                    else {"input_tokens": in_tok, "output_tokens": out_tok, "total_tokens": in_tok + out_tok}
                )
                completed_resp = _build_response_shell(
                    response_id=response_id,
                    created_ts=created_ts,
                    model=model,
                    status="completed",
                    output=final_output,
                    output_text=full_text,
                    usage=usage_obj,
                    previous_response_id=prev_resp_id,
                )
                yield _sse_event(
                    "response.completed",
                    {"type": "response.completed", "response": completed_resp},
                )
            finally:
                if not stream_errored and total_restores > 0:
                    try:
                        await asyncio.to_thread(rt.audit.update_restore_count, inspect_res.request_id, total_restores)
                    except Exception:
                        pass

        return StreamingResponse(_responses_sse_gen(), media_type="text/event-stream", headers=base_headers)

    # Non-streaming completion via translated /v1/chat/completions or local Mock SSE
    try:
        comp = await rt.upstream.complete_chat_structured(
            chat_messages,
            model=upstream_model_id,
            session_id=session_id,
            upstream_mode_override=upstream_hdr,
            temperature=temperature,
            max_tokens=max_tokens,
            allow_fallback_mock=False,
            extra_params=chat_extra,
        )
    except UpstreamStreamError as uerr:
        http_status = uerr.status_code if (uerr.status_code is not None and 400 <= uerr.status_code < 500) else 502
        return JSONResponse(
            status_code=http_status,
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

    total_restores = 0
    if restorer is not None and comp.content:
        o1, t1 = restorer.feed(comp.content)
        o2, t2 = restorer.flush()
        final_reply = o1 + o2
        total_restores += len(t1) + len(t2)
    else:
        final_reply = comp.content

    restored_tcs, tc_restores = restore_tool_calls(comp.tool_calls, vault_for_restore)
    total_restores += tc_restores
    if total_restores > 0:
        await asyncio.to_thread(rt.audit.update_restore_count, inspect_res.request_id, total_restores)

    output_items: list[dict[str, Any]] = []
    if final_reply or not restored_tcs:
        output_items.append(
            {
                "id": f"msg_{inspect_res.request_id}",
                "type": "message",
                "status": "completed",
                "role": "assistant",
                "content": [{"type": "output_text", "text": final_reply, "annotations": []}],
            }
        )
    for tc in restored_tcs:
        fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
        call_id = str(tc.get("id") or f"call_{uuid.uuid4().hex[:12]}")
        output_items.append(
            {
                "id": f"fc_{call_id}",
                "type": "function_call",
                "status": "completed",
                "call_id": call_id,
                "name": str(fn.get("name") or ""),
                "arguments": str(fn.get("arguments") or "{}"),
            }
        )

    in_tok = max(1, sum(len(s) for s in inspect_segments) // 2)
    out_tok = max(1, (len(final_reply) + len(json.dumps(restored_tcs, ensure_ascii=False))) // 2)
    if comp.usage is not None:
        usage_obj = {
            "input_tokens": int(comp.usage.get("prompt_tokens", in_tok)),
            "output_tokens": int(comp.usage.get("completion_tokens", out_tok)),
            "total_tokens": int(comp.usage.get("total_tokens", in_tok + out_tok)),
        }
    else:
        usage_obj = {"input_tokens": in_tok, "output_tokens": out_tok, "total_tokens": in_tok + out_tok}

    resp_obj = _build_response_shell(
        response_id=response_id,
        created_ts=created_ts,
        model=model,
        status="completed",
        output=output_items,
        output_text=final_reply,
        usage=usage_obj,
        previous_response_id=prev_resp_id,
    )
    return JSONResponse(headers=base_headers, content=resp_obj)
