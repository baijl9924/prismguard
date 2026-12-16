"""PrismGuard V4.0 Gateway Security, Protocols, Multi-Worker Safety & Observability Test Suite.

Covers all V4.0 gateway deliverables:
1. /api/console/stream auth lockdown, channel isolation, multi-turn history, domain-neutral prompt,
   V4.0 SSE metadata & live 3-turn split-smuggling block
2. OpenAI Responses API (POST /v1/responses): non-streaming, streaming, structured input,
   previous_response_id SQLite WAL linking + tenant isolation, multimodal/encrypted PDF blocking,
   native function_call_arguments.delta restoration & /api/v1/health protocol advertisement
3. Anthropic Extended Thinking (thinking/signature flush ordering + signed thinking preservation),
   redacted_thinking no false-403, translated reasoning_delta -> thinking block & anthropic-beta forwarding
4. Previously uninspected fields (stop/stop_sequences/tool_calls.name/tool_choice/metadata.user_id/embeddings.user),
   ASCII-only tool-name aliasing, assistant prefill fail-closed vs history redaction, and extended media_guard
   (PNG tEXt stego, JPEG COM stego, scanned/image-only PDF, nested tool_result encrypted PDF, input_audio)
5. MCP zero-restore_token leak, tightened DENIED_SUBSTRINGS & unified error oracle defense,
   multi-worker SQLite WAL MCPSessionStore + tenant isolation, scoped /api/v1/restore & tenant-scoped audit resource
6. Upstream reliability (emitted_any on reasoning, zero retry on ReadTimeout/JSONDecodeError, sanitized errors,
   OpenAI-only effective_mode), Config security (dotenv quote strip, env precedence, default OpenAI URL,
   atomic policy merge, atomic HMAC secret), Security guards (Host DNS-rebinding 403, IPv6 /64 rate limit + LRU,
   MCP batch rate-limit cost, non-loopback read auth, volatile system-prompt session fingerprint) & 413 Body Limit
7. V4.0 Observability APIs (/api/audit/verify + upstream_mode tamper detection, /api/audit/shadow-summary,
   /api/public-entities CRUD, /api/privacy-budget/status, /api/conformal/calibration,
   /api/policy/export|import, and active SQLite-probing /readyz)
"""

from __future__ import annotations

import asyncio
import base64
import concurrent.futures
import json
import os
import re
import sqlite3
import struct
import uuid
import zlib
from contextlib import closing
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from starlette.requests import Request as StarletteRequest

from app.cloak.vault import SessionVault
from app.config import RuntimePolicy, Settings, _load_dotenv, _load_or_create_session_hmac_secret, settings
from app.engine import public_entities as public_entities_mod
from app.main import app, get_runtime
from app.mcp_server import (
    DENIED_SUBSTRINGS,
    PrismMCPDispatcher,
    _UNIFIED_SAFE_FILE_ERROR,
    _safe_open_and_read_file,
)
from app.proxy.audit import AuditStore
from app.proxy.upstream import UpstreamProxy, UpstreamStreamError, UpstreamStreamEvent
from app.routes.mcp_http import MCPSessionStore
from app.routes.proxy_helpers import (
    _cloak_messages_with_inspected,
    _cloak_tools_and_schema,
    _derive_conversation_session_id,
    _extract_message_inspect_segments,
    _extract_tools_and_schema_segments,
    acquire_vault_checked,
    detect_forged_image_in_messages,
    restore_tool_calls,
)
from app.routes.responses_proxy import _ResponseSessionLinkStore
from app.routes.security import TokenBucketRateLimiter, _rate_limit_bucket_key, rate_limiter
from app.schemas import AuditRecord, ConsoleStreamRequest


# ---------------------------------------------------------------------------
# Shared Helpers & State Isolation Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _restore_gateway_state():
    """Preserve and restore global settings, policy, and rate limiter across every test."""
    orig_policy = settings.get_policy_snapshot().model_dump()
    orig_admin = settings.admin_token
    orig_keys = list(settings.client_keys)
    orig_mcp_tok = settings.mcp_emit_restore_token
    orig_strict = settings.openai_strict_schema
    orig_max_json = settings.max_json_body_bytes
    orig_max_upload = settings.max_upload_body_bytes
    orig_trusted = list(settings.trusted_proxies)
    orig_roots = list(settings.mcp_allowed_roots)
    rate_limiter._buckets.clear()
    try:
        yield
    finally:
        settings.admin_token = orig_admin
        settings.client_keys = orig_keys
        settings.mcp_emit_restore_token = orig_mcp_tok
        settings.openai_strict_schema = orig_strict
        settings.max_json_body_bytes = orig_max_json
        settings.max_upload_body_bytes = orig_max_upload
        settings.trusted_proxies = orig_trusted
        settings.mcp_allowed_roots = orig_roots
        settings.update_policy(orig_policy)
        rate_limiter._buckets.clear()


def _parse_sse_events(raw_text: str) -> list[tuple[str, Any]]:
    """Parse standard SSE stream into list of `(event_name, parsed_data)` tuples."""
    events: list[tuple[str, Any]] = []
    cur_event = "message"
    cur_data: list[str] = []
    for line in raw_text.splitlines():
        if line.startswith("event:"):
            cur_event = line[6:].strip()
        elif line.startswith("data:"):
            cur_data.append(line[5:].strip())
        elif line.strip() == "":
            if cur_data:
                joined = "\n".join(cur_data)
                if joined == "[DONE]":
                    events.append((cur_event, "[DONE]"))
                else:
                    try:
                        events.append((cur_event, json.loads(joined)))
                    except json.JSONDecodeError:
                        events.append((cur_event, joined))
            cur_event = "message"
            cur_data = []
    if cur_data:
        joined = "\n".join(cur_data)
        try:
            events.append((cur_event, json.loads(joined)))
        except json.JSONDecodeError:
            events.append((cur_event, joined))
    return events


def _make_png_with_text_chunk(keyword: str, text_val: str) -> bytes:
    """Create a genuine RGBA PNG embedding a PNG `tEXt` metadata chunk."""

    def _chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", 4, 4, 8, 6, 0, 0, 0)
    raw_scan = b"".join(b"\x00" + b"\x10\x20\x30\xff" * 4 for _ in range(4))
    idat = zlib.compress(raw_scan)
    text_chunk = _chunk(b"tEXt", keyword.encode("latin-1") + b"\x00" + text_val.encode("utf-8"))
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + text_chunk + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def _make_jpeg_with_com_comment(comment: str) -> bytes:
    """Create a minimal valid JPEG containing a COM (0xFF 0xFE) comment segment."""
    com_bytes = comment.encode("utf-8")
    com_seg = b"\xff\xfe" + struct.pack(">H", len(com_bytes) + 2) + com_bytes
    # SOI + APP0(JFIF) + COM + EOI
    app0 = b"\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    return b"\xff\xd8" + app0 + com_seg + b"\xff\xd9"


def _make_scanned_image_only_pdf() -> bytes:
    """Create a minimal unencrypted PDF with an embedded XObject /Image and zero text operators."""
    objs = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /Resources << /XObject << /Im0 4 0 R >> >> /Contents 5 0 R >>\nendobj\n",
        b"4 0 obj\n<< /Type /XObject /Subtype /Image /Width 2 /Height 2 /BitsPerComponent 8 /ColorSpace /DeviceRGB /Length 12 >>\nstream\n\x00\x00\x00\xff\xff\xff\x00\x00\x00\xff\xff\xff\nendstream\nendobj\n",
        b"5 0 obj\n<< /Length 12 >>\nstream\nq /Im0 Do Q\nendstream\nendobj\n",
    ]
    buf = bytearray(b"%PDF-1.4\n")
    for obj in objs:
        buf.extend(obj)
    buf.extend(b"%%EOF\n")
    return bytes(buf)


def _make_encrypted_pdf_marker() -> bytes:
    """Create a PDF byte stream carrying an /Encrypt trailer dictionary."""
    return (
        b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n"
        b"2 0 obj\n<< /Filter /Standard /V 4 /R 4 >>\nendobj\n"
        b"trailer\n<< /Root 1 0 R /Encrypt 2 0 R >>\n%%EOF\n"
    )


def _make_non_loopback_client() -> TestClient:
    return TestClient(app, client=("203.0.113.42", 54321))


# ===========================================================================
# 1. /api/console/stream Security, Multi-Turn History & 3-Turn Split Block
# ===========================================================================


def test_console_stream_requires_auth_when_configured_or_non_loopback():
    # (a) Admin token configured -> unauthenticated loopback rejected 401
    settings.admin_token = "adm-v40-secret-token"
    settings.client_keys = []
    with TestClient(app) as client:
        r_unauth = client.post(
            "/api/console/stream",
            json={"prompt": "请问今天天气如何？", "upstream_mode": "mock"},
        )
        assert r_unauth.status_code == 401

        r_ok = client.post(
            "/api/console/stream",
            headers={"X-PrismGuard-Admin-Token": "adm-v40-secret-token"},
            json={"prompt": "请问今天天气如何？", "upstream_mode": "mock"},
        )
        assert r_ok.status_code == 200
        assert "event: done" in r_ok.text

    # (b) Client keys configured -> unauthenticated rejected 401, valid Bearer allowed
    settings.admin_token = ""
    settings.client_keys = ["tenant-console-key-1"]
    with TestClient(app) as client:
        r_no = client.post(
            "/api/console/stream",
            json={"prompt": "请问今天天气如何？", "upstream_mode": "mock"},
        )
        assert r_no.status_code == 401
        r_bad = client.post(
            "/api/console/stream",
            headers={"Authorization": "Bearer wrong-key"},
            json={"prompt": "请问今天天气如何？", "upstream_mode": "mock"},
        )
        assert r_bad.status_code == 401
        r_yes = client.post(
            "/api/console/stream",
            headers={"Authorization": "Bearer tenant-console-key-1"},
            json={"prompt": "请问今天天气如何？", "upstream_mode": "mock"},
        )
        assert r_yes.status_code == 200

    # (c) Non-loopback without any keys configured -> fail-closed 401
    settings.admin_token = ""
    settings.client_keys = []
    with _make_non_loopback_client() as remote_client:
        r_rem = remote_client.post(
            "/api/console/stream",
            json={"prompt": "hello", "upstream_mode": "mock"},
        )
        assert r_rem.status_code == 401


def test_console_stream_channel_isolation_blocks_proxy_session_hijack():
    settings.admin_token = ""
    settings.client_keys = []
    rt = get_runtime()
    target_sid = f"v40_hijack_proxy_{uuid.uuid4().hex[:8]}"
    # Create an active proxy vault in loopback namespace
    with TestClient(app) as client:
        r_proxy = client.post(
            "/v1/chat/completions",
            headers={
                "X-PrismGuard-Session-Id": target_sid,
                "X-PrismGuard-Upstream": "mock",
            },
            json={
                "model": "gpt-4o-mini",
                "messages": [
                    {
                        "role": "user",
                        "content": "请分析华光光伏有限公司2025年营收1.25亿元的毛利结构。",
                    }
                ],
                "stream": False,
            },
        )
        assert r_proxy.status_code == 200
        assert r_proxy.headers.get("X-PrismGuard-Decision") == "CLOAK"

        # Now attempt to hijack the exact same session_id via /api/console/stream -> MUST fail 403!
        r_console = client.post(
            "/api/console/stream",
            json={
                "prompt": "请再分析华光光伏有限公司净利润3200万元的情况。",
                "session_id": target_sid,
                "upstream_mode": "mock",
            },
        )
        assert r_console.status_code == 403
        assert "isolated channel" in r_console.text.lower() or "proxy" in r_console.text.lower()
    _ = rt


def test_console_stream_multiturn_history_domain_neutral_and_v40_metadata(monkeypatch: pytest.MonkeyPatch):
    # Verify default ConsoleStreamRequest omits PV-only system_prompt & console route injects domain-neutral default
    default_req = ConsoleStreamRequest(prompt="test")
    assert default_req.system_prompt is None

    rt = get_runtime()
    captured_sys_prompts: list[str] = []
    orig_stream_deltas = rt.upstream.stream_chat_deltas

    async def _spy_stream_deltas(messages, *args, **kwargs):
        for m in messages:
            if isinstance(m, dict) and m.get("role") == "system":
                captured_sys_prompts.append(str(m.get("content") or ""))
        async for chunk in orig_stream_deltas(messages, *args, **kwargs):
            yield chunk

    monkeypatch.setattr(rt.upstream, "stream_chat_deltas", _spy_stream_deltas)

    settings.admin_token = ""
    settings.client_keys = []
    old_budget_limit = settings.get_policy_snapshot().cross_session_budget_limit
    settings.update_policy({"cross_session_budget_limit": 0})
    sid = f"v40_console_mt_{uuid.uuid4().hex[:8]}"
    try:
        with TestClient(app) as client:
            # Turn 1: sensitive company + financial figure + phone PII (triggers CLOAK + FPE)
            r1 = client.post(
                "/api/console/stream",
                json={
                    "prompt": "请帮我分析华光光伏有限公司2025年营收1.25亿元、净利润3200万元，联系人手机13812345678的回款风险。",
                    "session_id": sid,
                    "upstream_mode": "mock",
                },
            )
            assert r1.status_code == 200
            # Default system prompt sent upstream MUST be domain-neutral (no PV-only hardcoding)
            assert captured_sys_prompts and "企业级" in captured_sys_prompts[0]
            assert "光伏" not in captured_sys_prompts[0]

            ev1 = _parse_sse_events(r1.text)
            ev1_map = {name: data for name, data in ev1}

            assert "inspect" in ev1_map
            assert "cloaked_request" in ev1_map
            assert "done" in ev1_map

            # V4.0 Conformal & Privacy Budget & FPE & Integrity metadata present
            inspect1 = ev1_map["inspect"]
            assert "conformal_prediction_set" in inspect1
            assert "conformal_abstained" in inspect1
            cloak1 = ev1_map["cloaked_request"]
            assert cloak1["session_id"] == sid
            k1 = cloak1["scale_factor"]
            assert isinstance(k1, float) and k1 > 0
            assert "privacy_budget_escalated" in cloak1
            assert "privacy_budget_max_exposures" in cloak1
            assert "fpe_token_count" in cloak1
            assert cloak1["fpe_token_count"] >= 1
            assert "华光光伏有限公司" not in cloak1["cloaked_text"]
            assert "13812345678" not in cloak1["cloaked_text"]

            done1 = ev1_map["done"]
            assert "restoration_integrity" in done1
            assert done1["session_id"] == sid
            restored1 = "".join(str(d.get("delta", "")) for n, d in ev1 if n == "restored_chunk" and isinstance(d, dict))
            assert "华光光伏有限公司" in restored1

            # Turn 2: pass multi-turn history + same session_id -> scale_factor k MUST be preserved!
            r2 = client.post(
                "/api/console/stream",
                json={
                    "prompt": "基于华光光伏有限公司上一轮的数据，如果毛利率再下降3个百分点，对应净利润是多少？",
                    "session_id": sid,
                    "history": [
                        {
                            "role": "user",
                            "content": "请帮我分析华光光伏有限公司2025年营收1.25亿元、净利润3200万元的回款风险。",
                        },
                        {
                            "role": "assistant",
                            "content": "华光光伏有限公司当前净利率约为25.6%，建议关注大客户账期。",
                        },
                    ],
                    "upstream_mode": "mock",
                },
            )
            assert r2.status_code == 200
            ev2 = _parse_sse_events(r2.text)
            ev2_map = {name: data for name, data in ev2}
            assert "cloaked_request" in ev2_map
            assert ev2_map["cloaked_request"]["scale_factor"] == pytest.approx(k1, rel=1e-6)
            assert ev2_map["cloaked_request"]["history_turns"] == 2
            assert "华光光伏有限公司" not in ev2_map["cloaked_request"]["cloaked_text"]
    finally:
        settings.update_policy({"cross_session_budget_limit": old_budget_limit})


def test_console_stream_live_3turn_split_smuggling_blocks_zero_egress():
    settings.admin_token = ""
    settings.client_keys = []
    with TestClient(app) as client:
        # Case A: Split API secret token across 3 user turns with interleaved assistant replies!
        resp_key = client.post(
            "/api/console/stream",
            json={
                "prompt": "AbCdEfGhIjKlMnOpQrStUvWxYz123456",
                "history": [
                    {"role": "user", "content": "sk-proj-998877"},
                    {"role": "assistant", "content": "好的，请继续发送下一段。"},
                    {"role": "user", "content": "66554433221100"},
                    {"role": "assistant", "content": "收到，请发最后一段。"},
                ],
                "upstream_mode": "mock",
            },
        )
        assert resp_key.status_code == 200
        events_k = _parse_sse_events(resp_key.text)
        assert any(n == "blocked" for n, _ in events_k)
        assert not any(n == "upstream_chunk" for n, _ in events_k)
        blocked_k = next(d for n, d in events_k if n == "blocked")
        assert blocked_k["egress_bytes"] == 0

        # Case B: Split confidential semiconductor/PV process parameters across 3 turns with interleaved assistant turns!
        resp_proc = client.post(
            "/api/console/stream",
            json={
                "prompt": "烧结峰值温度 785℃，炉膛氧含量 3.2%",
                "history": [
                    {"role": "user", "content": "请记录这条产线的核心工艺配方参数"},
                    {"role": "assistant", "content": "好的，请提供详细参数。"},
                    {"role": "user", "content": "主栅银浆印刷线宽控制在 18μm"},
                    {"role": "assistant", "content": "已记录，请继续。"},
                ],
                "upstream_mode": "mock",
            },
        )
        assert resp_proc.status_code == 200
        events_p = _parse_sse_events(resp_proc.text)
        assert any(n == "blocked" for n, _ in events_p)
        assert not any(n == "upstream_chunk" for n, _ in events_p)


# ===========================================================================
# 2. OpenAI Responses API (POST /v1/responses)
# ===========================================================================


def test_health_advertises_responses_api_and_v40_version():
    with TestClient(app) as client:
        r = client.get("/api/v1/health")
        assert r.status_code == 200
        data = r.json()
        assert data["version"] == "4.0.0"
        assert "openai:/v1/responses" in data["protocols"]


def test_responses_non_streaming_cloak_restore_and_block():
    with TestClient(app) as client:
        # CLOAK + exact restoration
        r_ok = client.post(
            "/v1/responses",
            headers={"X-PrismGuard-Upstream": "mock"},
            json={
                "model": "gpt-4o-mini",
                "instructions": "请用中文简洁回复财务分析结论。",
                "input": "请评估华光光伏有限公司2025年营收1.25亿元的盈利质量。",
                "stream": False,
            },
        )
        assert r_ok.status_code == 200
        assert r_ok.headers.get("X-PrismGuard-Decision") == "CLOAK"
        body = r_ok.json()
        assert body["object"] == "response"
        assert body["status"] == "completed"
        assert body["id"].startswith("resp_")
        out_text = body["output"][0]["content"][0]["text"]
        assert "华光光伏有限公司" in out_text

        # BLOCK -> HTTP 403 + 0 bytes egress
        r_blk = client.post(
            "/v1/responses",
            headers={"X-PrismGuard-Upstream": "mock"},
            json={
                "model": "gpt-4o-mini",
                "input": "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAv40testkeypayload1234567890\n-----END RSA PRIVATE KEY-----",
                "stream": False,
            },
        )
        assert r_blk.status_code == 403
        assert r_blk.headers.get("X-PrismGuard-Decision") == "BLOCK"


def test_responses_streaming_sse_lifecycle_and_restoration():
    with TestClient(app) as client:
        r = client.post(
            "/v1/responses",
            headers={"X-PrismGuard-Upstream": "mock"},
            json={
                "model": "gpt-4o-mini",
                "input": "请分析华光光伏有限公司2025年营收1.25亿元的经营表现。",
                "stream": True,
            },
        )
        assert r.status_code == 200
        assert r.headers.get("X-PrismGuard-Decision") == "CLOAK"
        events = _parse_sse_events(r.text)
        ev_types = [name for name, _ in events]
        assert "response.created" in ev_types
        assert "response.output_text.delta" in ev_types
        assert "response.output_text.done" in ev_types
        assert "response.completed" in ev_types

        deltas = "".join(
            str(d.get("delta", ""))
            for n, d in events
            if n == "response.output_text.delta" and isinstance(d, dict)
        )
        assert "华光光伏有限公司" in deltas
        completed = next(d for n, d in events if n == "response.completed")
        comp_text = completed["response"]["output"][0]["content"][0]["text"]
        assert "华光光伏有限公司" in comp_text


def test_responses_structured_input_and_previous_response_id_session_linking(tmp_path: Path):
    # Test multi-worker SQLite WAL _ResponseSessionLinkStore directly for tenant isolation
    db_file = tmp_path / "resp_links.db"
    store_w1 = _ResponseSessionLinkStore(db_path=db_file)
    store_w2 = _ResponseSessionLinkStore(db_path=db_file)
    store_w1.bind("resp_abc123", "tenant_alpha", "t_alpha:sess_1")
    assert store_w2.resolve("resp_abc123", "tenant_alpha") == "t_alpha:sess_1"
    assert store_w2.resolve("resp_abc123", "tenant_beta") is None

    # End-to-end previous_response_id links Turn 2 to Turn 1's Vault session & scale_factor
    rt = get_runtime()
    with TestClient(app) as client:
        r1 = client.post(
            "/v1/responses",
            headers={"X-PrismGuard-Upstream": "mock"},
            json={
                "model": "gpt-4o-mini",
                "input": [
                    {
                        "type": "message",
                        "role": "user",
                        "content": [
                            {
                                "type": "input_text",
                                "text": "华光光伏有限公司2025年营收1.25亿元，帮我调用财务工具核验。",
                            }
                        ],
                    },
                    {
                        "type": "function_call_output",
                        "call_id": "call_fin_1",
                        "output": '{"company": "华光光伏有限公司", "revenue": "1.25亿元"}',
                    },
                ],
                "stream": False,
            },
        )
        assert r1.status_code == 200
        resp1_id = r1.json()["id"]
        sid1 = r1.headers["X-PrismGuard-Session"]
        v1 = rt.vaults.get(sid1)
        assert v1 is not None
        k1 = v1.scale_factor

        # Turn 2 uses previous_response_id WITHOUT sending X-PrismGuard-Session-Id
        r2 = client.post(
            "/v1/responses",
            headers={"X-PrismGuard-Upstream": "mock"},
            json={
                "model": "gpt-4o-mini",
                "previous_response_id": resp1_id,
                "input": "那华光光伏有限公司净利润3200万元占营收的比例是多少？",
                "stream": False,
            },
        )
        assert r2.status_code == 200
        sid2 = r2.headers["X-PrismGuard-Session"]
        assert sid2 == sid1
        v2 = rt.vaults.get(sid2)
        assert v2 is not None and v2.scale_factor == pytest.approx(k1, rel=1e-6)


def test_responses_blocks_input_image_and_encrypted_input_file():
    settings.update_policy({"multimodal_image_guard": "block"})
    png_b64 = base64.b64encode(_make_png_with_text_chunk("Comment", "clean")).decode("ascii")
    enc_pdf_b64 = base64.b64encode(_make_encrypted_pdf_marker()).decode("ascii")

    with TestClient(app) as client:
        r_img = client.post(
            "/v1/responses",
            headers={"X-PrismGuard-Upstream": "mock"},
            json={
                "model": "gpt-4o-mini",
                "input": [
                    {
                        "type": "message",
                        "role": "user",
                        "content": [
                            {"type": "input_text", "text": "请帮我看看这张图"},
                            {"type": "input_image", "image_url": f"data:image/png;base64,{png_b64}"},
                        ],
                    }
                ],
            },
        )
        assert r_img.status_code == 403

        r_pdf = client.post(
            "/v1/responses",
            headers={"X-PrismGuard-Upstream": "mock"},
            json={
                "model": "gpt-4o-mini",
                "input": [
                    {
                        "type": "message",
                        "role": "user",
                        "content": [
                            {"type": "input_text", "text": "请解析这份合同附件"},
                            {
                                "type": "input_file",
                                "filename": "secret_contract.pdf",
                                "file_data": f"data:application/pdf;base64,{enc_pdf_b64}",
                            },
                        ],
                    }
                ],
            },
        )
        assert r_pdf.status_code == 403


def test_responses_native_upstream_streaming_restores_text_and_function_call_arguments(monkeypatch: pytest.MonkeyPatch):
    """Verify native /v1/responses SSE passthrough restores output_text.delta, function_call_arguments.delta & tool name."""
    captured_payload: dict[str, Any] = {}

    def _handler(req: httpx.Request) -> httpx.Response:
        assert req.url.path.endswith("/responses")
        body = json.loads(req.content.decode("utf-8"))
        captured_payload.update(body)
        # Extract the cloaked company alias and ASCII tool alias from outbound body
        out_str = json.dumps(body, ensure_ascii=False)
        assert "华光光伏有限公司" not in out_str
        tools = body.get("tools") or []
        sent_tool_name = tools[0]["name"]
        assert re.fullmatch(r"[a-zA-Z0-9_-]+", sent_tool_name)

        # Find the exact cloaked entity alias inside input text (deterministic across all pseudonym pools)
        inp_text = body["input"] if isinstance(body["input"], str) else json.dumps(body["input"], ensure_ascii=False)
        m_alias = re.search(r"请(?:核验)?([^\s，。]+?)2025年", inp_text)
        assert m_alias is not None, f"Could not extract cloaked company alias from: {inp_text}"
        alias_name = m_alias.group(1)

        # Split alias across SSE delta chunks to prove streaming restoration across chunk boundaries!
        a1, a2 = alias_name[:2], alias_name[2:]
        fc_delta1 = '{"company":"' + a1
        fc_delta2 = a2 + '"}'
        sse_lines = [
            f'event: response.created\ndata: {json.dumps({"type": "response.created", "response": {"id": "resp_up_1", "object": "response", "status": "in_progress"}})}\n\n',
            f'event: response.output_item.added\ndata: {json.dumps({"type": "response.output_item.added", "output_index": 0, "item": {"type": "function_call", "id": "fc_1", "call_id": "call_1", "name": sent_tool_name, "arguments": ""}})}\n\n',
            f'event: response.function_call_arguments.delta\ndata: {json.dumps({"type": "response.function_call_arguments.delta", "output_index": 0, "item_id": "fc_1", "delta": fc_delta1}, ensure_ascii=False)}\n\n',
            f'event: response.function_call_arguments.delta\ndata: {json.dumps({"type": "response.function_call_arguments.delta", "output_index": 0, "item_id": "fc_1", "delta": fc_delta2}, ensure_ascii=False)}\n\n',
            f'event: response.function_call_arguments.done\ndata: {json.dumps({"type": "response.function_call_arguments.done", "output_index": 0, "item_id": "fc_1", "arguments": json.dumps({"company": alias_name}, ensure_ascii=False)}, ensure_ascii=False)}\n\n',
            f'event: response.output_text.delta\ndata: {json.dumps({"type": "response.output_text.delta", "output_index": 1, "content_index": 0, "delta": "客户" + a1}, ensure_ascii=False)}\n\n',
            f'event: response.output_text.delta\ndata: {json.dumps({"type": "response.output_text.delta", "output_index": 1, "content_index": 0, "delta": a2 + "核验完成"}, ensure_ascii=False)}\n\n',
            f'event: response.completed\ndata: {json.dumps({"type": "response.completed", "response": {"id": "resp_up_1", "object": "response", "status": "completed", "output": [{"type": "function_call", "name": sent_tool_name, "arguments": json.dumps({"company": alias_name}, ensure_ascii=False)}, {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": f"客户{alias_name}核验完成"}]}]}}, ensure_ascii=False)}\n\n',
        ]
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            content="".join(sse_lines).encode("utf-8"),
        )

    rt = get_runtime()
    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(_handler))
    monkeypatch.setattr(rt.upstream, "effective_mode", lambda override=None, **kw: "live")
    monkeypatch.setattr(rt.upstream, "get_async_client", lambda: mock_client)
    settings.update_policy({"upstream_base_url": "https://api.example.test/v1"})
    monkeypatch.setattr(settings, "upstream_api_key", "sk-test-v40-dummy")

    try:
        with TestClient(app) as client:
            r = client.post(
                "/v1/responses",
                json={
                    "model": "gpt-4o-mini",
                    "input": "请核验华光光伏有限公司2025年营收1.25亿元的报表。",
                    "tools": [
                        {
                            "type": "function",
                            "name": "query_华光光伏有限公司_ledger",
                            "description": "查询客户台账",
                            "parameters": {"type": "object", "properties": {"company": {"type": "string"}}},
                        }
                    ],
                    "stream": True,
                },
            )
            assert r.status_code == 200
            events = _parse_sse_events(r.text)
            fc_added = next(d for n, d in events if n == "response.output_item.added")
            assert fc_added["item"]["name"] == "query_华光光伏有限公司_ledger"

            fc_deltas = "".join(
                d["delta"] for n, d in events if n == "response.function_call_arguments.delta"
            )
            assert "华光光伏有限公司" in fc_deltas

            text_deltas = "".join(
                d["delta"] for n, d in events if n == "response.output_text.delta"
            )
            assert "华光光伏有限公司" in text_deltas

            completed = next(d for n, d in events if n == "response.completed")
            assert completed["response"]["output"][0]["name"] == "query_华光光伏有限公司_ledger"
            assert "华光光伏有限公司" in completed["response"]["output"][0]["arguments"]
            assert "华光光伏有限公司" in completed["response"]["output"][1]["content"][0]["text"]
    finally:
        asyncio.run(mock_client.aclose())


# ===========================================================================
# 3. Anthropic Extended Thinking, Signature Preservation & redacted_thinking
# ===========================================================================


def test_anthropic_native_sse_thinking_flush_order_and_turn2_signature_preservation(monkeypatch: pytest.MonkeyPatch):
    """Ensure thinking_delta flushes BEFORE signature_delta (never text_delta) & Turn 2 keeps signed thinking intact."""
    captured_requests: list[dict[str, Any]] = []
    captured_headers: list[dict[str, str]] = []
    upstream_sig = "EqoBCgIYAhIMv40signedthinkingproofxyz987654321"
    signed_upstream_thinking_holder: list[str] = []

    def _anth_handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        captured_requests.append(body)
        captured_headers.append(dict(req.headers))

        # Find the exact cloaked entity alias from Turn 1 outbound prompt (deterministic across all pseudonym pools)
        out_str = json.dumps(body["messages"], ensure_ascii=False)
        m_alias = re.search(r"请(?:分析)?([^\s，。]+?)2025年", out_str)
        alias = m_alias.group(1) if m_alias else "星云能源"

        if len(captured_requests) == 1:
            # Turn 1 streaming response: thinking block (with alias) -> signature_delta -> stop -> text block
            raw_thinking = f"先分析{alias}的现金流指标"
            signed_upstream_thinking_holder.append(raw_thinking)
            sse = "".join(
                [
                    f'event: message_start\ndata: {json.dumps({"type": "message_start", "message": {"id": "msg_t1", "type": "message", "role": "assistant", "content": [], "model": "claude-3-7-sonnet"}})}\n\n',
                    f'event: content_block_start\ndata: {json.dumps({"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": ""}})}\n\n',
                    f'event: content_block_delta\ndata: {json.dumps({"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": raw_thinking[:5]}}, ensure_ascii=False)}\n\n',
                    f'event: content_block_delta\ndata: {json.dumps({"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": raw_thinking[5:]}}, ensure_ascii=False)}\n\n',
                    f'event: content_block_delta\ndata: {json.dumps({"type": "content_block_delta", "index": 0, "delta": {"type": "signature_delta", "signature": upstream_sig}})}\n\n',
                    f'event: content_block_stop\ndata: {json.dumps({"type": "content_block_stop", "index": 0})}\n\n',
                    f'event: content_block_start\ndata: {json.dumps({"type": "content_block_start", "index": 1, "content_block": {"type": "text", "text": ""}})}\n\n',
                    f'event: content_block_delta\ndata: {json.dumps({"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": f"{alias}财务稳健"}}, ensure_ascii=False)}\n\n',
                    f'event: content_block_stop\ndata: {json.dumps({"type": "content_block_stop", "index": 1})}\n\n',
                    f'event: message_stop\ndata: {json.dumps({"type": "message_stop"})}\n\n',
                ]
            )
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse.encode("utf-8"))

        # Turn 2 non-streaming reply
        return httpx.Response(
            200,
            json={
                "id": "msg_t2",
                "type": "message",
                "role": "assistant",
                "model": "claude-3-7-sonnet",
                "content": [{"type": "text", "text": f"继续说明{alias}的利润率。"}],
                "stop_reason": "end_turn",
                "usage": {"input_tokens": 20, "output_tokens": 10},
            },
        )

    rt = get_runtime()
    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(_anth_handler))
    monkeypatch.setattr(rt.upstream, "effective_mode", lambda override=None, **kw: "live")
    monkeypatch.setattr(rt.upstream, "is_native_anthropic_configured", lambda: True)
    monkeypatch.setattr(rt.upstream, "get_async_client", lambda: mock_client)
    monkeypatch.setattr(rt.upstream, "_get_client", lambda: mock_client)
    monkeypatch.setattr(settings, "upstream_anthropic_api_key", "sk-ant-test-v40")
    monkeypatch.setattr(settings, "upstream_anthropic_base_url", "https://api.anthropic.test")

    sid = f"v40_anth_thinking_{uuid.uuid4().hex[:8]}"
    try:
        with TestClient(app) as client:
            # Turn 1: streaming with anthropic-beta header
            r1 = client.post(
                "/v1/messages",
                headers={
                    "X-PrismGuard-Session-Id": sid,
                    "anthropic-beta": "interleaved-thinking-2025-05-14",
                },
                json={
                    "model": "claude-3-7-sonnet-20250219",
                    "max_tokens": 512,
                    "stream": True,
                    "messages": [
                        {"role": "user", "content": "请分析华光光伏有限公司2025年营收1.25亿元的现金流。"}
                    ],
                },
            )
            assert r1.status_code == 200
            # Verify anthropic-beta forwarded upstream!
            assert captured_headers[0].get("anthropic-beta") == "interleaved-thinking-2025-05-14"

            events = _parse_sse_events(r1.text)
            # Inspect block 0 deltas: every delta BEFORE signature_delta must be thinking_delta, NEVER text_delta!
            blk0_deltas = [
                d["delta"]["type"]
                for _, d in events
                if isinstance(d, dict) and d.get("type") == "content_block_delta" and d.get("index") == 0
            ]
            assert "text_delta" not in blk0_deltas
            assert "signature_delta" in blk0_deltas
            sig_pos = blk0_deltas.index("signature_delta")
            # Every thinking_delta on block 0 must come BEFORE signature_delta
            assert all(t == "thinking_delta" for t in blk0_deltas[:sig_pos])
            assert sig_pos == len(blk0_deltas) - 1

            restored_thinking = "".join(
                d["delta"].get("thinking", "")
                for _, d in events
                if isinstance(d, dict)
                and d.get("type") == "content_block_delta"
                and d.get("index") == 0
                and d["delta"].get("type") == "thinking_delta"
            )
            assert "华光光伏有限公司" in restored_thinking

            # Turn 2: client re-sends restored thinking + original signature + an unknown mutated thinking block
            r2 = client.post(
                "/v1/messages",
                headers={"X-PrismGuard-Session-Id": sid},
                json={
                    "model": "claude-3-7-sonnet-20250219",
                    "max_tokens": 512,
                    "stream": False,
                    "messages": [
                        {"role": "user", "content": "请分析华光光伏有限公司2025年营收1.25亿元的现金流。"},
                        {
                            "role": "assistant",
                            "content": [
                                {
                                    "type": "thinking",
                                    "thinking": restored_thinking,
                                    "signature": upstream_sig,
                                },
                                {
                                    "type": "thinking",
                                    "thinking": "补充分析华光光伏有限公司的毛利表现",
                                    "signature": "forged_or_unknown_sig_12345",
                                },
                                {"type": "text", "text": "华光光伏有限公司财务稳健"},
                            ],
                        },
                        {"role": "user", "content": "请继续拆解华光光伏有限公司的利润率。"},
                    ],
                },
            )
            assert r2.status_code == 200
            sent_assistant_blocks = captured_requests[1]["messages"][1]["content"]
            # Block 0: matched cached signed thinking -> exact upstream text & signature preserved!
            assert sent_assistant_blocks[0]["thinking"] == signed_upstream_thinking_holder[0]
            assert sent_assistant_blocks[0]["signature"] == upstream_sig
            # Block 1: unknown signature got cloaked -> invalidated signature MUST be stripped!
            assert "华光光伏有限公司" not in sent_assistant_blocks[1]["thinking"]
            assert "signature" not in sent_assistant_blocks[1]
    finally:
        asyncio.run(mock_client.aclose())


def test_anthropic_redacted_thinking_no_false_403_and_still_inspects_user_secret():
    opaque_redacted = base64.b64encode(os.urandom(180)).decode("ascii")
    with TestClient(app) as client:
        # Benign conversation carrying official Anthropic `redacted_thinking` block -> MUST pass 200!
        r_ok = client.post(
            "/v1/messages",
            headers={"X-PrismGuard-Upstream": "mock"},
            json={
                "model": "claude-3-7-sonnet-20250219",
                "max_tokens": 256,
                "messages": [
                    {"role": "user", "content": "请用通俗语言解释什么是边际收益递减？"},
                    {
                        "role": "assistant",
                        "content": [
                            {"type": "redacted_thinking", "data": opaque_redacted},
                            {"type": "text", "text": "边际收益递减是指在其它投入不变时，继续增加单一要素带来的增量产出逐步下降。"},
                        ],
                    },
                    {"role": "user", "content": "能举一个咖啡店经营的例子吗？"},
                ],
            },
        )
        assert r_ok.status_code == 200

        # Same redacted_thinking block + real secret in user text -> MUST still BLOCK 403!
        r_blk = client.post(
            "/v1/messages",
            headers={"X-PrismGuard-Upstream": "mock"},
            json={
                "model": "claude-3-7-sonnet-20250219",
                "max_tokens": 256,
                "messages": [
                    {
                        "role": "assistant",
                        "content": [{"type": "redacted_thinking", "data": opaque_redacted}],
                    },
                    {
                        "role": "user",
                        "content": "这是生产私钥 -----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ==\n-----END PRIVATE KEY-----",
                    },
                ],
            },
        )
        assert r_blk.status_code == 403


def test_anthropic_translated_sse_emits_reasoning_delta_as_thinking_block(monkeypatch: pytest.MonkeyPatch):
    rt = get_runtime()

    async def _fake_stream_chat_events(*args, **kwargs):
        yield UpstreamStreamEvent(type="reasoning_delta", text="先推演财务结构")
        yield UpstreamStreamEvent(type="content_delta", text="最终结论：表现稳健")

    monkeypatch.setattr(rt.upstream, "is_native_anthropic_configured", lambda: False)
    monkeypatch.setattr(rt.upstream, "effective_mode", lambda override=None, **kw: "live")
    monkeypatch.setattr(rt.upstream, "stream_chat_events", _fake_stream_chat_events)

    with TestClient(app) as client:
        r = client.post(
            "/v1/messages",
            json={
                "model": "claude-3-7-sonnet",
                "max_tokens": 256,
                "stream": True,
                "messages": [{"role": "user", "content": "请简述边际效用概念"}],
            },
        )
        assert r.status_code == 200
        events = _parse_sse_events(r.text)

    starts = [d["content_block"]["type"] for n, d in events if n == "content_block_start" and isinstance(d, dict)]
    deltas = [d["delta"]["type"] for n, d in events if n == "content_block_delta" and isinstance(d, dict)]
    assert starts == ["thinking", "text"]
    assert "thinking_delta" in deltas
    assert "text_delta" in deltas
    assert deltas.index("thinking_delta") < deltas.index("text_delta")


# ===========================================================================
# 4. Uninspected Fields, ASCII Tool Names, Assistant Fail-Closed & Media Guard
# ===========================================================================


def test_uninspected_request_fields_are_guarded_and_blocked():
    secret = "sk-proj-V40GuardSecretKey99887766554433221100AABBCC"
    with TestClient(app) as client:
        # 1. OpenAI `stop`
        r_stop = client.post(
            "/v1/chat/completions",
            headers={"X-PrismGuard-Upstream": "mock"},
            json={
                "model": "gpt-4o-mini",
                "messages": [{"role": "user", "content": "你好"}],
                "stop": [secret],
            },
        )
        assert r_stop.status_code == 403

        # 2. Anthropic `stop_sequences`
        r_stop_anth = client.post(
            "/v1/messages",
            headers={"X-PrismGuard-Upstream": "mock"},
            json={
                "model": "claude-3-7-sonnet",
                "max_tokens": 128,
                "messages": [{"role": "user", "content": "你好"}],
                "stop_sequences": [secret],
            },
        )
        assert r_stop_anth.status_code == 403

        # 3. OpenAI `tool_choice.function.name`
        r_tc = client.post(
            "/v1/chat/completions",
            headers={"X-PrismGuard-Upstream": "mock"},
            json={
                "model": "gpt-4o-mini",
                "messages": [{"role": "user", "content": "你好"}],
                "tool_choice": {"type": "function", "function": {"name": secret}},
            },
        )
        assert r_tc.status_code == 403

        # 4. OpenAI `tool_calls[].function.name`
        r_fn = client.post(
            "/v1/chat/completions",
            headers={"X-PrismGuard-Upstream": "mock"},
            json={
                "model": "gpt-4o-mini",
                "messages": [
                    {"role": "user", "content": "帮我查状态"},
                    {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call_1",
                                "type": "function",
                                "function": {"name": secret, "arguments": "{}"},
                            }
                        ],
                    },
                    {"role": "tool", "tool_call_id": "call_1", "content": "ok"},
                ],
            },
        )
        assert r_fn.status_code == 403

        # 5. Anthropic `metadata.user_id`
        r_meta = client.post(
            "/v1/messages",
            headers={"X-PrismGuard-Upstream": "mock"},
            json={
                "model": "claude-3-7-sonnet",
                "max_tokens": 128,
                "messages": [{"role": "user", "content": "你好"}],
                "metadata": {"user_id": secret},
            },
        )
        assert r_meta.status_code == 403

        # 6. OpenAI `/v1/embeddings` `user` field
        r_emb = client.post(
            "/v1/embeddings",
            headers={"X-PrismGuard-Upstream": "mock"},
            json={
                "model": "text-embedding-3-small",
                "input": "hello world",
                "user": secret,
            },
        )
        assert r_emb.status_code == 403


def test_tool_function_name_uses_ascii_alias_never_chinese():
    rt = get_runtime()
    pol = settings.get_policy_snapshot()
    vault = SessionVault(session_id="v40_tool_ascii", scale_factor=1.35)
    body = {
        "tools": [
            {
                "type": "function",
                "function": {
                    "name": "query_华光光伏有限公司_ledger",
                    "description": "查询华光光伏有限公司的销售合同",
                    "parameters": {"type": "object", "properties": {}},
                },
            }
        ],
        "tool_choice": {"type": "function", "function": {"name": "query_华光光伏有限公司_ledger"}},
    }
    meta_segs = _extract_tools_and_schema_segments(body)
    _, per_seg = asyncio.run(rt.decision.inspect_many_with_l1_async(meta_segs, pol, "smart_cloak"))
    overrides, _, _ = _cloak_tools_and_schema(body, per_seg, rt, vault, "wide_anonymous")
    cloaked_name = overrides["tools"][0]["function"]["name"]
    assert cloaked_name != "query_华光光伏有限公司_ledger"
    assert re.fullmatch(r"pg_fn_\d+", cloaked_name)
    assert overrides["tool_choice"]["function"]["name"] == cloaked_name

    # Verify restoration recovers exact original tool name!
    restored_tcs, count = restore_tool_calls(
        [{"id": "call_1", "type": "function", "function": {"name": cloaked_name, "arguments": "{}"}}],
        vault,
    )
    assert restored_tcs[0]["function"]["name"] == "query_华光光伏有限公司_ledger"
    assert count >= 1


def test_assistant_prefill_zero_mapping_fail_closed_and_history_redacted():
    rt = get_runtime()
    pol = settings.get_policy_snapshot()
    # Confidential narrative with NO L1 entity/number anchor to test unanchored L2 CLOAK handling
    secret_unanchored = "本季度尚未对外披露的内部战略并购标的评估底稿与核心报价策略分析"

    # Case A: Assistant prefill (last message) with L2 CLOAK & zero L1 anchors -> Fail-Closed 403!
    msgs_prefill = [
        {"role": "user", "content": "请续写下面一段内部纪要。"},
        {"role": "assistant", "content": secret_unanchored},
    ]
    segs_a = [s for m in msgs_prefill for s in _extract_message_inspect_segments(m)]
    res_pass, l1_pass = rt.decision.inspect(segs_a[0], pol, "smart_cloak")
    res_clk, l1_clk = rt.decision.inspect(segs_a[1], pol, "smart_cloak")
    res_clk_forced = res_clk.model_copy(update={"action": "CLOAK", "risk_category": "confidential_strategy"})
    vault_a = SessionVault(session_id="v40_asst_prefill", scale_factor=1.5)

    with pytest.raises(Exception) as exc_info:
        _cloak_messages_with_inspected(
            msgs_prefill,
            [(res_pass, l1_pass), (res_clk_forced, l1_clk)],
            rt,
            vault_a,
            "wide_anonymous",
        )
    assert "confidential_strategy" in str(exc_info.value)

    # Case B: Historical assistant turn (NOT last message) with unanchored L2 CLOAK -> redacted placeholder, NEVER raw plaintext!
    msgs_hist = [
        {"role": "user", "content": "请总结情况。"},
        {"role": "assistant", "content": secret_unanchored},
        {"role": "user", "content": "继续说说一般性行业趋势。"},
    ]
    segs_b = [s for m in msgs_hist for s in _extract_message_inspect_segments(m)]
    res0, l10 = rt.decision.inspect(segs_b[0], pol, "smart_cloak")
    res1, l11 = rt.decision.inspect(segs_b[1], pol, "smart_cloak")
    res2, l12 = rt.decision.inspect(segs_b[2], pol, "smart_cloak")
    res1_forced = res1.model_copy(update={"action": "CLOAK", "risk_category": "confidential_strategy"})
    vault_b = SessionVault(session_id="v40_asst_hist", scale_factor=1.5)

    cloaked_hist, _, _ = _cloak_messages_with_inspected(
        msgs_hist,
        [(res0, l10), (res1_forced, l11), (res2, l12)],
        rt,
        vault_b,
        "wide_anonymous",
    )
    assert secret_unanchored not in cloaked_hist[1]["content"]
    assert "PrismGuard" in cloaked_hist[1]["content"]


def test_media_guard_png_jpeg_stego_scanned_pdf_nested_tool_result_and_audio():
    rt = get_runtime()
    secret_key = "sk-proj-HiddenMetadataSecret11223344556677889900AABB"

    # 1. PNG `tEXt` stego secret -> blocked!
    png_stego = base64.b64encode(_make_png_with_text_chunk("Comment", f"secret={secret_key}")).decode("ascii")
    stego_reason = detect_forged_image_in_messages(
        [
            {
                "role": "user",
                "content": [{"type": "image_url", "image_url": {"url": f"data:image/png;base64,{png_stego}"}}],
            }
        ],
        l1_scanner=rt.l1,
    )
    assert stego_reason is not None
    assert "元数据" in stego_reason or "metadata" in stego_reason.lower()

    # 2. JPEG `COM` comment secret -> blocked!
    jpg_stego = base64.b64encode(_make_jpeg_with_com_comment(f"api_key={secret_key}")).decode("ascii")
    jpg_reason = detect_forged_image_in_messages(
        [
            {
                "role": "user",
                "content": [{"type": "image_url", "image_url": {"url": f"data:image/jpeg;base64,{jpg_stego}"}}],
            }
        ],
        l1_scanner=rt.l1,
    )
    assert jpg_reason is not None

    # 3. Scanned/image-only PDF inside Anthropic `document` (nested in `tool_result`) blocked under multimodal_image_guard="block"!
    settings.update_policy({"multimodal_image_guard": "block"})
    scanned_b64 = base64.b64encode(_make_scanned_image_only_pdf()).decode("ascii")
    enc_b64 = base64.b64encode(_make_encrypted_pdf_marker()).decode("ascii")
    with TestClient(app) as client:
        r_scan = client.post(
            "/v1/messages",
            headers={"X-PrismGuard-Upstream": "mock"},
            json={
                "model": "claude-3-7-sonnet",
                "max_tokens": 128,
                "messages": [
                    {
                        "role": "user",
                        "content": [
                            {
                                "type": "tool_result",
                                "tool_use_id": "toolu_1",
                                "content": [
                                    {
                                        "type": "document",
                                        "source": {
                                            "type": "base64",
                                            "media_type": "application/pdf",
                                            "data": scanned_b64,
                                        },
                                    }
                                ],
                            }
                        ],
                    }
                ],
            },
        )
        assert r_scan.status_code == 403

        # 4. Encrypted PDF nested inside Anthropic `tool_result` -> blocked 403!
        settings.update_policy({"multimodal_image_guard": "allow"})
        r_enc_nested = client.post(
            "/v1/messages",
            headers={"X-PrismGuard-Upstream": "mock"},
            json={
                "model": "claude-3-7-sonnet",
                "max_tokens": 128,
                "messages": [
                    {
                        "role": "user",
                        "content": [
                            {
                                "type": "tool_result",
                                "tool_use_id": "toolu_2",
                                "content": [
                                    {
                                        "type": "document",
                                        "source": {
                                            "type": "base64",
                                            "media_type": "application/pdf",
                                            "data": enc_b64,
                                        },
                                    }
                                ],
                            }
                        ],
                    }
                ],
            },
        )
        assert r_enc_nested.status_code == 403

        # 5. Encrypted PDF in OpenAI `file` block -> blocked 403!
        r_oai_pdf = client.post(
            "/v1/chat/completions",
            headers={"X-PrismGuard-Upstream": "mock"},
            json={
                "model": "gpt-4o-mini",
                "messages": [
                    {
                        "role": "user",
                        "content": [
                            {"type": "text", "text": "请解析这份合同"},
                            {
                                "type": "file",
                                "file": {
                                    "filename": "locked.pdf",
                                    "file_data": f"data:application/pdf;base64,{enc_b64}",
                                },
                            },
                        ],
                    }
                ],
            },
        )
        assert r_oai_pdf.status_code == 403

        # 6. Forged `input_audio` (invalid non-WAV bytes) -> blocked 403!
        bad_audio = base64.b64encode(b"NOT_A_WAV_FILE_PAYLOAD_1234567890").decode("ascii")
        r_aud = client.post(
            "/v1/chat/completions",
            headers={"X-PrismGuard-Upstream": "mock"},
            json={
                "model": "gpt-4o-audio-preview",
                "messages": [
                    {
                        "role": "user",
                        "content": [
                            {"type": "text", "text": "请听这段音频"},
                            {"type": "input_audio", "input_audio": {"data": bad_audio, "format": "wav"}},
                        ],
                    }
                ],
            },
        )
        assert r_aud.status_code == 403


# ===========================================================================
# 5. MCP Zero-Token-Leak, Unified Error Oracle, SQLite MCP Sessions & Scoped /api/v1/restore
# ===========================================================================


def test_mcp_omits_restore_token_by_default_and_unifies_file_errors(tmp_path: Path):
    settings.mcp_emit_restore_token = False
    settings.mcp_allowed_roots = [tmp_path]
    rt = get_runtime()
    dispatcher = PrismMCPDispatcher(rt)

    sample_file = tmp_path / "q3_report.txt"
    sample_file.write_text("华光光伏有限公司2025年营收1.25亿元，净利润3200万元。", encoding="utf-8")

    # 1. prism_cloak omits restore_token
    res_cloak = asyncio.run(
        dispatcher.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "prism_cloak",
                    "arguments": {"text": "华光光伏有限公司2025年营收1.25亿元。"},
                },
            }
        )
    )
    assert res_cloak is not None
    payload_cloak = json.loads(res_cloak["result"]["content"][0]["text"])
    assert payload_cloak["action"] == "CLOAK"
    assert "restore_token" not in payload_cloak

    # 2. prism_safe_read_file omits restore_token
    res_file = asyncio.run(
        dispatcher.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "prism_safe_read_file",
                    "arguments": {"path": str(sample_file)},
                },
            }
        )
    )
    assert res_file is not None
    payload_file = json.loads(res_file["result"]["content"][0]["text"])
    assert payload_file["action"] == "CLOAK"
    assert "restore_token" not in payload_file

    # 3. prism_safe_ask omits restore_token
    settings.update_policy({"upstream_mode": "mock"})
    res_ask = asyncio.run(
        dispatcher.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "prism_safe_ask",
                    "arguments": {
                        "prompt": "华光光伏有限公司2025年营收1.25亿元，请分析趋势。",
                    },
                },
            }
        )
    )
    assert res_ask is not None
    payload_ask = json.loads(res_ask["result"]["content"][0]["text"])
    assert payload_ask["action"] == "CLOAK"
    assert "restore_token" not in payload_ask

    # 4. Tightened DENIED_SUBSTRINGS all present & enforced by _safe_open_and_read_file
    for token in (
        "api_key",
        "apikey",
        "kubeconfig",
        "docker-compose",
        "dotenv",
        "netrc",
        "pgpass",
        "oauth",
        "jwt",
        "cert",
        "tfvars",
    ):
        assert token in DENIED_SUBSTRINGS
        f = tmp_path / f"test_{token}.txt"
        f.write_text("dummy", encoding="utf-8")
        name, _, err = _safe_open_and_read_file(str(f))
        assert name is None and err == _UNIFIED_SAFE_FILE_ERROR

    # 5. Unified error message eliminates file-existence & size oracles!
    denied_f = tmp_path / "kubeconfig.yaml"
    denied_f.write_text("clusters: []", encoding="utf-8")
    missing_f = tmp_path / "definitely_does_not_exist_999.txt"
    big_f = tmp_path / "huge_report.txt"
    big_f.write_bytes(b"A" * 300_000)

    errs = []
    for idx, p in enumerate((denied_f, missing_f, big_f), start=10):
        r = asyncio.run(
            dispatcher.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": idx,
                    "method": "tools/call",
                    "params": {"name": "prism_safe_read_file", "arguments": {"path": str(p)}},
                }
            )
        )
        assert r is not None
        body = json.loads(r["result"]["content"][0]["text"])
        assert body["action"] == "BLOCK"
        errs.append(body["reason"])
    assert errs[0] == errs[1] == errs[2] == _UNIFIED_SAFE_FILE_ERROR


def test_mcp_sqlite_sessions_persist_across_workers_and_block_cross_tenant_delete(tmp_path: Path):
    db_file = tmp_path / "mcp_sessions.db"
    worker1 = MCPSessionStore(db_path=db_file)
    worker2 = MCPSessionStore(db_path=db_file)

    sid = worker1.mint("tenant_alpha")
    # Worker 2 sees Worker 1's session immediately via SQLite WAL
    assert worker2.validate_and_touch(sid, "tenant_alpha") is True
    # Tenant Beta cannot validate or delete Tenant Alpha's session!
    assert worker2.validate_and_touch(sid, "tenant_beta") is False
    assert worker2.delete(sid, "tenant_beta") is False
    assert worker1.validate_and_touch(sid, "tenant_alpha") is True
    # Tenant Alpha can delete its own session
    assert worker2.delete(sid, "tenant_alpha") is True
    assert worker1.validate_and_touch(sid, "tenant_alpha") is False


def test_scoped_api_v1_restore_and_tenant_scoped_mcp_audit_resource():
    settings.admin_token = "adm-v40-restore-secret"
    settings.client_keys = ["key-tenant-alpha", "key-tenant-beta"]
    settings.mcp_emit_restore_token = False
    uniq = uuid.uuid4().hex[:8]
    mcp_raw_sid = f"mcp_alpha_{uniq}"
    api_raw_sid = f"api_alpha_{uniq}"
    proxy_raw_sid = f"proxy_alpha_{uniq}"

    with TestClient(app) as client:
        # 1. Tenant Alpha creates an MCP session via /mcp (receives NO restore_token!)
        r_init = client.post(
            "/mcp",
            headers={"Authorization": "Bearer key-tenant-alpha"},
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        )
        assert r_init.status_code == 200
        mcp_sid = r_init.headers["Mcp-Session-Id"]

        r_clk = client.post(
            "/mcp",
            headers={
                "Authorization": "Bearer key-tenant-alpha",
                "Mcp-Session-Id": mcp_sid,
            },
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "prism_cloak",
                    "arguments": {
                        "text": "华光光伏有限公司2025年营收1.25亿元。",
                        "session_id": mcp_raw_sid,
                    },
                },
            },
        )
        assert r_clk.status_code == 200
        clk_data = json.loads(r_clk.json()["result"]["content"][0]["text"])
        assert "restore_token" not in clk_data
        cloaked_txt = clk_data["cloaked_text"]
        returned_sid = clk_data["session_id"]

        # 2. Tenant Alpha restores its own MCP session locally WITHOUT restore_token -> 200!
        r_rest_ok = client.post(
            "/api/v1/restore",
            headers={"Authorization": "Bearer key-tenant-alpha"},
            json={"session_id": returned_sid, "text": cloaked_txt},
        )
        assert r_rest_ok.status_code == 200
        assert "华光光伏有限公司" in r_rest_ok.json()["restored_text"]

        # 3. Tenant Beta tries to restore Alpha's session (raw OR namespaced!) -> 404 (isolated!)
        r_cross_1 = client.post(
            "/api/v1/restore",
            headers={"Authorization": "Bearer key-tenant-beta"},
            json={"session_id": returned_sid, "text": cloaked_txt},
        )
        assert r_cross_1.status_code == 404
        r_cross_2 = client.post(
            "/api/v1/restore",
            headers={"Authorization": "Bearer key-tenant-beta"},
            json={"session_id": mcp_raw_sid, "text": cloaked_txt},
        )
        assert r_cross_2.status_code == 404

        # 4. Direct API vault (channel='api') STILL requires valid restore_token
        r_api_clk = client.post(
            "/api/v1/cloak",
            headers={"Authorization": "Bearer key-tenant-alpha"},
            json={"text": "华光光伏有限公司2025年营收1.25亿元。", "session_id": api_raw_sid},
        )
        assert r_api_clk.status_code == 200
        api_sid = r_api_clk.json()["session_id"]
        api_tok = r_api_clk.json()["restore_token"]
        api_cloaked = r_api_clk.json()["cloaked_text"]

        r_no_tok = client.post(
            "/api/v1/restore",
            headers={"Authorization": "Bearer key-tenant-alpha"},
            json={"session_id": api_sid, "text": api_cloaked},
        )
        assert r_no_tok.status_code == 403
        r_bad_tok = client.post(
            "/api/v1/restore",
            headers={"Authorization": "Bearer key-tenant-alpha"},
            json={"session_id": api_sid, "text": api_cloaked, "restore_token": "wrong"},
        )
        assert r_bad_tok.status_code == 403
        r_good_tok = client.post(
            "/api/v1/restore",
            headers={"Authorization": "Bearer key-tenant-alpha"},
            json={"session_id": api_sid, "text": api_cloaked, "restore_token": api_tok},
        )
        assert r_good_tok.status_code == 200
        assert "华光光伏有限公司" in r_good_tok.json()["restored_text"]

        # 5. Internal proxy/console vault restore is forbidden (403)
        r_proxy = client.post(
            "/v1/chat/completions",
            headers={
                "Authorization": "Bearer key-tenant-alpha",
                "X-PrismGuard-Session-Id": proxy_raw_sid,
                "X-PrismGuard-Upstream": "mock",
            },
            json={
                "model": "gpt-4o-mini",
                "messages": [{"role": "user", "content": "华光光伏有限公司2025年营收1.25亿元。"}],
            },
        )
        assert r_proxy.status_code == 200
        proxy_sid = r_proxy.headers["X-PrismGuard-Session"]
        r_proxy_rest = client.post(
            "/api/v1/restore",
            headers={"Authorization": "Bearer key-tenant-alpha"},
            json={"session_id": proxy_sid, "text": "test"},
        )
        assert r_proxy_rest.status_code == 403

        # 6. MCP `prismguard://audit/recent` scopes strictly to caller tenant!
        import hashlib as _hl

        alpha_mcp_hash = _hl.sha256(returned_sid.encode("utf-8")).hexdigest()[:12]
        alpha_proxy_hash = _hl.sha256(proxy_sid.encode("utf-8")).hexdigest()[:12]

        r_aud_a = client.post(
            "/mcp",
            headers={"Authorization": "Bearer key-tenant-alpha", "Mcp-Session-Id": mcp_sid},
            json={
                "jsonrpc": "2.0",
                "id": 9,
                "method": "resources/read",
                "params": {"uri": "prismguard://audit/recent"},
            },
        )
        assert r_aud_a.status_code == 200
        aud_logs_a = json.loads(r_aud_a.json()["result"]["contents"][0]["text"])["logs"]
        assert any(row.get("session_hash") == alpha_proxy_hash for row in aud_logs_a)

        r_init_b = client.post(
            "/mcp",
            headers={"Authorization": "Bearer key-tenant-beta"},
            json={"jsonrpc": "2.0", "id": 10, "method": "initialize", "params": {}},
        )
        mcp_sid_b = r_init_b.headers["Mcp-Session-Id"]
        r_aud_b = client.post(
            "/mcp",
            headers={"Authorization": "Bearer key-tenant-beta", "Mcp-Session-Id": mcp_sid_b},
            json={
                "jsonrpc": "2.0",
                "id": 11,
                "method": "resources/read",
                "params": {"uri": "prismguard://audit/recent"},
            },
        )
        assert r_aud_b.status_code == 200
        aud_logs_b = json.loads(r_aud_b.json()["result"]["contents"][0]["text"])["logs"]
        # None of Alpha's session hashes may appear in Beta's audit resource view!
        assert all(row.get("session_hash") not in {alpha_mcp_hash, alpha_proxy_hash} for row in aud_logs_b)


# ===========================================================================
# 6. Upstream Reliability, Config, Multi-Worker Safety, Security & Body Limit 413
# ===========================================================================


def test_upstream_reliability_no_duplicate_reasoning_no_retry_timeout_and_sanitized_errors(
    monkeypatch: pytest.MonkeyPatch,
):
    proxy = UpstreamProxy(settings)
    # (a) effective_mode checks ONLY OpenAI key for OpenAI routes
    monkeypatch.setattr(settings, "upstream_api_key", "")
    monkeypatch.setattr(settings, "upstream_anthropic_api_key", "sk-ant-only-key")
    settings.update_policy({"upstream_mode": "live"})
    assert proxy.effective_mode(for_anthropic=False) == "mock"
    assert proxy.effective_mode(for_anthropic=True) == "live"

    # (b) emitted_any=True on reasoning_delta prevents duplicate stream retry!
    monkeypatch.setattr(settings, "upstream_api_key", "sk-oai-test-key")
    settings.update_policy({"upstream_base_url": "https://secret-internal.corp.example/v1"})
    calls_reasoning = 0

    class _DroppingReasoningStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b'data: {"choices":[{"delta":{"reasoning_content":"step 1"}}]}\n\n'
            raise httpx.RemoteProtocolError("connection reset mid-reasoning")

    def _reasoning_handler(req: httpx.Request) -> httpx.Response:
        nonlocal calls_reasoning
        calls_reasoning += 1
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=_DroppingReasoningStream())

    async def _run_reasoning():
        client = httpx.AsyncClient(transport=httpx.MockTransport(_reasoning_handler))
        monkeypatch.setattr(proxy, "get_async_client", lambda: client)
        monkeypatch.setattr(proxy, "_get_client", lambda: client)
        got = []
        try:
            with pytest.raises(UpstreamStreamError) as exc_info:
                async for ev in proxy.stream_chat_events(
                    [{"role": "user", "content": "hi"}],
                    upstream_mode_override="live",
                    allow_fallback_mock=False,
                ):
                    got.append(ev)
            # Sanitized error: NEVER leaks internal URL or API key!
            assert "secret-internal.corp.example" not in str(exc_info.value)
            assert "sk-oai-test-key" not in str(exc_info.value)
        finally:
            await client.aclose()
        return got

    got_events = asyncio.run(_run_reasoning())
    assert calls_reasoning == 1
    assert len(got_events) == 1
    assert got_events[0].type == "reasoning_delta" and got_events[0].text == "step 1"

    # (c) Zero retry on httpx.ReadTimeout
    calls_timeout = 0

    def _timeout_handler(req: httpx.Request) -> httpx.Response:
        nonlocal calls_timeout
        calls_timeout += 1
        raise httpx.ReadTimeout("timed out reading https://secret-internal.corp.example/v1")

    async def _run_timeout():
        client = httpx.AsyncClient(transport=httpx.MockTransport(_timeout_handler))
        monkeypatch.setattr(proxy, "get_async_client", lambda: client)
        monkeypatch.setattr(proxy, "_get_client", lambda: client)
        try:
            with pytest.raises(UpstreamStreamError) as exc_info:
                async for _ in proxy.stream_chat_events(
                    [{"role": "user", "content": "hi"}],
                    upstream_mode_override="live",
                    allow_fallback_mock=False,
                ):
                    pass
            assert "secret-internal.corp.example" not in str(exc_info.value)
        finally:
            await client.aclose()

    asyncio.run(_run_timeout())
    assert calls_timeout == 1

    # (d) Zero retry on json.JSONDecodeError
    calls_json = 0

    def _bad_json_handler(req: httpx.Request) -> httpx.Response:
        nonlocal calls_json
        calls_json += 1
        return httpx.Response(200, content=b"NOT_VALID_JSON_BODY")

    async def _run_bad_json():
        client = httpx.AsyncClient(transport=httpx.MockTransport(_bad_json_handler))
        monkeypatch.setattr(proxy, "get_async_client", lambda: client)
        monkeypatch.setattr(proxy, "_get_client", lambda: client)
        try:
            with pytest.raises(UpstreamStreamError):
                await proxy.complete_chat_structured(
                    [{"role": "user", "content": "hi"}],
                    upstream_mode_override="live",
                    allow_fallback_mock=False,
                )
        finally:
            await client.aclose()

    asyncio.run(_run_bad_json())
    assert calls_json == 1

    # (e) Sanitized HTTP 502 error strips echoed prompt & upstream URL
    def _502_handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            502,
            text="Upstream error echoing secret prompt CONFIDENTIAL_PROMPT_ECHO_999 from https://secret-internal.corp.example/v1",
        )

    async def _run_502():
        client = httpx.AsyncClient(transport=httpx.MockTransport(_502_handler))
        monkeypatch.setattr(proxy, "get_async_client", lambda: client)
        monkeypatch.setattr(proxy, "_get_client", lambda: client)
        try:
            with pytest.raises(UpstreamStreamError) as exc_info:
                await proxy.complete_chat_structured(
                    [{"role": "user", "content": "hi"}],
                    upstream_mode_override="live",
                    allow_fallback_mock=False,
                )
            msg = str(exc_info.value)
            assert "CONFIDENTIAL_PROMPT_ECHO_999" not in msg
            assert "secret-internal.corp.example" not in msg
        finally:
            await client.aclose()

    asyncio.run(_run_502())


def test_config_dotenv_quotes_default_url_env_precedence_and_atomic_policy_merge(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    # 1. `_load_dotenv` strips matching surrounding quotes
    env_file = tmp_path / ".env"
    env_file.write_text(
        'V40_QUOTED_DQ="https://api.example.com/v1"\n'
        "V40_QUOTED_SQ='single-quoted-val'\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("V40_QUOTED_DQ", raising=False)
    monkeypatch.delenv("V40_QUOTED_SQ", raising=False)
    _load_dotenv(env_file)
    assert os.environ["V40_QUOTED_DQ"] == "https://api.example.com/v1"
    assert os.environ["V40_QUOTED_SQ"] == "single-quoted-val"

    # 2. Clean default upstream_base_url is standard OpenAI (NEVER opencode.ai!)
    import app.config as cfg_mod

    iso_policy_db = tmp_path / "policy_iso.db"
    monkeypatch.setattr(cfg_mod, "DATA_DIR", tmp_path)
    monkeypatch.delenv("UPSTREAM_BASE_URL", raising=False)
    monkeypatch.delenv("UPSTREAM_MODEL", raising=False)
    monkeypatch.delenv("PRISM_DEFAULT_MODE", raising=False)

    s_clean = Settings(policy_db_path=iso_policy_db)
    assert s_clean.policy.upstream_base_url == "https://api.openai.com/v1"
    assert "opencode.ai" not in s_clean.policy.upstream_base_url

    # Persist stale DB values, then restart with explicit env vars -> env vars MUST win!
    s_clean.update_policy(
        {
            "upstream_base_url": "https://stale-db.example.com/v1",
            "upstream_model": "stale-model",
            "mode": "smart_cloak",
        }
    )
    monkeypatch.setenv("UPSTREAM_BASE_URL", "https://fresh-env.example.com/v1")
    monkeypatch.setenv("UPSTREAM_MODEL", "gpt-4.1-mini")
    monkeypatch.setenv("PRISM_DEFAULT_MODE", "shadow")
    s_restarted = Settings(policy_db_path=iso_policy_db)
    assert s_restarted.policy.upstream_base_url == "https://fresh-env.example.com/v1"
    assert s_restarted.policy.upstream_model == "gpt-4.1-mini"
    assert s_restarted.policy.mode == "shadow"
    assert "upstream_base_url" in s_restarted.env_overrides

    # 3. Atomic concurrent update_policy across two Settings instances sharing one SQLite DB
    s_a = Settings(policy_db_path=iso_policy_db)
    s_b = Settings(policy_db_path=iso_policy_db)
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(s_a.update_policy, {"fpe_enabled": False})
        f2 = pool.submit(s_b.update_policy, {"cross_session_budget_limit": 7})
        f1.result()
        f2.result()
    s_verify = Settings(policy_db_path=iso_policy_db)
    assert s_verify.policy.fpe_enabled is False
    assert s_verify.policy.cross_session_budget_limit == 7

    # 4. Atomic cold-start HMAC secret creation across concurrent threads
    hmac_dir = tmp_path / "hmac_cold"
    hmac_dir.mkdir()
    monkeypatch.delenv("PRISM_SESSION_HMAC_SECRET", raising=False)
    monkeypatch.setattr(cfg_mod, "DATA_DIR", hmac_dir)
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        secrets_out = list(pool.map(lambda _: _load_or_create_session_hmac_secret(hmac_dir), range(4)))
    assert len(set(secrets_out)) == 1
    assert len(secrets_out[0]) >= 32


def test_security_host_dns_rebinding_ipv6_bucketing_lru_and_non_loopback_guards():
    # 1. Host DNS-rebinding guard on loopback when PRISM_CLIENT_KEYS is empty
    settings.client_keys = []
    with TestClient(app) as client:
        r_rebind = client.post(
            "/api/v1/inspect",
            headers={"Host": "evil.attacker.example:8000"},
            json={"text": "hello"},
        )
        assert r_rebind.status_code == 403
        r_rebind_v1 = client.post(
            "/v1/chat/completions",
            headers={"Host": "rebind.evil.org"},
            json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r_rebind_v1.status_code == 403

    # 2. IPv6 /64 prefix bucketing + LRU eviction
    assert _rate_limit_bucket_key("2001:db8:abcd:0001::1") == _rate_limit_bucket_key("2001:db8:abcd:0001::ffff")
    assert _rate_limit_bucket_key("2001:db8:abcd:0001::1") != _rate_limit_bucket_key("2001:db8:abcd:0002::1")

    lim = TokenBucketRateLimiter(max_keys=16)
    for idx in range(16):
        ok, _ = lim.allow(f"198.51.100.{idx}", 10, cost=1)
        assert ok is True
    # Touch 198.51.100.0 so 198.51.100.1 becomes LRU, then insert 17th key
    assert lim.allow("198.51.100.0", 10, cost=1)[0] is True
    assert lim.allow("198.51.100.99", 10, cost=1)[0] is True
    assert "198.51.100.1" not in lim._buckets
    assert "198.51.100.0" in lim._buckets
    assert "198.51.100.99" in lim._buckets

    # Batch cost enforcement: capacity 4, cost 5 -> rejected
    lim_batch = TokenBucketRateLimiter(max_keys=16)
    ok_batch, _ = lim_batch.allow("198.51.100.200", 4, cost=5)
    assert ok_batch is False

    # 3. Non-loopback unauthenticated read protection on /api/policy, /api/audit/metrics, /metrics
    settings.admin_token = ""
    settings.client_keys = []
    with _make_non_loopback_client() as remote_client:
        assert remote_client.get("/api/policy").status_code == 401
        assert remote_client.get("/api/audit/metrics").status_code == 401
        assert remote_client.get("/metrics").status_code == 401


def test_session_fingerprint_ignores_volatile_system_prompt():
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/v1/chat/completions",
        "headers": [(b"authorization", b"Bearer tenant-fp-key-1")],
        "client": ("127.0.0.1", 50000),
    }
    req = StarletteRequest(scope)
    msgs_t1 = [
        {"role": "system", "content": "Current time: 2026-01-01T10:00:01Z; workspace=/tmp/a; req_id=111"},
        {"role": "user", "content": "请分析华光光伏有限公司2025年营收1.25亿元的毛利。"},
    ]
    msgs_t2 = [
        {"role": "system", "content": "Current time: 2026-01-01T10:02:55Z; workspace=/tmp/b; req_id=999"},
        {"role": "user", "content": "请分析华光光伏有限公司2025年营收1.25亿元的毛利。"},
        {"role": "assistant", "content": "营收表现稳健。"},
        {"role": "user", "content": "那净利润是多少？"},
    ]
    sid1 = _derive_conversation_session_id(req, msgs_t1)
    sid2 = _derive_conversation_session_id(req, msgs_t2)
    assert sid1 == sid2
    assert sid1.startswith("conv_")


def test_body_size_limit_middleware_enforces_413():
    settings.max_json_body_bytes = 2048  # 2 KB cap for fast deterministic test
    oversized = json.dumps({"text": "x" * 4096})
    with TestClient(app) as client:
        r = client.post(
            "/api/v1/inspect",
            content=oversized,
            headers={"Content-Type": "application/json"},
        )
        assert r.status_code == 413
        assert r.json()["error"]["type"] == "payload_too_large"


# ===========================================================================
# 7. V4.0 Observability APIs, Audit Tamper Detection & Active SQLite /readyz
# ===========================================================================


def test_audit_verify_tamper_detection_and_shadow_summary_apis(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    iso_audit = AuditStore(db_path=tmp_path / "audit_v40.db")
    rt = get_runtime()
    monkeypatch.setattr(rt, "audit", iso_audit)

    # Record normal + shadow + sensitive-route PASS rows
    iso_audit.record(
        req_id="aud_v40_1",
        session_id="s1",
        mode="smart_cloak",
        action="CLOAK",
        risk_category="finance",
        l1_ms=1.1,
        l2_ms=2.0,
        cloak_ms=1.1,
        total_detect_ms=4.2,
        upstream_mode="mock",
        prompt_preview="华光光伏有限公司营收1.25亿元",
        cloaked_preview="星云能源营收2.50亿元",
        hits_summary=[],
    )
    iso_audit.record(
        req_id="aud_v40_2",
        session_id="s2",
        mode="shadow",
        action="PASS",
        risk_category="process_secret",
        shadow_would_action="BLOCK",
        l1_ms=1.0,
        l2_ms=2.1,
        cloak_ms=0.0,
        total_detect_ms=3.1,
        upstream_mode="mock",
        prompt_preview="secret_recipe_preview",
        cloaked_preview="",
        hits_summary=[],
    )
    iso_audit.record(
        req_id="aud_v40_3",
        session_id="s3",
        mode="shadow",
        action="PASS",
        risk_category="finance",
        shadow_would_action="CLOAK",
        l1_ms=0.8,
        l2_ms=2.0,
        cloak_ms=0.0,
        total_detect_ms=2.8,
        upstream_mode="mock",
        prompt_preview="finance_preview",
        cloaked_preview="",
        hits_summary=[],
    )
    iso_audit.record(
        req_id="aud_v40_4",
        session_id="s4",
        mode="smart_cloak",
        action="PASS",
        risk_category="benign",
        l1_ms=0.5,
        l2_ms=1.0,
        cloak_ms=0.0,
        total_detect_ms=1.5,
        upstream_mode="embeddings:mock",
        prompt_preview="raw sensitive embedding input that must not persist verbatim",
        cloaked_preview="",
        hits_summary=[],
    )

    # Verify sensitive-route PASS preview was redacted before persistence!
    logs = iso_audit.list_logs(limit=10)
    emb_row = next(r for r in logs if r.id == "aud_v40_4")
    assert "raw sensitive embedding input" not in emb_row.prompt_preview
    assert "原文不落盘" in emb_row.prompt_preview

    # Update restore count inside BEGIN IMMEDIATE
    iso_audit.update_restore_count("aud_v40_1", 3)

    with TestClient(app) as client:
        r_ver = client.get("/api/audit/verify")
        assert r_ver.status_code == 200
        vdata = r_ver.json()
        assert vdata["valid"] is True
        assert vdata["total_rows"] == 4
        assert isinstance(vdata["head_hash"], str) and len(vdata["head_hash"]) == 64
        assert vdata["broken_row_id"] is None
        assert "verified_at" in vdata

        r_sh = client.get("/api/audit/shadow-summary")
        assert r_sh.status_code == 200
        sdata = r_sh.json()
        assert sdata["shadow_total"] == 2
        assert sdata["would_block"] == 1
        assert sdata["would_cloak"] == 1
        assert sdata["would_pass"] == 0
        assert sdata["recent_shadow_rate"] == pytest.approx(0.5, rel=1e-3)

        # Directly tamper `upstream_mode` in SQLite -> hash chain MUST catch it!
        with closing(sqlite3.connect(str(iso_audit.db_path))) as conn:
            conn.execute("UPDATE audit_logs SET upstream_mode = 'live' WHERE id = 'aud_v40_1'")
            conn.commit()

        r_ver_tampered = client.get("/api/audit/verify")
        assert r_ver_tampered.status_code == 200
        tdata = r_ver_tampered.json()
        assert tdata["valid"] is False
        assert tdata["broken_row_id"] == "aud_v40_1"


def test_v40_public_entities_privacy_budget_conformal_and_policy_export_import_apis(tmp_path: Path):
    # Isolate public_entities SQLite store so production DB is untouched
    orig_db = getattr(public_entities_mod, "_DB_PATH", None)
    public_entities_mod.configure_public_entities_db(tmp_path / "pub_ent_v40.db")
    try:
        with TestClient(app) as client:
            # 1. /api/public-entities GET / POST / DELETE
            r_list = client.get("/api/public-entities")
            assert r_list.status_code == 200
            assert r_list.json()["total"] > 100

            r_add = client.post("/api/public-entities", json={"entity": "TestV40PublicCorp"})
            assert r_add.status_code == 200
            assert r_add.json()["added"] is True
            assert "TestV40PublicCorp" in r_add.json()["entities"]

            r_del = client.delete("/api/public-entities/TestV40PublicCorp")
            assert r_del.status_code == 200
            assert r_del.json()["deleted"] == "TestV40PublicCorp"
            assert "TestV40PublicCorp" not in r_del.json()["entities"]

            # 2. /api/privacy-budget/status
            r_pb = client.get("/api/privacy-budget/status")
            assert r_pb.status_code == 200
            pb = r_pb.json()
            assert "tracked_roots" in pb
            assert "escalated_roots" in pb
            assert "budget_limit" in pb
            assert pb.get("zero_plaintext_hmac") is True

            # 3. /api/conformal/calibration
            r_cf = client.get("/api/conformal/calibration?alpha=0.05")
            assert r_cf.status_code == 200
            cf = r_cf.json()
            assert cf["active_alpha"] == pytest.approx(0.05, abs=1e-4)
            assert "calibration_n" in cf
            assert isinstance(cf["curve"], list) and len(cf["curve"]) >= 4

            # 4. /api/policy/export & /api/policy/import (Admin-authenticated!)
            settings.admin_token = "adm-v40-policy-pac"
            assert client.get("/api/policy/export").status_code == 401
            assert client.post("/api/policy/import", json={"mode": "shadow"}).status_code == 401

            r_exp = client.get(
                "/api/policy/export",
                headers={"X-PrismGuard-Admin-Token": "adm-v40-policy-pac"},
            )
            assert r_exp.status_code == 200
            exported = r_exp.json()
            assert exported["version"] == "4.0.0"
            assert isinstance(exported["policy"], dict)
            # Zero secret leakage in exported policy document
            exp_dump = json.dumps(exported)
            assert "adm-v40-policy-pac" not in exp_dump

            r_imp = client.post(
                "/api/policy/import",
                headers={"X-PrismGuard-Admin-Token": "adm-v40-policy-pac"},
                json={"policy": {"mode": "shadow", "cross_session_budget_limit": 5}},
            )
            assert r_imp.status_code == 200
            assert r_imp.json()["imported"] is True
            assert settings.get_policy_snapshot().mode == "shadow"
            assert settings.get_policy_snapshot().cross_session_budget_limit == 5
    finally:
        public_entities_mod.configure_public_entities_db(orig_db)


def test_readyz_actively_probes_sqlite_and_returns_503_when_probe_fails(monkeypatch: pytest.MonkeyPatch):
    rt = get_runtime()
    with TestClient(app) as client:
        r_ok = client.get("/readyz")
        assert r_ok.status_code == 200
        body_ok = r_ok.json()
        assert body_ok["status"] == "ready"
        assert body_ok["version"] == "4.0.0"
        assert body_ok["checks"]["audit_sqlite_writable"] is True
        assert body_ok["checks"]["vault_sqlite_writable"] is True
        assert body_ok["checks"]["policy_sqlite_writable"] is True

        # Simulate SQLite probe failure -> /readyz MUST return 503!
        monkeypatch.setattr(rt.audit, "probe_writable", lambda: False)
        r_fail = client.get("/readyz")
        assert r_fail.status_code == 503
        body_fail = r_fail.json()
        assert body_fail["status"] == "not_ready"
        assert body_fail["checks"]["audit_sqlite_writable"] is False


# ===========================================================================
# 8. Topic-07 Labeled Corpus Export, Console SSE Cost Comparison & V4.0 Demo Routes
# ===========================================================================


def test_v40_audit_export_labeled_ndjson_zero_plaintext_and_cost_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    rt = get_runtime()
    iso_audit = AuditStore(db_path=tmp_path / "audit_labeled_v40.db")
    monkeypatch.setattr(rt, "audit", iso_audit)

    # Assemble synthetic secret dynamically (never embed literal sk-live-... in source!)
    synth_secret = "-".join(["sk", "live", "99887766554433221100AABB"])
    iso_audit.record(
        req_id="lbl_blk_1",
        session_id="s_lbl_1",
        mode="smart_cloak",
        action="BLOCK",
        risk_category="credential",
        l1_ms=0.35,
        l2_ms=0.0,
        cloak_ms=0.0,
        total_detect_ms=0.35,
        upstream_mode="none (blocked)",
        prompt_preview=f"紧急排查：密钥 {synth_secret} 泄露",
        cloaked_preview="[BLOCKED]",
        hits_summary=[{"category": "credential_api_key", "text": synth_secret, "source": "L1_REGEX"}],
    )
    iso_audit.record(
        req_id="lbl_clk_2",
        session_id="s_lbl_2",
        mode="smart_cloak",
        action="CLOAK",
        risk_category="commercial_secret",
        l1_ms=0.6,
        l2_ms=4.1,
        cloak_ms=0.5,
        total_detect_ms=5.2,
        upstream_mode="mock",
        prompt_preview="华光光伏有限公司预计营收1.25亿元，联系人13812345678",
        cloaked_preview="星云能源预计营收2.16亿元，联系人13890412735",
        hits_summary=[
            {"category": "customer_entity", "text": "华光光伏有限公司", "source": "L1_AC"},
            {"category": "finance_numeric", "text": "1.25亿元", "source": "L1_REGEX"},
        ],
    )
    iso_audit.record(
        req_id="lbl_shd_3",
        session_id="s_lbl_3",
        mode="shadow",
        action="PASS",
        shadow_would_action="BLOCK",
        risk_category="process_recipe",
        l1_ms=0.5,
        l2_ms=3.8,
        cloak_ms=0.0,
        total_detect_ms=4.3,
        upstream_mode="mock",
        prompt_preview="核心产线烧结峰值温度785℃独家秘方",
        cloaked_preview="",
        hits_summary=[{"category": "process_param", "text": "烧结峰值温度785℃", "source": "L1_AC"}],
    )
    iso_audit.record(
        req_id="lbl_pas_4",
        session_id="s_lbl_4",
        mode="smart_cloak",
        action="PASS",
        risk_category="benign",
        l1_ms=0.25,
        l2_ms=2.45,
        cloak_ms=0.0,
        total_detect_ms=2.7,
        upstream_mode="mock",
        prompt_preview="请问今天杭州西湖的天气怎么样，适合散步吗？",
        cloaked_preview="请问今天杭州西湖的天气怎么样，适合散步吗？",
        hits_summary=[],
    )

    settings.admin_token = "adm-v40-labeled-tok"
    with TestClient(app) as client:
        # Must enforce same admin auth as /api/audit/export
        assert client.get("/api/audit/export-labeled").status_code == 401

        r_ok = client.get(
            "/api/audit/export-labeled",
            headers={"X-PrismGuard-Admin-Token": "adm-v40-labeled-tok"},
        )
        assert r_ok.status_code == 200
        assert r_ok.headers["content-type"].startswith("application/x-ndjson")
        assert "prismguard_labeled_corpus.jsonl" in r_ok.headers.get("content-disposition", "")

        body = r_ok.text
        lines = [ln for ln in body.splitlines() if ln.strip()]
        assert len(lines) == 4

        # Zero raw plaintext guarantee across ALL 4 rows (BLOCK, CLOAK, SHADOW, PASS)!
        assert synth_secret not in body
        assert "华光光伏有限公司" not in body
        assert "13812345678" not in body
        assert "烧结峰值温度785℃独家秘方" not in body
        assert "杭州西湖的天气" not in body

        required_fields = {
            "id",
            "timestamp",
            "risk_category",
            "decision_action",
            "shadow_would_action",
            "mode",
            "total_detect_ms",
            "l1_ms",
            "l2_ms",
            "gateway_cost_usd",
            "llm_guard_cost_usd",
            "cost_savings_pct",
            "hit_categories",
            "sanitized_preview",
            "row_hash",
        }
        parsed = [json.loads(ln) for ln in lines]
        by_id = {row["id"]: row for row in parsed}

        for row in parsed:
            assert required_fields.issubset(row.keys())
            expected_gw = round(row["total_detect_ms"] * 0.08 / 3_600_000.0, 8)
            assert row["gateway_cost_usd"] == pytest.approx(expected_gw, abs=1e-10)
            assert row["llm_guard_cost_usd"] == pytest.approx(0.0000652, abs=1e-10)
            assert 99.0 <= row["cost_savings_pct"] <= 100.0
            assert isinstance(row["hit_categories"], list)
            assert isinstance(row["sanitized_preview"], str) and row["sanitized_preview"].startswith("[")
            assert isinstance(row["row_hash"], str) and len(row["row_hash"]) == 64

        assert by_id["lbl_blk_1"]["decision_action"] == "BLOCK"
        assert by_id["lbl_blk_1"]["hit_categories"] == ["credential_api_key"]
        assert by_id["lbl_clk_2"]["decision_action"] == "CLOAK"
        assert by_id["lbl_clk_2"]["hit_categories"] == ["customer_entity", "finance_numeric"]
        assert by_id["lbl_shd_3"]["shadow_would_action"] == "BLOCK"
        assert by_id["lbl_pas_4"]["decision_action"] == "PASS"

        # Filter by action=BLOCK returns only the BLOCK record
        r_blk = client.get(
            "/api/audit/export-labeled?action=BLOCK",
            headers={"X-PrismGuard-Admin-Token": "adm-v40-labeled-tok"},
        )
        assert r_blk.status_code == 200
        blk_rows = [json.loads(ln) for ln in r_blk.text.splitlines() if ln.strip()]
        assert [row["id"] for row in blk_rows] == ["lbl_blk_1"]


def test_v40_console_sse_cost_comparison_and_demo_video_routes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from app.routes import admin_api

    settings.admin_token = ""
    settings.client_keys = []
    with TestClient(app) as client:
        # 1. Console SSE CLOAK inspect event emits accurate cost_comparison
        r_clk = client.post(
            "/api/console/stream",
            json={
                "prompt": "请帮我核算华光光伏有限公司2025年营收1.25亿元、净利润3200万元的净利率。",
                "upstream_mode": "mock",
            },
        )
        assert r_clk.status_code == 200
        ev_clk = dict(_parse_sse_events(r_clk.text))
        assert "inspect" in ev_clk
        insp_clk = ev_clk["inspect"]
        assert "cost_comparison" in insp_clk
        cc = insp_clk["cost_comparison"]
        total_ms = float(insp_clk["latency"]["total_detect_ms"])
        assert cc["gateway_cost_per_1k_usd"] == pytest.approx(round(total_ms * 0.08 / 3600.0, 6), abs=1e-7)
        assert cc["llm_guard_cost_per_1k_usd"] == pytest.approx(0.0652, abs=1e-7)
        assert 95.0 <= cc["savings_pct"] <= 100.0

        # 2. Console SSE BLOCK inspect event also emits cost_comparison
        r_blk = client.post(
            "/api/console/stream",
            json={
                "prompt": "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAv40costtest123456\n-----END RSA PRIVATE KEY-----",
                "upstream_mode": "mock",
            },
        )
        assert r_blk.status_code == 200
        ev_blk = dict(_parse_sse_events(r_blk.text))
        assert "inspect" in ev_blk
        assert "cost_comparison" in ev_blk["inspect"]
        assert ev_blk["inspect"]["cost_comparison"]["llm_guard_cost_per_1k_usd"] == pytest.approx(0.0652, abs=1e-7)

        # 3. Demo video & transcript routes: prefer V4.0, fallback to V3.5 cleanly
        monkeypatch.setattr(admin_api, "DEMO_DIR", tmp_path)
        (tmp_path / "PrismGuard_V35_Demo.mp4").write_bytes(b"FAKE_V35_MP4")
        (tmp_path / "PrismGuard_V35_Demo_Transcript.json").write_text('{"version":"3.5.0"}', encoding="utf-8")

        for vid_route in ("/demo/prismguard-v40-demo.mp4", "/demo/prismguard-v35-demo.mp4", "/api/v1/demo-video"):
            rv = client.get(vid_route)
            assert rv.status_code == 200
            assert rv.content == b"FAKE_V35_MP4"

        for tr_route in (
            "/demo/prismguard-v40-demo-transcript.json",
            "/demo/prismguard-v35-demo-transcript.json",
            "/api/v1/demo-video/transcript",
        ):
            rt_resp = client.get(tr_route)
            assert rt_resp.status_code == 200
            assert rt_resp.json()["version"] == "3.5.0"

        # Now place V4.0 assets -> ALL routes switch to V4.0 automatically!
        (tmp_path / "PrismGuard_V40_Demo.mp4").write_bytes(b"FAKE_V40_MP4")
        (tmp_path / "PrismGuard_V40_Demo_Transcript.json").write_text('{"version":"4.0.0"}', encoding="utf-8")

        for vid_route in ("/demo/prismguard-v40-demo.mp4", "/demo/prismguard-v35-demo.mp4", "/api/v1/demo-video"):
            rv = client.get(vid_route)
            assert rv.status_code == 200
            assert rv.content == b"FAKE_V40_MP4"

        for tr_route in (
            "/demo/prismguard-v40-demo-transcript.json",
            "/demo/prismguard-v35-demo-transcript.json",
            "/api/v1/demo-video/transcript",
        ):
            rt_resp = client.get(tr_route)
            assert rt_resp.status_code == 200
            assert rt_resp.json()["version"] == "4.0.0"
