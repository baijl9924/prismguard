"""Interface-level engineering hardening regression tests (Phases 1–3)."""

from __future__ import annotations

import base64
import pytest
from fastapi.testclient import TestClient

from app.cloak.file_gateway.inspector import _inspect_document_segments
from app.config import RuntimePolicy, settings
from app.main import app, get_runtime
from app.routes.security import _allowed_origin_hostnames, _parse_trusted_proxy_networks


# Minimal valid 1x1 PNG bytes for multimodal image guard testing
_TINY_PNG_B64 = base64.b64encode(
    bytes.fromhex(
        "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489"
        "0000000a49444154789c63000100000500010d0a2db40000000049454e44ae426082"
    )
).decode("ascii")

# Fake forged image (non-image text base64 under image/png data URI)
_FORGED_IMG_B64 = base64.b64encode(b"NOT_A_PNG_SECRET_PAYLOAD_sk-live-1234567890abcdef123456").decode("ascii")


def test_phase1_sanitized_session_header_on_openai_and_anthropic_error_paths() -> None:
    """Verify X-PrismGuard-Session is always sanitized (strict slug, no spaces/slashes/delimiters) on all 403 paths."""
    client = TestClient(app)
    dirty_sid = "sess dirty/path@123;bad"

    # 1. OpenAI forged image 403
    r1 = client.post(
        "/v1/chat/completions",
        headers={"X-PrismGuard-Session-Id": dirty_sid},
        json={
            "model": "gpt-4o-mini",
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "image_url", "image_url": {"url": f"data:image/png;base64,{_FORGED_IMG_B64}"}}
                    ],
                }
            ],
        },
    )
    assert r1.status_code == 403
    hdr1 = r1.headers.get("X-PrismGuard-Session", "")
    assert hdr1 and hdr1.isascii() and " " not in hdr1 and "/" not in hdr1

    # 2. OpenAI multimodal image block 403
    r2 = client.post(
        "/v1/chat/completions",
        headers={
            "X-PrismGuard-Session-Id": dirty_sid,
            "X-PrismGuard-Image-Guard": "block",
        },
        json={
            "model": "gpt-4o-mini",
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "image_url", "image_url": {"url": f"data:image/png;base64,{_TINY_PNG_B64}"}}
                    ],
                }
            ],
        },
    )
    assert r2.status_code == 403
    hdr2 = r2.headers.get("X-PrismGuard-Session", "")
    assert hdr2 and hdr2.isascii() and " " not in hdr2 and "/" not in hdr2

    # 3. Anthropic forged image 403
    r3 = client.post(
        "/v1/messages",
        headers={"X-PrismGuard-Session-Id": dirty_sid},
        json={
            "model": "claude-sonnet-4-5",
            "max_tokens": 64,
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "image",
                            "source": {"type": "base64", "media_type": "image/png", "data": _FORGED_IMG_B64},
                        }
                    ],
                }
            ],
        },
    )
    assert r3.status_code == 403
    hdr3 = r3.headers.get("X-PrismGuard-Session", "")
    assert hdr3 and hdr3.isascii() and " " not in hdr3 and "/" not in hdr3

    # 4. Anthropic multimodal image block 403
    r4 = client.post(
        "/v1/messages",
        headers={
            "X-PrismGuard-Session-Id": dirty_sid,
            "X-PrismGuard-Image-Guard": "block",
        },
        json={
            "model": "claude-sonnet-4-5",
            "max_tokens": 64,
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "image",
                            "source": {"type": "base64", "media_type": "image/png", "data": _TINY_PNG_B64},
                        }
                    ],
                }
            ],
        },
    )
    assert r4.status_code == 403
    hdr4 = r4.headers.get("X-PrismGuard-Session", "")
    assert hdr4 and hdr4.isascii() and " " not in hdr4 and "/" not in hdr4


def test_phase1_inspector_handles_empty_segments_without_assertion_error() -> None:
    rt = get_runtime()
    res, l1_list = _inspect_document_segments([], rt.decision, RuntimePolicy(), None)
    assert res.action == "PASS"
    assert l1_list == []


def test_phase1_security_caches_reflect_dynamic_settings_updates(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "trusted_proxies", ["10.0.0.0/8"])
    nets1 = _parse_trusted_proxy_networks()
    assert len(nets1) == 1 and str(nets1[0]) == "10.0.0.0/8"

    monkeypatch.setattr(settings, "trusted_proxies", ["172.16.0.0/12", "192.168.0.0/16"])
    nets2 = _parse_trusted_proxy_networks()
    assert len(nets2) == 2

    monkeypatch.setattr(settings, "allowed_origins", ["https://prism.example.com"])
    hosts1 = _allowed_origin_hostnames()
    assert "prism.example.com" in hosts1

    monkeypatch.setattr(settings, "allowed_origins", ["https://console.corp.local"])
    hosts2 = _allowed_origin_hostnames()
    assert "console.corp.local" in hosts2
    assert "prism.example.com" not in hosts2


def test_phase1_oss_ner_sla_flag_is_thread_local() -> None:
    """Verify OpenSourceNEREngine._last_sla_guarded is isolated per thread (no shared singleton race)."""
    import threading

    rt = get_runtime()
    rt.oss_ner._last_sla_guarded = True
    other_thread_val: list[bool] = []

    def _worker() -> None:
        other_thread_val.append(rt.oss_ner._last_sla_guarded)

    t = threading.Thread(target=_worker)
    t.start()
    t.join()
    assert other_thread_val == [False]
    assert rt.oss_ner._last_sla_guarded is True
    rt.oss_ner._last_sla_guarded = False


def test_phase2_multi_worker_sqlite_wal_rate_limiter(tmp_path) -> None:
    """Two separate TokenBucketRateLimiter instances (simulating 2 OS workers) share one atomic SQLite WAL bucket."""
    from app.routes.security import TokenBucketRateLimiter

    db = tmp_path / "shared_rl.db"
    worker_a = TokenBucketRateLimiter(max_keys=32, db_path=db)
    worker_b = TokenBucketRateLimiter(max_keys=32, db_path=db)

    ok1, _ = worker_a.allow("203.0.113.10", rpm=2, cost=1)
    ok2, _ = worker_b.allow("203.0.113.10", rpm=2, cost=1)
    ok3, retry_after = worker_a.allow("203.0.113.10", rpm=2, cost=1)
    assert ok1 is True
    assert ok2 is True
    assert ok3 is False
    assert retry_after >= 1

    # Reset via legacy `_buckets.clear()` must also clear SQLite WAL table cleanly
    worker_a._buckets.clear()
    ok4, _ = worker_b.allow("203.0.113.10", rpm=2, cost=1)
    assert ok4 is True


def test_phase2_atomic_secret_file_is_idempotent(tmp_path) -> None:
    from app.infra.atomic_secret import load_or_create_secret_file

    key_path = tmp_path / "secret.key"
    k1 = load_or_create_secret_file(key_path, size_bytes=32, hex_encode=True)
    k2 = load_or_create_secret_file(key_path, size_bytes=32, hex_encode=True)
    assert k1 == k2
    assert len(k1) == 64


def test_phase2_pydantic_internal_fields_excluded_from_json_and_preserved_on_copy() -> None:
    from app.schemas import HitSpan, L2Scores

    span = HitSpan(
        start=0,
        end=4,
        text="Test",
        category="customer_entity",
        source="OSS_NER",
        meta={"is_public_entity": True},
    )
    assert "meta" not in span.model_dump()
    assert span.model_copy().meta == {"is_public_entity": True}

    scores = L2Scores(public_whitelist_sim=0.3, block_public_sim=0.25, cloak_public_sim=0.45)
    dumped = scores.model_dump()
    assert "block_public_sim" not in dumped
    assert "cloak_public_sim" not in dumped
    copied = scores.model_copy(update={"conformal_abstained": True})
    assert copied.block_public_sim == 0.25
    assert copied.cloak_public_sim == 0.45


def test_phase2_create_app_supports_isolated_runtime_dependency_injection(tmp_path) -> None:
    """`create_app(runtime_override=...)` injects a completely isolated Audit/KB/Vault runtime via app.state."""
    from app.main import create_app
    from app.proxy.audit import AuditStore
    from app.runtime import GatewayConfig, GatewayRuntime

    base_rt = get_runtime()
    isolated_audit = AuditStore(db_path=tmp_path / "isolated_audit.db")
    isolated_rt = GatewayRuntime(
        config=GatewayConfig(
            kb_db_path=tmp_path / "iso_kb.db",
            vault_db_path=tmp_path / "iso_vaults.db",
            audit_db_path=tmp_path / "isolated_audit.db",
            eager_ner_warmup=False,
        ),
        kb=base_rt.kb,
        l1=base_rt.l1,
        l2=base_rt.l2,
        oss_ner=base_rt.oss_ner,
        arbiter=base_rt.arbiter,
        decision=base_rt.decision,
        audit=isolated_audit,
        upstream=base_rt.upstream,
    )
    isolated_app = create_app(runtime_override=isolated_rt)
    client = TestClient(isolated_app)
    r = client.get("/api/audit/metrics")
    assert r.status_code == 200
    assert r.json()["total_requests"] == 0
    assert isolated_app.state.runtime is isolated_rt
    assert get_runtime() is not isolated_rt


def test_phase2_zero_reverse_imports_of_app_main_and_zero_object_setattr() -> None:
    import pathlib

    app_dir = pathlib.Path(__file__).resolve().parent.parent / "app"
    reverse_imports = []
    setattr_hits = []
    for p in sorted(app_dir.rglob("*.py")):
        txt = p.read_text(encoding="utf-8")
        if "from app.main import" in txt or "import app.main" in txt:
            reverse_imports.append(p.name)
        if "object.__setattr__" in txt:
            setattr_hits.append(p.name)
    assert reverse_imports == []
    assert setattr_hits == []


def test_phase3_interface_zero_plaintext_egress_and_split_chunk_restoration(
    make_isolated_gateway_app,
) -> None:
    """End-to-end interface test through GovernanceGateway + ScriptedUpstreamAdapter + real SQLite WAL."""
    import json
    from app.proxy.upstream.protocol import UpstreamStreamEvent
    from conftest import ScriptedUpstreamAdapter

    captured_msgs: list[str] = []

    class _CapturingSplitUpstream(ScriptedUpstreamAdapter):
        async def stream_chat_events(self, messages, **kwargs):
            cloaked_user = str(messages[-1]["content"])
            captured_msgs.append(cloaked_user)
            mid = max(1, len(cloaked_user) // 2)
            yield UpstreamStreamEvent(type="content_delta", text="确认：" + cloaked_user[:mid])
            yield UpstreamStreamEvent(type="content_delta", text=cloaked_user[mid:])
            yield UpstreamStreamEvent(type="finish_reason", finish_reason="stop")

    cap_up = _CapturingSplitUpstream()
    iso_app2, iso_rt2, _ = make_isolated_gateway_app(upstream=cap_up)
    client2 = TestClient(iso_app2)

    resp = client2.post(
        "/v1/chat/completions",
        headers={"X-PrismGuard-Session-Id": "phase3 split/test"},
        json={
            "model": "gpt-4o-mini",
            "stream": True,
            "messages": [
                {
                    "role": "user",
                    "content": "客户光耀新能源有限公司拟采购组件，预计今年营收 48.6 亿元，请给出经营建议。",
                }
            ],
        },
    )
    assert resp.status_code == 200
    assert resp.headers["X-PrismGuard-Decision"] == "CLOAK"
    # Sanitized session header invariant
    sess_hdr = resp.headers["X-PrismGuard-Session"]
    assert " " not in sess_hdr and "/" not in sess_hdr

    # 1. Zero plaintext egress across the external Seam!
    assert len(captured_msgs) == 1
    assert "光耀新能源有限公司" not in captured_msgs[0]
    assert "48.6" not in captured_msgs[0]

    # 2. Cross-chunk streaming restoration invariant!
    restored_chunks: list[str] = []
    for line in resp.text.splitlines():
        if line.startswith("data: ") and line != "data: [DONE]":
            obj = json.loads(line[6:])
            delta = (obj.get("choices") or [{}])[0].get("delta") or {}
            if delta.get("content"):
                restored_chunks.append(delta["content"])
    full_restored = "".join(restored_chunks)
    assert "光耀新能源有限公司" in full_restored
    assert "48.6" in full_restored

    # 3. Real SQLite WAL audit record finalized with restore_count > 0!
    logs = iso_rt2.audit.list_recent(limit=5)
    assert len(logs) == 1
    assert logs[0].action == "CLOAK"
    assert logs[0].restore_count > 0


def test_phase3_egress_handle_single_open_and_responses_multimodal_audit(
    make_isolated_gateway_app,
) -> None:
    """Verify EgressHandle single-open invariant and Responses multimodal_image_unscanned audit parity."""
    from app.proxy.gateway import EgressHandle

    iso_app, iso_rt, _ = make_isolated_gateway_app()
    handle = EgressHandle(vault=None, audit_store=iso_rt.audit, request_id="req_test_once")
    _ = handle.open()
    with pytest.raises(RuntimeError, match="only be opened once"):
        handle.open()

    client = TestClient(iso_app)
    r = client.post(
        "/v1/responses",
        headers={"X-PrismGuard-Image-Guard": "audit"},
        json={
            "model": "gpt-4o-mini",
            "input": [
                {
                    "type": "message",
                    "role": "user",
                    "content": [
                        {"type": "input_text", "text": "Hello, what is the weather?"},
                        {"type": "input_image", "image_url": f"data:image/png;base64,{_TINY_PNG_B64}"},
                    ],
                }
            ],
        },
    )
    assert r.status_code == 200
    assert r.headers.get("X-PrismGuard-Multimodal-Images") == "1"
    logs = iso_rt.audit.list_recent(limit=5)
    assert len(logs) == 1
    assert logs[0].risk_category == "multimodal_image_unscanned"
    assert any(h.get("category") == "multimodal_image_unscanned" for h in logs[0].hits_summary)


def test_phase3_privacy_budget_escalated_header_emitted_via_gateway(
    make_isolated_gateway_app,
) -> None:
    """Verify X-PrismGuard-Privacy-Budget-Escalated is emitted when cross-session RootGuard escalates."""
    iso_app, _iso_rt, upstream = make_isolated_gateway_app(budget_limit=3)
    client = TestClient(iso_app)
    prompt = "客户华光光伏科技有限公司2026年Q3预计营收 48.6 亿元，净利润 12.4 亿元，请做财务分析。"

    # Default cross_session_budget_limit=3 allows 2 distinct sessions in linear mode, then escalates on the 3rd
    for idx in (1, 2):
        r = client.post(
            "/v1/chat/completions",
            headers={"X-PrismGuard-Session-Id": f"rg_s{idx}"},
            json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": prompt}]},
        )
        assert r.status_code == 200
        assert r.headers["X-PrismGuard-Decision"] == "CLOAK"
        assert r.headers.get("X-PrismGuard-Privacy-Budget-Escalated") is None

    r3 = client.post(
        "/v1/chat/completions",
        headers={"X-PrismGuard-Session-Id": "rg_s3"},
        json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": prompt}]},
    )
    assert r3.status_code == 200
    assert r3.headers["X-PrismGuard-Decision"] == "CLOAK"
    assert r3.headers.get("X-PrismGuard-Privacy-Budget-Escalated") == "true"
    # Verify escalated 3rd session actually switched to PAPILLON symbolic delegation (zero scaled exact digits)
    sent_3rd = str(upstream.calls[-1].messages[-1]["content"])
    assert "48.6" not in sent_3rd and "12.4" not in sent_3rd
    assert "[[FIN_" in sent_3rd


def test_phase3_anthropic_codec_block_and_thinking_restore_parity(
    make_isolated_gateway_app,
) -> None:
    """Verify AnthropicMessagesCodec 403 error shape + non-streaming thinking/text restoration & audit."""
    from app.proxy.upstream.protocol import UpstreamCompletion
    from conftest import ScriptedUpstreamAdapter

    captured: list[str] = []

    class _ThinkingEchoUpstream(ScriptedUpstreamAdapter):
        async def complete_chat_structured(self, messages, **kwargs):
            cloaked = str(messages[-1]["content"])
            captured.append(cloaked)
            return UpstreamCompletion(
                content=f"结论：{cloaked}",
                reasoning_content=f"推理：{cloaked}",
                finish_reason="stop",
            )

    iso_app, iso_rt, _ = make_isolated_gateway_app(upstream=_ThinkingEchoUpstream())
    client = TestClient(iso_app)

    # 1. Non-streaming CLOAK restores both thinking and text blocks and records restore_count > 0
    r = client.post(
        "/v1/messages",
        headers={"X-PrismGuard-Session-Id": "anth phase3/1"},
        json={
            "model": "claude-3-5-sonnet-20241022",
            "max_tokens": 256,
            "messages": [
                {
                    "role": "user",
                    "content": "客户光耀新能源有限公司拟申报营收 48.6 亿元，请给出简短建议。",
                }
            ],
        },
    )
    assert r.status_code == 200
    assert r.headers["X-PrismGuard-Decision"] == "CLOAK"
    assert " " not in r.headers["X-PrismGuard-Session"]
    assert len(captured) == 1
    assert "光耀新能源有限公司" not in captured[0]

    body = r.json()
    assert body["type"] == "message"
    thinking_blocks = [b for b in body["content"] if b.get("type") == "thinking"]
    text_blocks = [b for b in body["content"] if b.get("type") == "text"]
    assert len(thinking_blocks) == 1 and "光耀新能源有限公司" in thinking_blocks[0]["thinking"]
    assert len(text_blocks) == 1 and "光耀新能源有限公司" in text_blocks[0]["text"]

    # 2. Anthropic 403 block response preserves Anthropic error schema + request-id header
    r_blk = client.post(
        "/v1/messages",
        json={
            "model": "claude-3-5-sonnet-20241022",
            "max_tokens": 128,
            "messages": [
                {
                    "role": "user",
                    "content": "请帮我解析这个密钥 sk-live-9876543210abcdef1234567890abcdef 和 AKIAIOSFODNN7EXAMPLE",
                }
            ],
        },
    )
    assert r_blk.status_code == 403
    assert r_blk.headers.get("X-PrismGuard-Decision") == "BLOCK"
    assert r_blk.headers.get("request-id") == r_blk.headers.get("X-PrismGuard-Request-Id")
    err_body = r_blk.json()
    assert err_body["type"] == "error"
    assert err_body["error"]["type"] == "permission_error"
    assert "[PrismGuard BLOCK]" in err_body["error"]["message"]

