"""V4.3 Production Reliability, Fail-Closed Persistence, Responses API Fidelity & PII/Cache Hardening Tests."""

from __future__ import annotations

import json
import os
import sqlite3
import stat
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import PolicyPersistenceError, RuntimePolicy, Settings, settings
from app.engine.kb_store import KnowledgeBaseStore
from app.engine.l2_semantic import L2SemanticEngine
from app.engine.oss_detectors.secrets import scan_structured_secrets
from app.main import app, create_app
from app.proxy.audit import AuditStore
from app.proxy.upstream import UpstreamProxy
from app.routes import responses_proxy as resp_mod
from app.routes.admin_api import _probe_sqlite_writable
from app.runtime import GatewayConfig, GatewayRuntime, get_runtime


# ---------------------------------------------------------------------------
# 1. Fail-Closed Policy Persistence (No Fake 200 / Zero Multi-Worker Split-Brain)
# ---------------------------------------------------------------------------


def test_v43_policy_persistence_failure_returns_503_and_prevents_split_brain(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    pol_db = tmp_path / "policy_split.db"
    w1 = Settings(policy_db_path=pol_db)
    w2 = Settings(policy_db_path=pol_db)
    assert w1.policy.mode == "smart_cloak"
    assert w2.policy.mode == "smart_cloak"

    # Simulate DB write failure on Worker 1 -> MUST raise PolicyPersistenceError & NOT mutate in-memory state!
    def _broken_connect(*_args: Any, **_kwargs: Any) -> sqlite3.Connection:
        raise sqlite3.OperationalError("attempt to write a readonly database")

    monkeypatch.setattr(w1, "_connect_policy_db", _broken_connect)
    with pytest.raises(PolicyPersistenceError):
        w1.update_policy({"mode": "strict"})

    assert w1.policy.mode == "smart_cloak", "In-memory policy MUST NOT diverge on DB write failure!"
    w2.sync_policy_from_db(force=True)
    assert w2.policy.mode == "smart_cloak"

    # Verify HTTP API PUT /api/policy and POST /api/policy/import both return 503 (never fake 200!)
    iso_rt = GatewayRuntime(
        GatewayConfig(
            kb_db_path=tmp_path / "kb.db",
            vault_db_path=tmp_path / "vaults.db",
            audit_db_path=tmp_path / "audit.db",
            eager_ner_warmup=False,
        ),
        app_settings=w1,
    )
    iso_app = create_app(runtime_override=iso_rt)
    with TestClient(iso_app) as client:
        r_put = client.put("/api/policy", json={"mode": "strict"})
        assert r_put.status_code == 503
        r_imp = client.post("/api/policy/import", json={"policy": {"mode": "strict"}})
        assert r_imp.status_code == 503
        assert w1.policy.mode == "smart_cloak"


# ---------------------------------------------------------------------------
# 2. Restart `.env` Override Precedence Across Persisted SQLite Policy Volume
# ---------------------------------------------------------------------------


def test_v43_env_overrides_take_effect_after_offline_seed_restart(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    pol_db = tmp_path / "restart_policy.db"
    for k in (
        "UPSTREAM_API_KEY",
        "UPSTREAM_ANTHROPIC_API_KEY",
        "PRISM_UPSTREAM_MODE",
        "PRISM_MULTIMODAL_IMAGE_GUARD",
        "PRISM_CROSS_SESSION_BUDGET_LIMIT",
        "PRISM_CONFORMAL_ALPHA",
        "PRISM_FPE_ENABLED",
        "PRISM_DEFAULT_MODE",
    ):
        monkeypatch.delenv(k, raising=False)

    # First boot offline -> seeds defaults in SQLite (mock, audit, budget=3)
    s_first = Settings(policy_db_path=pol_db)
    assert s_first.policy.upstream_mode == "mock"
    assert s_first.policy.multimodal_image_guard == "audit"
    assert s_first.policy.cross_session_budget_limit == 3

    # Operator edits `.env` and restarts container with same mounted SQLite DB
    monkeypatch.setenv("UPSTREAM_API_KEY", "sk-live-restarted-key-123456")
    monkeypatch.setenv("PRISM_MULTIMODAL_IMAGE_GUARD", "block")
    monkeypatch.setenv("PRISM_CROSS_SESSION_BUDGET_LIMIT", "1")
    monkeypatch.setenv("PRISM_CONFORMAL_ALPHA", "0.02")
    monkeypatch.setenv("PRISM_FPE_ENABLED", "false")

    s_second = Settings(policy_db_path=pol_db)
    assert s_second.policy.upstream_mode == "live"
    assert s_second.policy.multimodal_image_guard == "block"
    assert s_second.policy.cross_session_budget_limit == 1
    assert abs(s_second.policy.conformal_risk_alpha - 0.02) < 1e-6
    assert s_second.policy.fpe_enabled is False
    assert "multimodal_image_guard" in s_second.env_overrides
    assert "cross_session_budget_limit" in s_second.env_overrides
    assert "upstream_mode" in s_second.env_overrides

    # If admin explicitly locks upstream_mode="mock" via Admin API, restart without PRISM_UPSTREAM_MODE preserves it
    s_second.update_policy({"upstream_mode": "mock"})
    s_third = Settings(policy_db_path=pol_db)
    assert s_third.policy.upstream_mode == "mock"

    # Explicit PRISM_UPSTREAM_MODE=live still overrides even admin lock
    monkeypatch.setenv("PRISM_UPSTREAM_MODE", "live")
    s_fourth = Settings(policy_db_path=pol_db)
    assert s_fourth.policy.upstream_mode == "live"


# ---------------------------------------------------------------------------
# 3. Responses API Strict Fallback (Zero Duplicate Billing on Timeout / Bad JSON)
# ---------------------------------------------------------------------------


def test_v43_responses_api_no_duplicate_request_on_timeout_or_invalid_json(
    monkeypatch: pytest.MonkeyPatch,
):
    rt = get_runtime()
    monkeypatch.setattr(rt.upstream, "effective_mode", lambda override=None, **kw: "live")
    monkeypatch.setattr(settings, "upstream_api_key", "sk-test-resp-v43")

    for scenario, expected_status, expected_calls in (
        ("read_timeout", 504, 1),
        ("invalid_json", 502, 1),
        ("http_400", 400, 1),
        ("http_404_downgrade", 200, 2),
    ):
        call_paths: list[str] = []

        def _handler(req: httpx.Request, _sc: str = scenario) -> httpx.Response:
            call_paths.append(req.url.path)
            if req.url.path.endswith("/responses"):
                if _sc == "read_timeout":
                    raise httpx.ReadTimeout("upstream slow", request=req)
                if _sc == "invalid_json":
                    return httpx.Response(200, content=b"{not-valid-json", headers={"content-type": "application/json"})
                if _sc == "http_400":
                    return httpx.Response(400, json={"error": {"message": "bad request"}})
                if _sc == "http_404_downgrade":
                    return httpx.Response(404, json={"error": {"message": "not found"}})
            return httpx.Response(
                200,
                json={
                    "id": "chatcmpl_fallback",
                    "object": "chat.completion",
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": "Fallback ok"}, "finish_reason": "stop"}],
                },
            )

        mock_client = httpx.AsyncClient(transport=httpx.MockTransport(_handler))
        monkeypatch.setattr(rt.upstream, "get_async_client", lambda _c=mock_client: _c)
        monkeypatch.setattr(rt.upstream, "_get_client", lambda _c=mock_client: _c)
        with TestClient(app) as client:
            r = client.post(
                "/v1/responses",
                json={"model": "gpt-4o-mini", "input": "请简述太阳能电池的工作原理。", "stream": False},
            )
            assert r.status_code == expected_status, f"{scenario}: got {r.status_code} ({r.text})"
            assert len(call_paths) == expected_calls, f"{scenario}: expected {expected_calls} upstream calls, got {call_paths}"
            assert "x-prismguard-policy-version" in {k.lower() for k in r.headers.keys()}


# ---------------------------------------------------------------------------
# 4. Responses API Multi-Turn Context Preservation on Chat Completions Fallback
# ---------------------------------------------------------------------------


def test_v43_responses_api_preserves_multiturn_context_on_chat_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    iso_store = resp_mod._ResponseSessionLinkStore(db_path=tmp_path / "resp_hist.db")
    monkeypatch.setattr(resp_mod, "_resp_session_links", iso_store)

    rt = get_runtime()
    monkeypatch.setattr(rt.upstream, "effective_mode", lambda override=None, **kw: "live")
    monkeypatch.setattr(settings, "upstream_api_key", "sk-test-resp-hist")

    captured_chat_payloads: list[dict[str, Any]] = []

    def _handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/responses"):
            return httpx.Response(404, json={"error": {"message": "responses unsupported"}})
        body = json.loads(req.content.decode("utf-8"))
        captured_chat_payloads.append(body)
        if len(captured_chat_payloads) == 1:
            reply = "好的，我记住了你最喜欢蓝色。"
        else:
            reply = "你刚才说你喜欢蓝色。"
        return httpx.Response(
            200,
            json={
                "id": f"chatcmpl_t{len(captured_chat_payloads)}",
                "object": "chat.completion",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": reply}, "finish_reason": "stop"}],
            },
        )

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(_handler))
    monkeypatch.setattr(rt.upstream, "get_async_client", lambda: mock_client)
    monkeypatch.setattr(rt.upstream, "_get_client", lambda: mock_client)

    with TestClient(app) as client:
        r1 = client.post(
            "/v1/responses",
            json={"model": "gpt-4o-mini", "input": "我喜欢蓝色。", "stream": False},
        )
        assert r1.status_code == 200
        resp1_id = r1.json()["id"]

        # Verify SQLite row stores encrypted history_blob (ZERO plaintext!)
        conn = sqlite3.connect(str(tmp_path / "resp_hist.db"))
        row = conn.execute("SELECT history_blob FROM response_sessions WHERE response_id = ?", (resp1_id,)).fetchone()
        conn.close()
        assert row is not None and str(row[0]).startswith("enc:resp1:")
        assert "蓝色" not in str(row[0])

        # Turn 2 with previous_response_id MUST forward Turn 1 user + Turn 1 assistant + Turn 2 user!
        r2 = client.post(
            "/v1/responses",
            json={
                "model": "gpt-4o-mini",
                "previous_response_id": resp1_id,
                "input": "我刚才说了什么颜色？",
                "stream": False,
            },
        )
        assert r2.status_code == 200
        assert len(captured_chat_payloads) == 2
        turn2_msgs = captured_chat_payloads[1]["messages"]
        assert len(turn2_msgs) == 3
        assert turn2_msgs[0]["role"] == "user" and "蓝色" in turn2_msgs[0]["content"]
        assert turn2_msgs[1]["role"] == "assistant" and "蓝色" in turn2_msgs[1]["content"]
        assert turn2_msgs[2]["role"] == "user" and "什么颜色" in turn2_msgs[2]["content"]


# ---------------------------------------------------------------------------
# 5. Real SQLite Disk-Write Probe for /readyz (Catches Readonly / Broken Policy DB)
# ---------------------------------------------------------------------------


def test_v43_readyz_fails_503_on_readonly_or_corrupt_sqlite_db(tmp_path: Path):
    # (a) Real disk-write probe MUST reject a read-only SQLite file!
    ro_db = tmp_path / "readonly_policy.db"
    s_ro = Settings(policy_db_path=ro_db)
    assert _probe_sqlite_writable(ro_db, "SELECT version FROM policy_meta WHERE id = 1", expected_configured=True) is True

    os.chmod(ro_db, stat.S_IREAD)
    try:
        with pytest.raises(sqlite3.OperationalError):
            _probe_sqlite_writable(ro_db, "SELECT version FROM policy_meta WHERE id = 1", expected_configured=True)

        iso_rt = GatewayRuntime(
            GatewayConfig(
                kb_db_path=tmp_path / "kb.db",
                vault_db_path=tmp_path / "vaults.db",
                audit_db_path=tmp_path / "audit.db",
                eager_ner_warmup=False,
            ),
            app_settings=s_ro,
        )
        iso_app = create_app(runtime_override=iso_rt)
        with TestClient(iso_app) as client:
            r = client.get("/readyz")
            assert r.status_code == 503
            body = r.json()
            assert body["status"] == "not_ready"
            assert body["checks"]["policy_sqlite_writable"] is False
    finally:
        os.chmod(ro_db, stat.S_IREAD | stat.S_IWRITE)

    # (b) Broken DB path at startup MUST keep policy_db_configured=True and fail /readyz with 503!
    bad_dir_as_db = tmp_path / "not_a_file_dir"
    bad_dir_as_db.mkdir()
    s_bad = Settings(policy_db_path=bad_dir_as_db)
    assert s_bad._policy_db_healthy is False
    assert s_bad._policy_db_path == bad_dir_as_db
    iso_rt2 = GatewayRuntime(
        GatewayConfig(
            kb_db_path=tmp_path / "kb2.db",
            vault_db_path=tmp_path / "vaults2.db",
            audit_db_path=tmp_path / "audit2.db",
            eager_ner_warmup=False,
        ),
        app_settings=s_bad,
    )
    with TestClient(create_app(runtime_override=iso_rt2)) as client2:
        r2 = client2.get("/readyz")
        assert r2.status_code == 503
        assert r2.json()["checks"]["policy_sqlite_writable"] is False

    # (c) AuditStore.probe_writable() MUST also reject read-only audit DB
    ro_audit_db = tmp_path / "ro_audit.db"
    audit_store = AuditStore(db_path=ro_audit_db)
    assert audit_store.probe_writable() is True
    os.chmod(ro_audit_db, stat.S_IREAD)
    try:
        with pytest.raises(sqlite3.OperationalError):
            audit_store.probe_writable()
    finally:
        os.chmod(ro_audit_db, stat.S_IREAD | stat.S_IWRITE)


# ---------------------------------------------------------------------------
# 6. Anthropic-Only API Key Activates Native Live Mode (Not Mock!)
# ---------------------------------------------------------------------------


def test_v43_anthropic_only_key_enters_live_native_mode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.delenv("UPSTREAM_API_KEY", raising=False)
    monkeypatch.delenv("UPSTREAM_ANTHROPIC_BASE_URL", raising=False)
    monkeypatch.delenv("PRISM_UPSTREAM_MODE", raising=False)
    monkeypatch.setenv("UPSTREAM_ANTHROPIC_API_KEY", "sk-ant-only-live-test-key")

    s_anth = Settings(policy_db_path=tmp_path / "anth_only.db")
    assert s_anth.policy.upstream_mode == "live"
    assert s_anth.public_policy_view()["has_live_api_key"] is True
    assert s_anth.public_policy_view()["has_anthropic_api_key"] is True

    proxy = UpstreamProxy(s_anth)
    assert proxy.is_native_anthropic_configured() is True
    assert proxy.effective_mode(for_anthropic=True) == "live"
    assert proxy.effective_mode(for_anthropic=False) == "mock"
    ep, hdrs = proxy._anthropic_base_and_headers()
    assert ep == "https://api.anthropic.com/v1/messages"
    assert hdrs["x-api-key"] == "sk-ant-only-live-test-key"


# ---------------------------------------------------------------------------
# 7. Zero-Plaintext Salted L2 Vector Cache + NIST/GDPR PII + Protection Receipt
# ---------------------------------------------------------------------------


def test_v43_salted_l2_vector_cache_bit_exact_and_zero_plaintext():
    kb = KnowledgeBaseStore()
    l2 = L2SemanticEngine(kb)
    pol = RuntimePolicy(mode="smart_cloak")
    text = "请整理本季度未公开光伏组件内部报价底价和重点海外客户返点方案。"

    s1, _ = l2.score(text, pol)
    tel1 = l2.get_pool_telemetry()
    s2, _ = l2.score(text, pol)
    tel2 = l2.get_pool_telemetry()

    assert abs(s1.sensitive_cloak_sim - s2.sensitive_cloak_sim) < 1e-6
    assert abs(s1.process_block_sim - s2.process_block_sim) < 1e-6
    assert tel2["seg_cache_hits"] > tel1["seg_cache_hits"]
    # Verify NO plaintext string keys exist in cache (only 16-byte salted blake2b digests)
    for k in l2._seg_vec_cache.keys():
        assert isinstance(k, bytes) and len(k) == 16


def test_v43_nist_gdpr_zip4_useragent_e164_pii_and_zero_benign_fp():
    out_zip4 = scan_structured_secrets("Can we schedule a follow-up with our customer? They live in 34217-3687.")
    assert any(h.category == "pii_address_en" and h.text == "34217-3687" for h in out_zip4.pii_hits)

    out_ua = scan_structured_secrets(
        "New intern to the 90683-2783 ICU. Please assign Mozilla/5.0 (X11; Linux i686) AppleWebKit/537.36."
    )
    assert any(h.category == "pii_address_en" and h.text == "90683-2783" for h in out_ua.pii_hits)
    assert any(h.category == "pii_device_fingerprint" for h in out_ua.pii_hits)

    out_e164 = scan_structured_secrets("Direct callback number: +44 20 7946 0958 for contract review.")
    assert any(h.category == "pii_phone_intl" for h in out_e164.pii_hits)

    # Benign standard/order/dev code MUST NOT false-positive!
    out_std = scan_structured_secrets("Reference standard ISO-12345-6789 and order #90683-2783 in public docs.")
    assert not any(h.category == "pii_address_en" for h in out_std.pii_hits)

    out_code = scan_structured_secrets(
        '```python\nheaders = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64)"}\nreturn requests.get(url, headers=headers)\n```'
    )
    assert not any(h.category == "pii_device_fingerprint" for h in out_code.pii_hits)


def test_v43_inspect_and_cloak_emit_policy_version_and_protection_receipt():
    with TestClient(app) as client:
        r_insp = client.post("/api/v1/inspect", json={"text": "给慕尼黑星耀能源报价营收24.00亿元，毛利4.80亿元。"})
        assert r_insp.status_code == 200
        j_insp = r_insp.json()
        assert "policy_version" in j_insp
        assert j_insp["protection_receipt"]["decision"] == "CLOAK"
        assert j_insp["protection_receipt"]["detected_spans"] >= 1

        r_clk = client.post("/api/v1/cloak", json={"text": "给慕尼黑星耀能源报价营收24.00亿元，毛利4.80亿元。"})
        assert r_clk.status_code == 200
        j_clk = r_clk.json()
        assert "policy_version" in j_clk
        rcpt = j_clk["protection_receipt"]
        assert rcpt["decision"] == "CLOAK"
        assert rcpt["replaced_mappings"] >= 1
        assert rcpt["residual_plaintext_check_passed"] is True
        assert rcpt["residual_plaintext_count"] == 0
