"""PrismGuard V4.4 Multi-Worker Consistency, Protocol Fidelity, FPE & Bilingual PII Regression Suite.

Covers every Round 2 finding end-to-end:
- H1: Startup env override atomic CAS merge (never overwrites concurrent Admin API v2 at the same version)
- H2: Multi-worker concurrent same-session alias allocation + committed-winner collision reconciliation & remap
- H3: Policy DB corruption / missing row / write-trigger fault -> /readyz 503 + cold-start traffic 503 + auto-recovery
- H4: docker-compose.yml env passthrough (`PRISM_UPSTREAM_MODE` + `${VAR:-}` non-destructive defaults across restarts)
- M1–M4: Native Responses 200 history persistence (stream & non-stream), oversized truncation, unknown prev_id 400,
  Turn 1 instructions non-inheritance, native SSE preflight/malformed/incomplete failure events, tools.strict +
  nested tool_choice + text.format -> response_format translation
- M5 + L4: Atomic PolicySnapshot receipt/version consistency & headers across PASS/CLOAK/BLOCK
- M6: 1,000x deterministic international/domestic phone & ID FPE round-trips (0 failures)
- M7: Runtime OpenBLAS single-thread cap regardless of NumPy import order (while honoring explicit override)
- M8: Explicit per-store SQLite durability PRAGMAs (control-plane Policy FULL vs data-plane Vault/Probe NORMAL)
- M9: Bilingual CN/EN structured PII coverage + Email label / geography trivia false-positive exclusion
- L1, L2, L3, L5: Chat n>1 400 rejection, MCP per-session negotiated protocol version header, DOCX run-style
  preservation, and L2 real `dropped_requests` telemetry
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import threading
from contextlib import closing
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from app.cloak.fpe import fpe_decrypt_token, fpe_encrypt_token
from app.cloak.vault import VaultManager, apply_alias_remaps_to_text
from app.config import REPO_ROOT, RuntimePolicy, Settings, settings
from app.main import app, create_app
from app.routes.admin_api import _probe_sqlite_writable
from app.routes.responses_proxy import _ResponseSessionLinkStore
from app.runtime import GatewayConfig, GatewayRuntime


# ---------------------------------------------------------------------------
# H1: Startup Env Override Atomic CAS Merge vs Concurrent Admin API Update
# ---------------------------------------------------------------------------


def test_h1_startup_env_override_cas_preserves_concurrent_admin_update(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = tmp_path / "policy_cas.db"
    # Clear any ambient policy env vars first
    for k in (
        "PRISM_DEFAULT_MODE",
        "PRISM_MULTIMODAL_IMAGE_GUARD",
        "PRISM_UPSTREAM_MODE",
        "PRISM_FPE_ENABLED",
        "PRISM_CROSS_SESSION_BUDGET_LIMIT",
    ):
        monkeypatch.delenv(k, raising=False)

    s_admin = Settings(policy_db_path=db)
    assert s_admin._policy_version == 1
    assert s_admin.policy.mode == "smart_cloak"

    orig_apply = Settings._apply_explicit_env_overrides
    entered = threading.Event()
    proceed = threading.Event()

    def _paused_apply(self: Settings, loaded: RuntimePolicy, admin_ovr: set[str] | None = None):
        res = orig_apply(self, loaded, admin_ovr)
        entered.set()
        assert proceed.wait(timeout=10.0)
        return res

    monkeypatch.setenv("PRISM_MULTIMODAL_IMAGE_GUARD", "block")
    monkeypatch.setattr(Settings, "_apply_explicit_env_overrides", _paused_apply)

    boot_holder: list[Settings] = []
    boot_err: list[Exception] = []

    def _boot_worker() -> None:
        try:
            boot_holder.append(Settings(policy_db_path=db))
        except Exception as exc:
            boot_err.append(exc)

    t = threading.Thread(target=_boot_worker)
    t.start()
    assert entered.wait(timeout=10.0)

    # Concurrent Admin API commits `mode=strict` at v2 while boot worker is paused after reading v1!
    s_admin.update_policy({"mode": "strict"})
    assert s_admin._policy_version == 2
    assert s_admin.policy.mode == "strict"

    proceed.set()
    t.join(timeout=10.0)
    assert not boot_err, f"Boot worker failed: {boot_err}"
    s_boot = boot_holder[0]

    # Boot worker MUST detect CAS version mismatch, re-read v2 (strict), merge block, and commit v3!
    assert s_boot._policy_version == 3
    assert s_boot.policy.mode == "strict"
    assert s_boot.policy.multimodal_image_guard == "block"
    assert s_boot._policy_db_healthy is True

    # Admin forced sync converges to exact same v3 + digest + both strict & block!
    s_admin.sync_policy_from_db(force=True)
    assert s_admin._policy_version == 3
    assert s_admin._policy_digest == s_boot._policy_digest
    assert s_admin.policy.mode == "strict"
    assert s_admin.policy.multimodal_image_guard == "block"


# ---------------------------------------------------------------------------
# H2: Multi-Worker Concurrent Same-Session Alias Allocation & Collision Remap
# ---------------------------------------------------------------------------


def test_h2_multiworker_concurrent_alias_allocation_and_forced_collision_remap(tmp_path: Path) -> None:
    vdb = tmp_path / "shared_vault.db"
    vm1 = VaultManager(shared_db_path=vdb)
    vm2 = VaultManager(shared_db_path=vdb)
    vm3 = VaultManager(shared_db_path=vdb)

    v1 = vm1.get_or_create("sess_h2")
    v2 = vm2.get_or_create("sess_h2")

    # 1. Natural concurrent allocation: session-keyed deterministic aliases NEVER collide across workers!
    alias_a = v1.get_or_create_alias("alice@alpha.example", "pii_email")
    alias_b = v2.get_or_create_alias("bob@beta.example", "pii_email")
    assert alias_a != alias_b

    remaps1 = vm1.persist(v1)
    remaps2 = vm2.persist(v2)
    assert remaps1 == {}
    assert remaps2 == {}

    v3 = vm3.get("sess_h2")
    assert v3 is not None
    assert v3.alias_to_entity[alias_a] == "alice@alpha.example"
    assert v3.alias_to_entity[alias_b] == "bob@beta.example"

    # 2. Worst-case forced collision: both workers locally claim the EXACT SAME alias string for two different emails!
    v1b = vm1.get_or_create("sess_h2_clash")
    v2b = vm2.get_or_create("sess_h2_clash")
    forced = "contact_forced_clash@example-partner.invalid"
    v1b.entity_to_alias["first@corp.example"] = forced
    v1b.alias_to_entity[forced] = "first@corp.example"
    v1b.entity_categories["first@corp.example"] = "pii_email"
    v1b._dirty = True

    v2b.entity_to_alias["second@corp.example"] = forced
    v2b.alias_to_entity[forced] = "second@corp.example"
    v2b.entity_categories["second@corp.example"] = "pii_email"
    v2b._dirty = True

    assert vm1.persist(v1b) == {}
    remaps_clash = vm2.persist(v2b)
    assert forced in remaps_clash
    new_second_alias = remaps_clash[forced]
    assert new_second_alias != forced

    rewritten = apply_alias_remaps_to_text(f"Send invoice to {forced}.", remaps_clash)
    assert new_second_alias in rewritten and forced not in rewritten

    v3b = vm3.get("sess_h2_clash")
    assert v3b is not None
    assert v3b.alias_to_entity[forced] == "first@corp.example"
    assert v3b.alias_to_entity[new_second_alias] == "second@corp.example"


# ---------------------------------------------------------------------------
# H3: Corrupt / Missing / Trigger-Blocked Policy DB Fail-Closed & Auto-Recovery
# ---------------------------------------------------------------------------


def test_h3_corrupt_missing_and_trigger_fault_policy_db_fail_closed_and_recover(tmp_path: Path) -> None:
    pol_db = tmp_path / "corrupt_policy.db"
    s_init = Settings(policy_db_path=pol_db)
    s_init.update_policy({"mode": "strict"})
    good_json = s_init.policy.model_dump_json()

    # Corrupt policy_json on disk BEFORE cold-starting a new worker/app!
    with closing(sqlite3.connect(str(pol_db))) as conn:
        conn.execute("UPDATE policy_meta SET policy_json = '{broken_json', version = version + 1 WHERE id = 1")
        conn.commit()

    cold_settings = Settings(policy_db_path=pol_db)
    assert cold_settings._policy_db_healthy is False
    assert cold_settings._policy_loaded_once is False

    rt = GatewayRuntime(
        GatewayConfig(
            kb_db_path=tmp_path / "kb.db",
            vault_db_path=tmp_path / "vault.db",
            audit_db_path=tmp_path / "audit.db",
            eager_ner_warmup=False,
        ),
        app_settings=cold_settings,
    )
    isolated_app = create_app(runtime_override=rt)
    with TestClient(isolated_app) as client:
        # 1. Cold start with corrupt policy MUST fail /readyz with 503 AND fail traffic with 503 (never downgrade to smart_cloak!)
        r_ready = client.get("/readyz")
        assert r_ready.status_code == 503
        assert r_ready.json()["checks"]["policy_valid"] is False

        r_insp = client.post("/api/v1/inspect", json={"text": "Contact alice@example.com"})
        assert r_insp.status_code == 503

        # 2. Repair policy_json on disk -> /readyz and traffic auto-recover with strict mode!
        with closing(sqlite3.connect(str(pol_db))) as conn:
            conn.execute(
                "UPDATE policy_meta SET policy_json = ?, version = version + 1 WHERE id = 1",
                (good_json,),
            )
            conn.commit()

        r_ready_ok = client.get("/readyz")
        assert r_ready_ok.status_code == 200
        assert r_ready_ok.json()["mode"] == "strict"

        r_insp_ok = client.post("/api/v1/inspect", json={"text": "Contact alice@example.com"})
        assert r_insp_ok.status_code == 200
        assert r_insp_ok.json()["action"] == "BLOCK"  # strict mode preserved!

        # 3. Trigger blocking UPDATE on policy_meta -> /readyz MUST detect write fault and return 503!
        with closing(sqlite3.connect(str(pol_db))) as conn:
            conn.execute(
                "CREATE TRIGGER block_pol_upd BEFORE UPDATE ON policy_meta "
                "BEGIN SELECT RAISE(ABORT, 'policy write fault'); END"
            )
            conn.commit()
        r_trig = client.get("/readyz")
        assert r_trig.status_code == 503
        with closing(sqlite3.connect(str(pol_db))) as conn:
            conn.execute("DROP TRIGGER block_pol_upd")
            conn.commit()

        # 4. Deleting the sole policy_meta row -> /readyz MUST return 503!
        with closing(sqlite3.connect(str(pol_db))) as conn:
            conn.execute("DELETE FROM policy_meta")
            conn.commit()
        r_del = client.get("/readyz")
        assert r_del.status_code == 503


# ---------------------------------------------------------------------------
# H4: docker-compose.yml Passthrough & Non-Destructive Restart Semantics
# ---------------------------------------------------------------------------


def test_h4_compose_env_passthrough_and_restart_preserves_admin_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    compose_txt = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    # Must explicitly pass through PRISM_UPSTREAM_MODE and use empty `${VAR:-}` on admin-mutable fields
    assert 'PRISM_UPSTREAM_MODE: "${PRISM_UPSTREAM_MODE:-}"' in compose_txt
    for var in (
        "PRISM_DEFAULT_MODE",
        "PRISM_MULTIMODAL_IMAGE_GUARD",
        "PRISM_NUMERIC_PROFILE",
        "PRISM_FPE_ENABLED",
        "PRISM_CROSS_SESSION_BUDGET_LIMIT",
        "UPSTREAM_BASE_URL",
        "UPSTREAM_MODEL",
    ):
        assert f'{var}: "${{{var}:-}}"' in compose_txt, f"Compose must not hardcode default on {var}"

    # Simulate container env rendered by Compose when .env sets ONLY UPSTREAM_API_KEY + PRISM_UPSTREAM_MODE=mock
    pol_db = tmp_path / "compose_restart.db"
    for var in (
        "PRISM_DEFAULT_MODE",
        "PRISM_MULTIMODAL_IMAGE_GUARD",
        "PRISM_NUMERIC_PROFILE",
        "PRISM_PAPILLON_RATIO_MODE",
        "PRISM_OSS_NER_BACKEND",
        "PRISM_ARBITER_MODE",
        "PRISM_CONFORMAL_ALPHA",
        "PRISM_CROSS_SESSION_BUDGET_LIMIT",
        "PRISM_FPE_ENABLED",
        "UPSTREAM_BASE_URL",
        "UPSTREAM_MODEL",
        "UPSTREAM_ANTHROPIC_API_KEY",
    ):
        monkeypatch.setenv(var, "")
    monkeypatch.setenv("UPSTREAM_API_KEY", "sk-fixture-not-real")
    monkeypatch.setenv("PRISM_UPSTREAM_MODE", "mock")

    # Boot 1: explicit PRISM_UPSTREAM_MODE=mock overrides key auto-promotion -> mock
    s1 = Settings(policy_db_path=pol_db)
    assert s1.policy.upstream_mode == "mock"
    assert s1.policy.mode == "smart_cloak"

    # Admin updates mode=strict, multimodal_image_guard=block -> v2
    s1.update_policy({"mode": "strict", "multimodal_image_guard": "block"})
    assert s1._policy_version == 2

    # Boot 2 (same Compose env with empty defaults): Admin changes MUST survive restart without version bump!
    s2 = Settings(policy_db_path=pol_db)
    assert s2._policy_version == 2
    assert s2.policy.mode == "strict"
    assert s2.policy.multimodal_image_guard == "block"
    assert s2.policy.upstream_mode == "mock"


# ---------------------------------------------------------------------------
# M1, M2, M3, M4: OpenAI Responses Native/Fallback Fidelity & Stream Validation
# ---------------------------------------------------------------------------


def test_m1_m2_m4_responses_native_to_fallback_history_instructions_and_tools(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import app.routes.responses_proxy as rp_mod

    store = _ResponseSessionLinkStore(db_path=tmp_path / "resp_m1.db")
    monkeypatch.setattr(rp_mod, "_resp_session_links", store)

    captured_calls: list[tuple[str, dict[str, Any]]] = []
    turn_state = {"n": 0}

    def _handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured_calls.append((request.url.path, body))
        turn_state["n"] += 1
        if request.url.path.endswith("/responses"):
            if turn_state["n"] == 1:
                # Turn 1: Native /v1/responses returns 200!
                return httpx.Response(
                    200,
                    json={
                        "id": "resp_native_turn1",
                        "object": "response",
                        "status": "completed",
                        "output": [
                            {
                                "id": "msg_1",
                                "type": "message",
                                "role": "assistant",
                                "content": [{"type": "output_text", "text": "Native Turn 1 Ack"}],
                            }
                        ],
                        "output_text": "Native Turn 1 Ack",
                    },
                )
            # Turn 2: Native /v1/responses returns 405 -> triggers Chat Completions fallback!
            return httpx.Response(405, json={"error": {"message": "Method Not Allowed"}})
        # Fallback /v1/chat/completions
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl_fb_2",
                "object": "chat.completion",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": "Fallback Turn 2 Ack"},
                        "finish_reason": "stop",
                    }
                ],
            },
        )

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(_handler))
    prev_pol = settings.get_policy_snapshot()
    prev_key = settings.upstream_api_key
    try:
        settings.upstream_api_key = "sk-test-m1"
        settings.update_policy(
            {"upstream_mode": "live", "upstream_base_url": "https://mock.upstream.local/v1", "mode": "smart_cloak"}
        )
        with TestClient(app) as client:
            rt = app.state.runtime
            monkeypatch.setattr(rt.upstream, "get_async_client", lambda: mock_client)
            monkeypatch.setattr(rt.upstream, "_get_client", lambda: mock_client)

            # Turn 1 with top-level `instructions` (handled natively by /v1/responses 200)
            r1 = client.post(
                "/v1/responses",
                json={
                    "model": "gpt-4o-mini",
                    "instructions": "TURN1_EPHEMERAL_INSTRUCTION",
                    "input": "Hello native turn one.",
                    "stream": False,
                },
            )
            assert r1.status_code == 200
            assert r1.json()["id"] == "resp_native_turn1"

            # Turn 2 omits `instructions`, passes previous_response_id, flat tools with strict=True, flat tool_choice & text.format
            r2 = client.post(
                "/v1/responses",
                json={
                    "model": "gpt-4o-mini",
                    "previous_response_id": "resp_native_turn1",
                    "input": "Follow up turn two.",
                    "tools": [
                        {
                            "type": "function",
                            "name": "get_weather",
                            "description": "Fetch city weather forecast",
                            "parameters": {"type": "object", "properties": {}},
                            "strict": True,
                        }
                    ],
                    "tool_choice": {"type": "function", "name": "get_weather"},
                    "text": {"format": {"type": "json_object"}},
                    "stream": False,
                },
            )
            assert r2.status_code == 200

            # Unknown previous_response_id on fallback MUST fail explicitly with HTTP 400 (never silently degrade!)
            r3 = client.post(
                "/v1/responses",
                json={
                    "model": "gpt-4o-mini",
                    "previous_response_id": "resp_nonexistent_xyz",
                    "input": "Orphan follow up",
                    "stream": False,
                },
            )
            assert r3.status_code == 400
            assert r3.json()["error"]["code"] == "previous_response_missing"

        chat_calls = [b for p, b in captured_calls if p.endswith("/chat/completions")]
        assert len(chat_calls) == 1
        fb_body = chat_calls[0]
        fb_msgs = fb_body["messages"]
        # M1: Turn 1 user + Native Turn 1 assistant + Turn 2 user MUST all be present!
        roles_contents = [(m.get("role"), m.get("content")) for m in fb_msgs]
        assert ("user", "Hello native turn one.") in roles_contents
        assert ("assistant", "Native Turn 1 Ack") in roles_contents
        assert ("user", "Follow up turn two.") in roles_contents
        # M2: Turn 1 top-level `instructions` MUST NOT leak into Turn 2!
        assert all("TURN1_EPHEMERAL_INSTRUCTION" not in str(m.get("content", "")) for m in fb_msgs)
        # M4: tools[].strict, nested tool_choice, and response_format MUST all be preserved!
        assert fb_body["tools"][0]["function"]["strict"] is True
        assert fb_body["tool_choice"] == {"type": "function", "function": {"name": "get_weather"}}
        assert fb_body["response_format"] == {"type": "json_object"}
    finally:
        settings.upstream_api_key = prev_key
        settings.update_policy(prev_pol.model_dump())


def test_m1_oversized_history_truncates_gracefully_instead_of_wiping(tmp_path: Path) -> None:
    store = _ResponseSessionLinkStore(db_path=tmp_path / "resp_big.db")
    huge_reply = "A" * 300_000
    store.bind(
        "resp_big_1",
        "tenant_a",
        "sess_big",
        history=[
            {"role": "user", "content": "Summarize huge report"},
            {"role": "assistant", "content": huge_reply},
        ],
    )
    res = store.resolve_with_history_status("resp_big_1", "tenant_a")
    assert res.status == "ok"
    assert len(res.history) == 2
    assert res.history[0]["content"] == "Summarize huge report"
    assert "truncated for history budget" in res.history[1]["content"]


def test_m3_native_responses_stream_rejects_bad_ct_empty_and_incomplete_streams(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case_mode = {"kind": "non_sse_json"}

    def _handler(request: httpx.Request) -> httpx.Response:
        k = case_mode["kind"]
        if k == "non_sse_json":
            return httpx.Response(200, headers={"content-type": "application/json"}, content=b'{"not":"sse"}')
        if k == "empty_sse":
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=b"")
        if k == "empty_nonstream":
            return httpx.Response(200, json={})
        if k == "incomplete_sse":
            body = (
                'event: response.created\ndata: {"type":"response.created","response":{"id":"resp_inc"}}\n\n'
                'event: response.output_text.delta\ndata: {"type":"response.output_text.delta","delta":"half"}\n\n'
            ).encode("utf-8")
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body)
        # malformed_mid_sse
        body = (
            'event: response.created\ndata: {"type":"response.created","response":{"id":"resp_bad"}}\n\n'
            'event: response.output_text.delta\ndata: {broken_json\n\n'
        ).encode("utf-8")
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body)

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(_handler))
    prev_pol = settings.get_policy_snapshot()
    prev_key = settings.upstream_api_key
    try:
        settings.upstream_api_key = "sk-test-m3"
        settings.update_policy(
            {"upstream_mode": "live", "upstream_base_url": "https://mock.upstream.local/v1", "mode": "smart_cloak"}
        )
        with TestClient(app) as client:
            rt = app.state.runtime
            monkeypatch.setattr(rt.upstream, "get_async_client", lambda: mock_client)
            monkeypatch.setattr(rt.upstream, "_get_client", lambda: mock_client)

            for kind in ("non_sse_json", "empty_sse"):
                case_mode["kind"] = kind
                r = client.post("/v1/responses", json={"model": "gpt-4o-mini", "input": "hello", "stream": True})
                assert r.status_code == 502, f"Expected 502 for {kind}, got {r.status_code}"

            case_mode["kind"] = "empty_nonstream"
            r_emp = client.post("/v1/responses", json={"model": "gpt-4o-mini", "input": "hello", "stream": False})
            assert r_emp.status_code == 502

            case_mode["kind"] = "incomplete_sse"
            r_inc = client.post("/v1/responses", json={"model": "gpt-4o-mini", "input": "hello", "stream": True})
            assert r_inc.status_code == 200
            assert "incomplete_upstream_stream" in r_inc.text
            assert "event: response.failed" in r_inc.text

            case_mode["kind"] = "malformed_mid_sse"
            r_bad = client.post("/v1/responses", json={"model": "gpt-4o-mini", "input": "hello", "stream": True})
            assert r_bad.status_code == 200
            assert "malformed_upstream_sse" in r_bad.text
            assert "{broken_json" not in r_bad.text
    finally:
        settings.upstream_api_key = prev_key
        settings.update_policy(prev_pol.model_dump())


# ---------------------------------------------------------------------------
# M5 + L4: Atomic PolicySnapshot & Uniform Receipt/Headers Across PASS/CLOAK/BLOCK
# ---------------------------------------------------------------------------


def test_m5_l4_consistent_policy_version_digest_and_receipt_across_all_outcomes(tmp_path: Path) -> None:
    pol_db = tmp_path / "m5_pol.db"
    iso_settings = Settings(policy_db_path=pol_db)
    rt = GatewayRuntime(
        GatewayConfig(
            kb_db_path=tmp_path / "kb.db",
            vault_db_path=tmp_path / "vault.db",
            audit_db_path=tmp_path / "audit.db",
            eager_ner_warmup=False,
        ),
        app_settings=iso_settings,
    )
    iso_app = create_app(runtime_override=rt)
    with TestClient(iso_app) as client:
        # PASS outcome on /api/v1/cloak
        r_pass = client.post("/api/v1/cloak", json={"text": "Explain HTTP/1.1 keep-alive connections."})
        assert r_pass.status_code == 200
        d_pass = r_pass.json()
        assert d_pass["action"] == "PASS"
        assert d_pass["policy_version"] == int(r_pass.headers["X-PrismGuard-Policy-Version"])
        assert d_pass["policy_digest"] == r_pass.headers["X-PrismGuard-Policy-Digest"]
        assert d_pass["protection_receipt"]["decision"] == "PASS"

        # CLOAK outcome on /api/v1/cloak
        r_cloak = client.post("/api/v1/cloak", json={"text": "Contact alice@example.com for invoice."})
        assert r_cloak.status_code == 200
        d_cloak = r_cloak.json()
        assert d_cloak["action"] == "CLOAK"
        assert d_cloak["policy_version"] == int(r_cloak.headers["X-PrismGuard-Policy-Version"])
        assert d_cloak["policy_digest"] == r_cloak.headers["X-PrismGuard-Policy-Digest"]
        assert d_cloak["protection_receipt"]["residual_plaintext_check_passed"] is True

        # Strict BLOCK outcome on /api/v1/cloak
        iso_settings.update_policy({"mode": "strict"})
        r_blk = client.post("/api/v1/cloak", json={"text": "Contact alice@example.com for invoice."})
        assert r_blk.status_code == 403
        d_blk = r_blk.json()
        assert d_blk["action"] == "BLOCK"
        assert d_blk["policy_version"] == int(r_blk.headers["X-PrismGuard-Policy-Version"])
        assert d_blk["policy_digest"] == r_blk.headers["X-PrismGuard-Policy-Digest"]
        assert d_blk["protection_receipt"]["decision"] == "BLOCK"


# ---------------------------------------------------------------------------
# M6: 1,000x International & Domestic Phone / ID Stateless FPE Round-Trip
# ---------------------------------------------------------------------------


def test_m6_fpe_1000x_international_phone_and_id_roundtrip_zero_failures() -> None:
    cases = [
        ("+1 202-555-0199", "pii_phone_intl"),
        ("+44 20 7946 0958", "pii_phone_intl"),
        ("+61 4 1234 5678", "pii_phone_intl"),
        ("+86 138 0013 8000", "pii_phone_cn"),
        ("13800138000", "pii_phone_cn"),
        ("010-55550123", "pii_phone_cn"),
        ("(202) 555-0100", "pii_phone_intl"),
        ("4111 1111 1111 1111", "pii_bank_card"),
        ("11010519900307651X", "pii_id_cn"),
        ("E12345678", "pii_passport_cn"),
    ]
    for raw, cat in cases:
        for i in range(100):
            key = hashlib.sha256(f"fpe-test-key-{i}".encode("ascii")).digest()
            ct = fpe_encrypt_token(raw, cat, key)
            pt = fpe_decrypt_token(ct, cat, key)
            assert pt == raw, f"FPE round-trip mismatch for {raw!r} ({cat}) key#{i}: ct={ct!r} pt={pt!r}"


# ---------------------------------------------------------------------------
# M7: OpenBLAS Runtime Single-Thread Cap Regardless of Import Order
# ---------------------------------------------------------------------------


def test_m7_openblas_runtime_cap_numpy_first_and_explicit_override() -> None:
    env_clean = {k: v for k, v in os.environ.items() if k != "OPENBLAS_NUM_THREADS"}
    env_clean["PYTHONPATH"] = str(REPO_ROOT / "backend")
    out1 = subprocess.check_output(
        [
            sys.executable,
            "-c",
            "import numpy as np; import app; print(app.get_runtime_openblas_threads())",
        ],
        env=env_clean,
        text=True,
    ).strip()
    assert out1 in {"1", "None"}  # 1 on OpenBLAS builds (None only on non-OpenBLAS BLAS)

    env_explicit = dict(env_clean)
    env_explicit["OPENBLAS_NUM_THREADS"] = "4"
    out4 = subprocess.check_output(
        [
            sys.executable,
            "-c",
            "import numpy as np; import app; print(app.get_runtime_openblas_threads())",
        ],
        env=env_explicit,
        text=True,
    ).strip()
    if out1 == "1":
        assert out4 == "4"


# ---------------------------------------------------------------------------
# M8: Per-Store SQLite PRAGMA Durability Contract (Policy FULL vs Data NORMAL)
# ---------------------------------------------------------------------------


def test_m8_sqlite_pragma_durability_contract(tmp_path: Path) -> None:
    pol_db = tmp_path / "m8_policy.db"
    s = Settings(policy_db_path=pol_db)
    with closing(s._connect_policy_db()) as conn:
        jm = str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower()
        sync_val = int(conn.execute("PRAGMA synchronous").fetchone()[0])
    assert jm == "wal"
    assert sync_val == 2  # Control-plane Policy DB intentionally FULL

    vdb = tmp_path / "m8_vault.db"
    vm = VaultManager(shared_db_path=vdb)
    v = vm.get_or_create("s1")
    v.get_or_create_alias("alice@example.com", "pii_email")
    vm.persist(v)

    observed_sync: list[int] = []
    orig_connect = sqlite3.connect

    class _SyncCaptureConn(sqlite3.Connection):
        def execute(self, sql: str, *args: Any, **kwargs: Any):  # type: ignore[override]
            if sql.lstrip().lower().startswith(("insert", "update", "select payload_json")):
                observed_sync.append(int(super().execute("PRAGMA synchronous").fetchone()[0]))
            return super().execute(sql, *args, **kwargs)

    sqlite3.connect = lambda *a, **kw: orig_connect(*a, factory=_SyncCaptureConn, **kw)  # type: ignore[assignment]
    try:
        assert _probe_sqlite_writable(vdb, "SELECT COUNT(*) FROM shared_vaults", expected_configured=True)
        vm2 = VaultManager(shared_db_path=vdb)
        assert vm2.get("s1") is not None
    finally:
        sqlite3.connect = orig_connect  # type: ignore[assignment]

    assert observed_sync and all(v == 1 for v in observed_sync), f"Expected WAL NORMAL(1), got {observed_sync}"


# ---------------------------------------------------------------------------
# M9: Bilingual CN/EN Structured PII + Zero Label/Control False Positives
# ---------------------------------------------------------------------------


def test_m9_bilingual_structured_pii_and_label_exclusion() -> None:
    from app.runtime import get_runtime

    rt = get_runtime()
    pol = RuntimePolicy(mode="smart_cloak")

    positive_cases = [
        ("联系手机为 +86 138 0013 8000。", "+86 138 0013 8000"),
        ("客户座机为 010-55550123。", "010-55550123"),
        ("患者姓名为张小明，明天复诊。", "张小明"),
        ("客户出生日期为 1992年5月6日。", "1992年5月6日"),
        ("员工工号为 E0012345。", "E0012345"),
        ("客户的微信号是 demo_wx_806。", "demo_wx_806"),
        ("收件人的邮政编码为 100000。", "100000"),
        ("客户银行卡号为 4111111111111111。", "4111111111111111"),
        ("Employee ID: E0012345.", "E0012345"),
        ("Please send it to my home in 12345-6789.", "12345-6789"),
        ("Credit card number: 4111 1111 1111 1111.", "4111 1111 1111 1111"),
    ]
    for sent, target in positive_cases:
        res, _ = rt.decision.inspect(sent, pol)
        pii_spans = [h.text for h in res.hits if h.category.startswith("pii_")]
        assert any(target in sp for sp in pii_spans), f"Missed {target!r} in {sent!r}; hits={[(h.text, h.category) for h in res.hits]}"

    controls = [
        "新闻发布会定于 2026年5月6日。",
        "这座公共图书馆有 100000 册图书。",
        "李白的《静夜思》表达了怎样的感情？",
        "The catalog number of this lamp is 12345-6789.",
        "What is the capital of New York State?",
        "What did Alan Turing contribute to computing?",
    ]
    for sent in controls:
        res, _ = rt.decision.inspect(sent, pol)
        assert res.action == "PASS", f"False positive on control {sent!r}: {res.action} hits={[(h.text, h.category) for h in res.hits]}"

    # English field label `Email:` MUST NOT be misclassified as PERSON
    res_em, _ = rt.decision.inspect("Email: alice@example.com", pol)
    assert all(h.text != "Email" for h in res_em.hits)


# ---------------------------------------------------------------------------
# L1, L2, L3, L5: Chat n>1, MCP Negotiated Version Header, DOCX Run Styles, L2 Telemetry
# ---------------------------------------------------------------------------


def test_l1_l2_l3_l5_protocol_office_and_telemetry(tmp_path: Path) -> None:
    with TestClient(app) as client:
        # L1: Chat n>1 explicitly rejected with HTTP 400
        r_n2 = client.post(
            "/v1/chat/completions",
            headers={"X-PrismGuard-Upstream": "mock"},
            json={"model": "gpt-4o-mini", "n": 2, "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r_n2.status_code == 400
        assert r_n2.json()["error"]["code"] == "unsupported_n_choices"

        # L2: MCP negotiated protocolVersion=2024-11-05 persisted & echoed in MCP-Protocol-Version header
        r_init = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "clientInfo": {"name": "test", "version": "1.0"}},
            },
        )
        assert r_init.status_code == 200
        assert r_init.json()["result"]["protocolVersion"] == "2024-11-05"
        assert r_init.headers["MCP-Protocol-Version"] == "2024-11-05"
        sid = r_init.headers["Mcp-Session-Id"]

        r_list = client.post(
            "/mcp",
            headers={"Mcp-Session-Id": sid},
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        )
        assert r_list.status_code == 200
        assert r_list.headers["MCP-Protocol-Version"] == "2024-11-05"

        # L5: L2 pool telemetry includes real `dropped_requests` integer counter
        tel = app.state.runtime.l2.get_pool_telemetry()
        assert isinstance(tel.get("dropped_requests"), int) and tel["dropped_requests"] == 0

    # L3: Offset-mapped OOXML paragraph replacement preserves untouched bold/italic runs!
    import xml.etree.ElementTree as ET
    from app.cloak.file_gateway.docx_pptx import _apply_cloaked_text_preserving_runs

    p = ET.Element("{http://schemas.openxmlformats.org/wordprocessingml/2006/main}p")
    nodes = []
    for txt in ("Prefix ", "alice@", "corp.com", " BOLD_TAIL"):
        n = ET.SubElement(p, "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}t")
        n.text = txt
        nodes.append(n)
    orig = "".join(n.text or "" for n in nodes)
    cloaked = "Prefix contact99@example-partner.invalid BOLD_TAIL"
    _apply_cloaked_text_preserving_runs(nodes, orig, cloaked)
    assert "".join(n.text or "" for n in nodes) == cloaked
    assert nodes[0].text == "Prefix "
    assert nodes[3].text == " BOLD_TAIL"
