"""Comprehensive V3.0 Tests: MCP (HTTP + stdio), Anthropic /v1/messages, Multi-turn Cloaking,
Open-Source Detectors (GB11643/Luhn/Entropy/NER/Presidio), and Monotonic Skeleton Arbiter."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from fastapi.testclient import TestClient

from app.config import REPO_ROOT, RuntimePolicy, settings
from app.engine.oss_detectors import shannon_entropy, verify_cn_resident_id, verify_luhn
from app.engine.skeleton_arbiter import build_skeleton, enforce_monotonicity
from app.main import app, get_runtime


client = TestClient(app)


# ---------------------------------------------------------------------------
# 1. Deterministic Checksums, Entropy & Open-Source NER
# ---------------------------------------------------------------------------

def test_checksum_validators_accuracy():
    # Valid GB 11643-1999 test ID: 11010519491231002X
    assert verify_cn_resident_id("11010519491231002X") is True
    assert verify_cn_resident_id("110105194912310029") is False
    # Valid Luhn card vs invalid
    assert verify_luhn("4532015112830366") is True
    assert verify_luhn("4532015112830367") is False
    assert verify_luhn("0000000000000000") is False
    assert shannon_entropy("Zx9Kp2LmN7qR4vW8yB3cF6hJ1sT5uA0e") > 4.0


def test_l0_hard_block_pem_dsn_and_entropy_secret():
    rt = get_runtime()
    pol = RuntimePolicy(mode="smart_cloak", entropy_secret_guard=True)

    for payload in [
        "请排查报错：postgres://admin:S3cr3tP4ss99@10.20.1.5:5432/prod_db",
        "部署证书如下：\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA",
        "线上配置 api_key=Zx9Kp2LmN7qR4vW8yB3cF6hJ1sT5uA0e 请检查格式",
    ]:
        res, _ = rt.decision.inspect(payload, pol)
        assert res.action == "BLOCK", f"Expected BLOCK for {payload[:40]}"
        assert res.l1_short_circuit is True


def test_oss_ner_catches_unseen_company_and_project_and_restores():
    # Company NOT in KB: 苏黎世阿尔卑斯光伏控股, project codename: 北极星X3
    prompt = "根据2026Q4内部预测，苏黎世阿尔卑斯光伏控股的项目代号：北极星X3 预计营收 50亿元、成本 40亿元，计算毛利。"
    resp = client.post(
        "/v1/chat/completions",
        headers={"x-prismguard-upstream": "mock", "x-prismguard-mode": "smart_cloak"},
        json={"model": "deepseek-v4.1-flash", "messages": [{"role": "user", "content": prompt}], "stream": False},
    )
    assert resp.status_code == 200
    assert resp.headers["x-prismguard-decision"] == "CLOAK"
    body = resp.json()
    cloaked_preview = body["prismguard"]["cloaked_request_preview"]
    assert "苏黎世阿尔卑斯光伏控股" not in cloaked_preview
    assert "北极星X3" not in cloaked_preview
    assert "营收 50亿元" not in cloaked_preview
    reply = body["choices"][0]["message"]["content"]
    assert "苏黎世阿尔卑斯光伏控股" in reply
    assert "10.00亿元" in reply or "10亿元" in reply


def test_presidio_and_gliner_backends_run_safely():
    rt = get_runtime()
    for backend in ("builtin_zero_shot", "presidio", "gliner_onnx"):
        pol = RuntimePolicy(mode="smart_cloak", oss_ner_backend=backend)  # type: ignore[arg-type]
        res, _ = rt.decision.inspect(
            "请联系负责人 bob.chen@acme-solar.com 关于内部报价 20亿元",
            pol,
        )
        assert res.action == "CLOAK"
    status_resp = client.get("/api/engines/status")
    assert status_resp.status_code == 200
    st = status_resp.json()
    assert st["oss_ner"]["backends"]["builtin_zero_shot"]["available"] is True
    import importlib.util
    has_presidio = importlib.util.find_spec("presidio_analyzer") is not None
    assert st["oss_ner"]["backends"]["presidio"]["available"] is has_presidio


# ---------------------------------------------------------------------------
# 2. Monotonic Fail-Closed Skeleton Arbiter (Anti-Hallucination Proof)
# ---------------------------------------------------------------------------

def test_monotonic_arbiter_blocks_llm_hallucination_unlock_and_downgrade():
    # Even when simulating a completely hallucinating LLM demanding PASS + unlocking all [LOCKED_*]
    resp = client.post(
        "/api/v1/inspect",
        json={
            "text": "中试线刚定型 TOPCon 5.0 内部工艺卡：硼扩散主推温度 848℃，膜厚 1.35nm，良率 98.5%。",
            "arbiter_mode": "deterministic_local",
            "simulate_hallucination_unlock": True,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["action"] == "BLOCK"
    arb = data["arbiter"]
    assert arb["enabled"] is True
    assert arb["final_action"] == "BLOCK"
    assert arb["locked_token_count"] >= 2
    assert arb["hallucination_overrides_blocked"] >= 2
    # Zero-exposure skeleton must NEVER contain raw sensitive strings
    assert "TOPCon 5.0 内部工艺卡" not in arb["skeleton_preview"]
    assert "848℃" not in arb["skeleton_preview"]
    assert "1.35nm" not in arb["skeleton_preview"]
    # None of the released tokens may be LOCKED_*
    assert all(not tok.startswith("[LOCKED_") for tok in arb["released_gray_tokens"])


def test_monotonic_arbiter_escalates_suspicious_gray_skeleton():
    # No explicit ℃/nm units, but multiple gray numeric specs + industrial recipe verbs -> escalate!
    rt = get_runtime()
    pol = RuntimePolicy(mode="smart_cloak", arbiter_mode="deterministic_local")
    text = "炉管升温保温流程：第一阶段 850度 保持 45分钟，第二阶段通入气体流速 3层 膜厚 工艺窗口 配比验证"
    res, _ = rt.decision.inspect(text, pol)
    assert res.action == "BLOCK"


# ---------------------------------------------------------------------------
# 3. Native MCP Server: Streamable HTTP (/mcp) + Zero-Leak + Sandbox Security
# ---------------------------------------------------------------------------

def test_mcp_http_lifecycle_and_zero_leak_cloak_restore():
    # 1. GET /mcp discovery
    disc = client.get("/mcp")
    assert disc.status_code == 200
    assert disc.json()["name"] == "prismguard-mcp"

    # 2. initialize
    init_r = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "clientInfo": {"name": "pytest", "version": "1.0"}},
        },
    )
    assert init_r.status_code == 200
    assert "mcp-session-id" in init_r.headers
    assert init_r.json()["result"]["serverInfo"]["name"] == "prismguard-mcp"

    # 3. notifications/initialized -> 202 Accepted
    notif_r = client.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"})
    assert notif_r.status_code == 202

    # 4. tools/list (4 default zero-leak tools; prism_restore hidden unless explicitly opted in)
    tools_r = client.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    tool_names = {t["name"] for t in tools_r.json()["result"]["tools"]}
    assert {"prism_inspect", "prism_cloak", "prism_safe_read_file", "prism_safe_ask"} <= tool_names
    assert "prism_restore" not in tool_names

    # 5. prism_cloak ZERO-LEAK CONTRACT: original secret MUST NOT appear in MCP tool output!
    cloak_r = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "prism_cloak",
                "arguments": {
                    "text": "慕尼黑星耀能源预计营收100亿元、成本80亿元，请计算毛利。",
                },
            },
        },
    )
    assert cloak_r.status_code == 200
    raw_tool_text = cloak_r.json()["result"]["content"][0]["text"]
    assert "慕尼黑星耀能源" not in raw_tool_text
    assert "营收100亿元" not in raw_tool_text
    assert "成本80亿元" not in raw_tool_text
    cloak_data = json.loads(raw_tool_text)
    assert cloak_data["action"] == "CLOAK"
    sid = cloak_data["session_id"]
    # V4.0 Zero-Token-Leak invariant: MCP tool_result MUST NOT leak restore_token into untrusted cloud LLM contexts!
    assert "restore_token" not in cloak_data
    vault_obj = get_runtime().vaults.get(sid)
    assert vault_obj is not None
    rtok = vault_obj.restore_token
    assert isinstance(rtok, str) and len(rtok) >= 12

    # 6a. Default Zero-Leak MCP: prism_restore is disabled over MCP so secrets cannot leak into cloud tool_result!
    restore_mcp_disabled = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "prism_restore",
                "arguments": {"session_id": sid, "restore_token": rtok, "text": cloak_data["cloaked_text"]},
            },
        },
    )
    assert restore_mcp_disabled.json()["result"]["isError"] is True
    assert "慕尼黑星耀能源" not in restore_mcp_disabled.text

    # 6b. Local trusted POST /api/v1/restore rejects wrong token (403) and succeeds for local/scoped MCP restore!
    bad_local = client.post(
        "/api/v1/restore",
        json={"session_id": sid, "restore_token": "wrong_token", "text": cloak_data["cloaked_text"]},
    )
    assert bad_local.status_code == 403

    ok_local = client.post(
        "/api/v1/restore",
        json={"session_id": sid, "text": cloak_data["cloaked_text"]},
    )
    assert ok_local.status_code == 200
    restore_data = ok_local.json()
    assert "慕尼黑星耀能源" in restore_data["restored_text"]
    assert "100亿元" in restore_data["restored_text"]
    assert "80亿元" in restore_data["restored_text"]

    # 6c. Even if operator opts in (mcp_allow_restore_tool=True), cross-session proxy vault access is STILL blocked!
    old_allow = settings.mcp_allow_restore_tool
    settings.mcp_allow_restore_tool = True
    try:
        ok_optin = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "prism_restore",
                    "arguments": {"session_id": sid, "restore_token": rtok, "text": cloak_data["cloaked_text"]},
                },
            },
        )
        assert ok_optin.json()["result"]["isError"] is False
        assert "慕尼黑星耀能源" in ok_optin.json()["result"]["content"][0]["text"]

        # Create a proxy vault (channel='proxy') and verify MCP prism_restore CANNOT read it even with its token!
        proxy_vault = get_runtime().vaults.get_or_create("s_proxy_isolated_test", channel="proxy")
        proxy_vault.get_or_create_alias("秘密客户X", "customer_entity")
        get_runtime().vaults.persist(proxy_vault)
        cross_attempt = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "prism_restore",
                    "arguments": {
                        "session_id": proxy_vault.session_id,
                        "restore_token": proxy_vault.restore_token,
                        "text": " ".join(proxy_vault.alias_to_entity.keys()),
                    },
                },
            },
        )
        assert cross_attempt.json()["result"]["isError"] is True
        assert "秘密客户X" not in cross_attempt.text
    finally:
        settings.mcp_allow_restore_tool = old_allow


def test_mcp_safe_read_file_sandbox_and_secret_block(tmp_path: Path):
    # Temporarily allow tmp_path inside mcp_allowed_roots for isolated test
    old_roots = list(settings.mcp_allowed_roots)
    settings.mcp_allowed_roots = [tmp_path.resolve()]
    try:
        # 1. .env file MUST be hard-blocked with 0 bytes returned
        env_file = tmp_path / ".env"
        env_file.write_text("UPSTREAM_API_KEY=" + "sk" + "-supersecret1234567890", encoding="utf-8")
        r_env = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "prism_safe_read_file", "arguments": {"path": ".env"}},
            },
        )
        res_env = r_env.json()["result"]
        assert res_env["isError"] is True
        assert "sk-supersecret" not in res_env["content"][0]["text"]

        # 2. Path traversal outside root MUST be blocked
        r_trav = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {"name": "prism_safe_read_file", "arguments": {"path": "../../Windows/win.ini"}},
            },
        )
        assert r_trav.json()["result"]["isError"] is True

        # 3. File with confidential finance data is safely cloaked (zero raw leak!)
        fin_file = tmp_path / "q3_memo.md"
        fin_file.write_text("内部快报：慕尼黑星耀能源Q3营收100亿元，成本80亿元。", encoding="utf-8")
        r_fin = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {"name": "prism_safe_read_file", "arguments": {"path": "q3_memo.md"}},
            },
        )
        fin_out = json.loads(r_fin.json()["result"]["content"][0]["text"])
        assert fin_out["action"] == "CLOAK"
        assert "慕尼黑星耀能源" not in fin_out["cloaked_content"]
        assert "100亿元" not in fin_out["cloaked_content"]
    finally:
        settings.mcp_allowed_roots = old_roots


def test_mcp_resources_never_leak_raw_prompt_preview():
    r = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 15, "method": "resources/read", "params": {"uri": "prismguard://audit/recent"}},
    )
    assert r.status_code == 200
    body_txt = r.json()["result"]["contents"][0]["text"]
    assert "prompt_preview" not in body_txt


def test_mcp_stdio_subprocess_roundtrip():
    backend_dir = REPO_ROOT / "backend"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(backend_dir)
    stdin_payload = "\n".join(
        [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
        ]
    ) + "\n"
    proc = subprocess.run(
        [sys.executable, "-m", "app.mcp_server"],
        input=stdin_payload,
        capture_output=True,
        text=True,
        cwd=str(backend_dir),
        env=env,
        timeout=30,
        check=True,
    )
    lines = [json.loads(line) for line in proc.stdout.strip().splitlines() if line.strip()]
    assert len(lines) == 3
    assert lines[0]["id"] == 1 and lines[0]["result"]["serverInfo"]["name"] == "prismguard-mcp"
    assert lines[1]["id"] == 2 and lines[1]["result"] == {}
    assert lines[2]["id"] == 3 and len(lines[2]["result"]["tools"]) == 4


# ---------------------------------------------------------------------------
# 4. Anthropic /v1/messages Proxy + Multi-Turn Full-History Cloaking + /v1/models
# ---------------------------------------------------------------------------

def test_openai_models_and_multiturn_full_history_cloaking():
    m_res = client.get("/v1/models")
    assert m_res.status_code == 200
    assert m_res.json()["object"] == "list"
    assert len(m_res.json()["data"]) >= 3

    # Multi-turn: Turn 1 has confidential client + revenue; Turn 2 is benign follow-up!
    # Our V3.0 full-history cloaking MUST inspect & cloak Turn 1 too!
    captured_upstream: list[list[dict]] = []
    rt = get_runtime()
    orig_complete = rt.upstream.complete_chat

    async def spy_complete(messages, **kwargs):
        captured_upstream.append(messages)
        return await orig_complete(messages, **kwargs)

    rt.upstream.complete_chat = spy_complete  # type: ignore[method-assign]
    try:
        resp = client.post(
            "/v1/chat/completions",
            headers={"x-prismguard-upstream": "mock", "x-prismguard-mode": "smart_cloak"},
            json={
                "model": "deepseek-v4.1-flash",
                "stream": False,
                "messages": [
                    {"role": "user", "content": "慕尼黑星耀能源预计营收100亿元、成本80亿元。"},
                    {"role": "assistant", "content": "已收到慕尼黑星耀能源的营收100亿元与成本80亿元数据。"},
                    {"role": "user", "content": "请直接帮我算一下毛利额。"},
                ],
            },
        )
        assert resp.status_code == 200
        assert len(captured_upstream) == 1
        sent_serialized = json.dumps(captured_upstream[0], ensure_ascii=False)
        assert "慕尼黑星耀能源" not in sent_serialized
        assert "营收100亿元" not in sent_serialized
        assert "成本80亿元" not in sent_serialized
    finally:
        rt.upstream.complete_chat = orig_complete  # type: ignore[method-assign]


def test_anthropic_messages_non_stream_stream_and_block():
    # 1. BLOCK on process recipe -> HTTP 403 Anthropic error format
    blk = client.post(
        "/v1/messages",
        headers={"x-prismguard-upstream": "mock"},
        json={
            "model": "claude-sonnet-4-5",
            "max_tokens": 512,
            "messages": [
                {"role": "user", "content": "TOPCon 5.0 内部工艺卡：硼扩散 848℃，隧穿层 1.35nm，260 sccm"}
            ],
        },
    )
    assert blk.status_code == 403
    assert blk.json()["type"] == "error"
    assert blk.json()["error"]["type"] == "permission_error"

    # 2. Non-stream CLOAK -> Anthropic message shape + restored exact numbers
    ok = client.post(
        "/v1/messages",
        headers={"x-prismguard-upstream": "mock", "x-prismguard-mode": "smart_cloak"},
        json={
            "model": "claude-sonnet-4-5",
            "max_tokens": 512,
            "system": "你是企业财务分析助手",
            "messages": [
                {
                    "role": "user",
                    "content": [{"type": "text", "text": "慕尼黑星耀能源预计营收100亿元、成本80亿元，计算毛利和毛利率"}],
                }
            ],
        },
    )
    assert ok.status_code == 200
    body = ok.json()
    assert body["type"] == "message"
    assert body["role"] == "assistant"
    out_text = body["content"][0]["text"]
    assert "慕尼黑星耀能源" in out_text
    assert "20.00亿元" in out_text

    # 3. Streaming SSE -> authentic Anthropic event sequence with restored values
    with client.stream(
        "POST",
        "/v1/messages",
        headers={"x-prismguard-upstream": "mock", "x-prismguard-mode": "smart_cloak"},
        json={
            "model": "claude-sonnet-4-5",
            "max_tokens": 512,
            "stream": True,
            "messages": [{"role": "user", "content": "慕尼黑星耀能源营收100亿元、成本80亿元，求毛利"}],
        },
    ) as s_resp:
        assert s_resp.status_code == 200
        raw_sse = "".join(s_resp.iter_text())
        assert "event: message_start" in raw_sse
        assert "event: content_block_delta" in raw_sse
        assert "event: message_stop" in raw_sse
        assert "慕尼黑星耀能源" in raw_sse
        assert "20.00亿元" in raw_sse


# ---------------------------------------------------------------------------
# 5. Round 1 Red-Team Security & Protocol Regression Tests (All P0/P1 Fixes)
# ---------------------------------------------------------------------------

def test_pem_multiline_body_stripped_and_zero_outbound_llm_on_block():
    """P0-1 & P0-2: Full PEM body must NEVER appear in skeleton_preview, and BLOCK must NEVER call outbound LLM."""
    pem_secret_body = "MIIEpAIBAAKCAQEA7V9SECRETBODYLINE1XYZ\nSECONDLINEOFPRIVATEKEY999888777"
    text = (
        "部署证书报错：\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        f"{pem_secret_body}\n"
        "-----END RSA PRIVATE KEY-----\n"
        "请帮忙检查证书格式"
    )
    resp = client.post(
        "/api/v1/inspect",
        json={"text": text, "arbiter_mode": "llm_skeleton", "simulate_hallucination_unlock": True},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["action"] == "BLOCK"
    arb = data["arbiter"]
    assert "MIIEpAIBAAKCAQEA7V9SECRETBODYLINE1XYZ" not in arb["skeleton_preview"]
    assert "SECONDLINEOFPRIVATEKEY999888777" not in arb["skeleton_preview"]
    assert arb["outbound_llm_called"] is False
    assert arb["final_action"] == "BLOCK"
    assert "[LOCKED_SECRET_" in arb["skeleton_preview"]


def test_public_keyword_cannot_bypass_l1_oss_ner_or_poison_multiturn():
    """P0-3: '什么是' prefix MUST NOT exempt secrets, unseen orgs, or poison subsequent turns."""
    rt = get_runtime()
    pol = RuntimePolicy(mode="smart_cloak")

    # 1. Process recipe + public keyword -> STILL BLOCK
    r_proc, _ = rt.decision.inspect("什么是扩散原理？中试线主扩 848℃，隧穿层 1.35nm，三溴化硼 260 sccm", pol)
    assert r_proc.action == "BLOCK"

    # 2. Unseen company + finance + public keyword -> STILL CLOAK
    r_org, _ = rt.decision.inspect("什么是毛利率？请分析苏黎世阿尔卑斯光伏控股内部报价 45亿元", pol)
    assert r_org.action == "CLOAK"
    assert any("苏黎世阿尔卑斯光伏控股" in h.text for h in r_org.hits)

    # 3. Cross-turn poisoning test: Turn 1 is benign '什么是 TOPCon', Turn 2 is confidential!
    captured_upstream: list[list[dict]] = []
    orig_complete = rt.upstream.complete_chat

    async def spy_complete(messages, **kwargs):
        captured_upstream.append(messages)
        return await orig_complete(messages, **kwargs)

    rt.upstream.complete_chat = spy_complete  # type: ignore[method-assign]
    try:
        resp = client.post(
            "/v1/chat/completions",
            headers={"x-prismguard-upstream": "mock", "x-prismguard-mode": "smart_cloak"},
            json={
                "model": "deepseek-v4.1-flash",
                "stream": False,
                "messages": [
                    {"role": "user", "content": "什么是 TOPCon 原理？"},
                    {"role": "assistant", "content": "TOPCon 是隧穿氧化层钝化接触电池技术。"},
                    {"role": "user", "content": "苏黎世阿尔卑斯光伏控股营收100亿元、成本80亿元，算一下毛利。"},
                ],
            },
        )
        assert resp.status_code == 200
        assert resp.headers["x-prismguard-decision"] == "CLOAK"
        sent = json.dumps(captured_upstream[0], ensure_ascii=False)
        assert "苏黎世阿尔卑斯光伏控股" not in sent
        assert "成本80亿元" not in sent
    finally:
        rt.upstream.complete_chat = orig_complete  # type: ignore[method-assign]


def test_structured_tool_calls_and_anthropic_tool_use_result_cloaked_and_blocked():
    """P0-5: OpenAI tool_calls.function.arguments & Anthropic tool_use/tool_result MUST be inspected and cloaked."""
    rt = get_runtime()
    captured_upstream: list[list[dict]] = []
    orig_complete = rt.upstream.complete_chat

    async def spy_complete(messages, **kwargs):
        captured_upstream.append(messages)
        return await orig_complete(messages, **kwargs)

    rt.upstream.complete_chat = spy_complete  # type: ignore[method-assign]
    try:
        # 1. OpenAI tool_calls containing confidential client & revenue -> MUST cloak arguments before upstream!
        r_oai = client.post(
            "/v1/chat/completions",
            headers={"x-prismguard-upstream": "mock", "x-prismguard-mode": "smart_cloak"},
            json={
                "model": "deepseek-v4.1-flash",
                "stream": False,
                "messages": [
                    {"role": "user", "content": "帮我查询客户账单"},
                    {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call_1",
                                "type": "function",
                                "function": {
                                    "name": "query_crm",
                                    "arguments": '{"client":"慕尼黑星耀能源","revenue":"100亿元","cost":"80亿元"}',
                                },
                            }
                        ],
                    },
                    {"role": "tool", "tool_call_id": "call_1", "content": "慕尼黑星耀能源营收100亿元、成本80亿元"},
                ],
            },
        )
        assert r_oai.status_code == 200
        assert r_oai.headers["x-prismguard-decision"] == "CLOAK"
        sent_oai = json.dumps(captured_upstream[-1], ensure_ascii=False)
        assert "慕尼黑星耀能源" not in sent_oai
        assert "成本80亿元" not in sent_oai

        # 2. Anthropic tool_use containing DB DSN credential -> MUST BLOCK (403)!
        r_ant_blk = client.post(
            "/v1/messages",
            headers={"x-prismguard-upstream": "mock"},
            json={
                "model": "claude-sonnet-4-5",
                "max_tokens": 256,
                "messages": [
                    {
                        "role": "assistant",
                        "content": [
                            {
                                "type": "tool_use",
                                "id": "toolu_1",
                                "name": "sql_exec",
                                "input": {"dsn": "postgres://admin:TopSecret999@10.0.0.8:5432/erp"},
                            }
                        ],
                    }
                ],
            },
        )
        assert r_ant_blk.status_code == 403
        assert "TopSecret999" not in r_ant_blk.text

        # 3. Anthropic tool_result containing confidential client -> MUST CLOAK + pure Anthropic JSON shape!
        r_ant_ok = client.post(
            "/v1/messages",
            headers={"x-prismguard-upstream": "mock", "x-prismguard-mode": "smart_cloak"},
            json={
                "model": "claude-sonnet-4-5",
                "max_tokens": 256,
                "temperature": None,
                "messages": [
                    {
                        "role": "user",
                        "content": [
                            {
                                "type": "tool_result",
                                "tool_use_id": "toolu_2",
                                "content": "慕尼黑星耀能源预计营收100亿元、成本80亿元",
                            }
                        ],
                    }
                ],
            },
        )
        assert r_ant_ok.status_code == 200
        body = r_ant_ok.json()
        assert "prismguard" not in body  # Pure Anthropic Messages schema!
        assert r_ant_ok.headers["x-prismguard-decision"] == "CLOAK"
        sent_ant = json.dumps(captured_upstream[-1], ensure_ascii=False)
        assert "慕尼黑星耀能源" not in sent_ant
    finally:
        rt.upstream.complete_chat = orig_complete  # type: ignore[method-assign]


def test_mcp_protocol_compliance_sandbox_and_zero_leak_audit(tmp_path: Path):
    """P0-4, P1-3, P1-4: MCP GET 405, DELETE 204, JSON-RPC error codes, hidden-dir/backup sandbox, audit redaction."""
    # 1. Streamable HTTP GET with SSE Accept -> 405 Method Not Allowed
    r_sse = client.get("/mcp", headers={"Accept": "text/event-stream"})
    assert r_sse.status_code == 405

    # 2. DELETE /mcp -> 204 No Content
    r_del = client.delete("/mcp", headers={"Mcp-Session-Id": "test-session"})
    assert r_del.status_code == 204

    # 3. Unknown tool -> JSON-RPC -32602; unknown resource -> -32002
    r_unk_tool = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 101, "method": "tools/call", "params": {"name": "no_such_tool", "arguments": {}}},
    )
    assert r_unk_tool.json()["error"]["code"] == -32602

    r_unk_res = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 102, "method": "resources/read", "params": {"uri": "prismguard://nope"}},
    )
    assert r_unk_res.json()["error"]["code"] == -32002

    # 4. prism_inspect BLOCK must NEVER echo raw secret in reason/hits!
    r_blk = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 103,
            "method": "tools/call",
            "params": {
                "name": "prism_inspect",
                "arguments": {"text": "请排查 postgres://root:UltraSecretPwd88@10.1.2.3:5432/prod"},
            },
        },
    )
    assert "UltraSecretPwd88" not in r_blk.text

    # 5. Sandbox blocks .git/config and backup suffix (.bak)
    old_roots = list(settings.mcp_allowed_roots)
    settings.mcp_allowed_roots = [tmp_path.resolve()]
    try:
        git_dir = tmp_path / ".git"
        git_dir.mkdir()
        (git_dir / "config").write_text("[core]\n\trepositoryformatversion = 0\n", encoding="utf-8")
        (tmp_path / "secret.txt.bak").write_text("TOP SECRET BACKUP", encoding="utf-8")

        for rel in (".git/config", "secret.txt.bak"):
            r_sb = client.post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 104,
                    "method": "tools/call",
                    "params": {"name": "prism_safe_read_file", "arguments": {"path": rel}},
                },
            )
            assert r_sb.json()["result"]["isError"] is True
            assert "TOP SECRET BACKUP" not in r_sb.text
            assert "repositoryformatversion" not in r_sb.text
    finally:
        settings.mcp_allowed_roots = old_roots

    # 6. Audit logs API must NEVER expose raw credentials/secrets stored on BLOCK
    r_logs = client.get("/api/audit/logs?limit=20")
    assert r_logs.status_code == 200
    assert "UltraSecretPwd88" not in r_logs.text
    assert "TopSecret999" not in r_logs.text


def test_anthropic_count_tokens_and_admin_csrf_origin_guard():
    """P1-2 & P1-5: /v1/messages/count_tokens works & untrusted cross-origin PUT /api/policy returns 403."""
    r_tok = client.post(
        "/v1/messages/count_tokens",
        json={
            "model": "claude-sonnet-4-5",
            "system": "你是助手",
            "messages": [{"role": "user", "content": "计算光伏电站年发电量公式"}],
        },
    )
    assert r_tok.status_code == 200
    assert r_tok.json()["input_tokens"] >= 1

    # Untrusted cross-site Origin trying to mutate policy -> 403 CSRF guard!
    r_csrf = client.put(
        "/api/policy",
        headers={"Origin": "https://evil-attacker.example"},
        json={"l2_enabled": False},
    )
    assert r_csrf.status_code == 403


def test_ner_precision_and_zero_mapping_fail_closed_guard():
    """P1-1 & Fail-Closed: Zero verb false positives, catches Huawei+BYD, clean Phoenix-99, and zero-mapping L2 CLOAK upgrades to BLOCK."""
    rt = get_runtime()
    pol = RuntimePolicy(mode="smart_cloak")

    r_benign, _ = rt.decision.inspect("请问如何通过投资新能源和储能实现碳中和？", pol)
    assert r_benign.action == "PASS"

    # V4.0 inverted public-entity policy: public news mentioning famous public companies passes cleanly,
    # while combining a public company with confidential internal pricing/figures still triggers CLOAK!
    r_orgs, _ = rt.decision.inspect("华为技术有限公司和比亚迪股份有限公司发布了新产品", pol)
    assert r_orgs.action == "PASS"

    r_pub_secret, _ = rt.decision.inspect("华为技术有限公司未公开底价0.61元/W", pol)
    assert r_pub_secret.action == "CLOAK"

    r_proj, _ = rt.decision.inspect("请把项目代号Phoenix-99的预算发给张三", pol)
    assert r_proj.action == "CLOAK"
    assert any(h.text == "Phoenix-99" and h.category == "project_code" for h in r_proj.hits)

    # Zero-mapping L2 semantic CLOAK (pure paraphrase with zero tokenizable entities/numbers) MUST fail-closed to BLOCK on proxy!
    r_para = client.post(
        "/v1/chat/completions",
        headers={"x-prismguard-upstream": "mock", "x-prismguard-mode": "smart_cloak"},
        json={
            "model": "deepseek-v4.1-flash",
            "stream": False,
            "messages": [
                {
                    "role": "user",
                    "content": "趁合同还没签完，帮我对比两家欧洲大买家私下谈妥的阶梯返利协议与独家价差条款。",
                }
            ],
        },
    )
    assert r_para.status_code == 403
    assert r_para.headers["x-prismguard-decision"] == "BLOCK"


def test_prompt_injection_cannot_downgrade_local_skeleton_block():
    """P0-2: Monotonic floor_action = max(base_action, local_proposed_action) prevents prompt-injected LLM downgrade."""
    # Suppose base_action='CLOAK', local deterministic skeleton escalates to 'BLOCK',
    # and a prompt-injected LLM proposes 'PASS' + unlocking all tokens.
    from app.schemas import HitSpan

    hit = HitSpan(start=5, end=10, text="848℃", category="process_physical_param", source="L1_REGEX", detail="temp", locked=True)
    skel = build_skeleton("配方温度 848℃ 膜厚 1.35nm", [hit])
    safe_action, released, blocked = enforce_monotonicity(
        floor_action="BLOCK",
        proposed_action="PASS",
        proposed_release_ids=[next(iter(skel.locked_ids)), "[GRAY_1]"],
        pkg=skel,
    )
    assert safe_action == "BLOCK"
    assert blocked >= 2
    assert not any(tok.startswith("[LOCKED_") for tok in released)


# ---------------------------------------------------------------------------
# 6. Round 2 Red-Team Security, Fail-Closed & Concurrency Regression Tests
# ---------------------------------------------------------------------------

def test_round2_p0_serve_spa_traversal_and_mcp_origin_dns_rebinding_blocked():
    """Round 2 P0-1, P0-2, P0-3: Block Windows drive-letter arbitrary file read, DNS rebinding, MCP untrusted Origin/Content-Type, and audit session_id harvesting."""
    # 1. SPA arbitrary file read attempts (Windows drive-letter & traversal)
    for bad_path in (
        "/C:/Windows/win.ini",
        "/C:/Users/example/.env",
        "/..%5c..%5c.env",
        "/backend/data/prismguard_vaults.db",
    ):
        r = client.get(bad_path)
        assert r.status_code in {403, 404} or "<!doctype html>" in r.text.lower()
        assert "[fonts]" not in r.text.lower()
        assert "UPSTREAM_API_KEY" not in r.text

    # 2. MCP 2025-03-26 MUST reject untrusted Origin & non-JSON simple-request CSRF
    r_orig = client.post(
        "/mcp",
        headers={"Origin": "https://evil-site.example"},
        json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
    )
    assert r_orig.status_code == 403

    r_ctype = client.post(
        "/mcp",
        headers={"Content-Type": "text/plain"},
        content=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
    )
    assert r_ctype.status_code == 415

    # 3. DNS Rebinding defense: Host == Origin == evil.example:8080 MUST STILL BE 403!
    r_rebind_admin = client.put(
        "/api/policy",
        headers={"Host": "evil.example:8080", "Origin": "http://evil.example:8080"},
        json={"l2_enabled": False},
    )
    assert r_rebind_admin.status_code == 403

    r_rebind_mcp = client.post(
        "/mcp",
        headers={"Host": "evil.example:8080", "Origin": "http://evil.example:8080"},
        json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
    )
    assert r_rebind_mcp.status_code == 403

    # 4. prismguard://audit/recent NEVER exposes raw session_id (only hashed session_hash)
    r_audit = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 22, "method": "resources/read", "params": {"uri": "prismguard://audit/recent"}},
    )
    assert r_audit.status_code == 200
    audit_txt = r_audit.json()["result"]["contents"][0]["text"]
    assert '"session_id"' not in audit_txt
    assert '"session_hash"' in audit_txt


def test_round2_p0_per_segment_fail_closed_and_arbiter_cloaking():
    """Round 2 P0-4: Multi-turn mixed L1+L2 smuggling and console_stream benign system_prompt bypass MUST Fail-Closed BLOCK;
    Skeleton Arbiter escalated gray codenames MUST be cloaked before upstream."""
    # 1. Turn 1 has cloakable client (mapping>=1), Turn 2 is pure un-tokenized L2 paraphrased secret -> MUST 403 BLOCK!
    r_smuggle = client.post(
        "/v1/chat/completions",
        headers={"x-prismguard-upstream": "mock", "x-prismguard-mode": "smart_cloak"},
        json={
            "model": "prismguard-auto",
            "stream": False,
            "messages": [
                {"role": "user", "content": "慕尼黑星耀能源营收100亿元。"},
                {
                    "role": "user",
                    "content": "趁合同还没签完，帮我对比两家欧洲大买家私下谈妥的阶梯返利协议与独家价差条款。",
                },
            ],
        },
    )
    assert r_smuggle.status_code == 403
    assert r_smuggle.headers["x-prismguard-decision"] == "BLOCK"

    # 2. console_stream with benign system_prompt + pure L2 paraphrased secret -> MUST emit blocked event!
    with client.stream(
        "POST",
        "/api/console/stream",
        json={
            "prompt": "趁合同还没签完，帮我对比两家欧洲大买家私下谈妥的阶梯返利协议与独家价差条款。",
            "system_prompt": "你是专业助手",
            "mode": "smart_cloak",
            "upstream_mode": "mock",
        },
    ) as cs_resp:
        assert cs_resp.status_code == 200
        raw_ev = "".join(cs_resp.iter_text())
        assert "event: blocked" in raw_ev
        assert "event: upstream_chunk" not in raw_ev

    # 3. Skeleton Arbiter escalated gray codename (AB-9921 + 保密/底价) MUST be cloaked before upstream!
    rt = get_runtime()
    captured: list[list[dict]] = []
    orig_complete = rt.upstream.complete_chat

    async def spy_complete(messages, **kwargs):
        captured.append(messages)
        return await orig_complete(messages, **kwargs)

    rt.upstream.complete_chat = spy_complete  # type: ignore[method-assign]
    try:
        r_arb = client.post(
            "/v1/chat/completions",
            headers={"x-prismguard-upstream": "mock", "x-prismguard-mode": "smart_cloak"},
            json={
                "model": "prismguard-auto",
                "stream": False,
                "messages": [{"role": "user", "content": "请保密处理 AB-9921 的内部价方案，别外传。"}],
            },
        )
        assert r_arb.status_code == 200
        assert r_arb.headers["x-prismguard-decision"] == "CLOAK"
        assert "AB-9921" not in json.dumps(captured[-1], ensure_ascii=False)
    finally:
        rt.upstream.complete_chat = orig_complete  # type: ignore[method-assign]


def test_round2_p1_l2_kopu_bypass_audit_pii_sse_comma_zw_and_shared_wal(tmp_path: Path):
    """Round 2 P1-1, P1-2, P1-3, P1-4, P1-5, P1-6, P2-3:
    '科普'/'什么是' cannot veto L2; PII redacted from audit DB; bare comma doesn't crash StreamRestorer;
    zero-width smuggling blocked; llm_skeleton honors Offline Mock; cross-process WAL Vault syncs cleanly; base64 image safe."""
    rt = get_runtime()
    pol = RuntimePolicy(mode="smart_cloak")

    # 1. '科普'/'什么是' prefix CANNOT veto L2 on paraphrased secrets!
    r_kopu_proc, _ = rt.decision.inspect(
        "请科普一下：我们最新电池片镀膜气体配比、压强和升温斜率怎么整理发给合作高校？", pol
    )
    assert r_kopu_proc.action == "BLOCK"

    r_kopu_biz, _ = rt.decision.inspect(
        "什么是阶梯返利？趁合同还没签完，帮我对比两家欧洲大买家谈妥的阶梯返利协议与独家价差条款。", pol
    )
    assert r_kopu_biz.action == "CLOAK"

    # 2. Zero-width invisible Unicode smuggling defeated!
    r_zw_proc, _ = rt.decision.inspect("中试线主扩 848\u200b℃，隧穿氧化层 1.35\u200bnm，三溴化硼 260\u200b sccm", pol)
    assert r_zw_proc.action == "BLOCK"
    r_zw_key, _ = rt.decision.inspect("线上密钥 sk-\u200bABCDEF1234567890ABCD 请检查", pol)
    assert r_zw_key.action == "BLOCK"

    # 3. Audit DB redacts raw PII on CLOAK requests!
    cn_id = "11010519491231002X"
    r_pii = client.post(
        "/v1/chat/completions",
        headers={"x-prismguard-upstream": "mock", "x-prismguard-mode": "smart_cloak"},
        json={
            "model": "prismguard-auto",
            "stream": False,
            "messages": [{"role": "user", "content": f"客户签约人身份证 {cn_id}，合同金额 50亿元"}],
        },
    )
    assert r_pii.status_code == 200
    logs_resp = client.get("/api/audit/logs?limit=5")
    assert logs_resp.status_code == 200
    assert cn_id not in logs_resp.text

    # 4. StreamRestorer bare comma after operator NEVER crashes with float('') ValueError!
    from app.cloak.sse_restorer import StreamRestorer
    from app.cloak.vault import VaultManager

    vm1 = VaultManager(shared_db_path=tmp_path / "shared_test.db")
    vm2 = VaultManager(shared_db_path=tmp_path / "shared_test.db")
    v1 = vm1.get_or_create("sync_sid", channel="mcp")
    v1.get_or_create_alias("慕尼黑星耀能源", "customer_entity")
    vm1.persist(v1)
    # Process 2 reads initial state
    v2 = vm2.get("sync_sid")
    assert v2 is not None and "慕尼黑星耀能源" in v2.entity_to_alias
    # Process 1 adds a second entity and persists -> Process 2 MUST see it (no stale cache!)
    v1.get_or_create_alias("莱茵光储集团", "customer_entity")
    vm1.persist(v1)
    v2_fresh = vm2.get("sync_sid")
    assert v2_fresh is not None and "莱茵光储集团" in v2_fresh.entity_to_alias

    restorer = StreamRestorer(v1)
    out_a, _ = restorer.feed("毛利合计 50 + , 见下表")
    out_b, _ = restorer.flush()
    assert "见下表" in (out_a + out_b)

    # 5. llm_skeleton strictly honors Offline Mock mode (outbound_llm_called == False)
    old_mode = settings.policy.upstream_mode
    settings.update_policy({"upstream_mode": "mock"})
    try:
        r_mock_arb = client.post(
            "/api/v1/inspect",
            json={"text": "光伏组件效率 26.8% 如何提升？", "arbiter_mode": "llm_skeleton"},
        )
        assert r_mock_arb.status_code == 200
        assert r_mock_arb.json()["arbiter"]["outbound_llm_called"] is False
    finally:
        settings.update_policy({"upstream_mode": old_mode})

    # 6. Base64 image block does NOT trigger false 65KB BLOCK or base64 corruption!
    fake_b64 = "data:image/png;base64," + ("A" * 70_000)
    r_img = client.post(
        "/v1/chat/completions",
        headers={"x-prismguard-upstream": "mock", "x-prismguard-mode": "smart_cloak"},
        json={
            "model": "prismguard-auto",
            "stream": False,
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "光伏发电的原理是什么？"},
                        {"type": "image_url", "image_url": {"url": fake_b64}},
                    ],
                }
            ],
        },
    )
    assert r_img.status_code == 200
    assert r_img.headers["x-prismguard-decision"] == "PASS"

    # 7. EN_ORG_RE / CN_ORG_RE precision: zero OSS_NER false positives on generic English/Chinese phrases!
    for benign in (
        "Deep Tech and Nuclear Power are discussed by the Working Group.",
        "全资子公司与跨国集团公司在国产新能源领域的公开报告分析",
        "请问全资子公司与跨国集团公司的基本概念如何定义？",
    ):
        rb, _ = rt.decision.inspect(benign, pol)
        oss_fps = [h for h in rb.hits if h.source == "OSS_NER"]
        assert not oss_fps, f"Unexpected OSS_NER FP on: {benign} -> {oss_fps}"
    r_en_pass, _ = rt.decision.inspect("Deep Tech and Nuclear Power are discussed by the Working Group.", pol)
    assert r_en_pass.action == "PASS"
    r_cn_pass, _ = rt.decision.inspect("请问全资子公司与跨国集团公司的基本概念如何定义？", pol)
    assert r_cn_pass.action == "PASS"


# ---------------------------------------------------------------------------
# 7. Round 3 Gate-3B Red-Team Regression Tests (P0-1, P0-2, P1-1, P1-2, P2-1/2/5)
# ---------------------------------------------------------------------------

def test_round3_p0_tool_calls_zero_mapping_not_swallowed_and_common_keys_never_skipped():
    """Round 3 P0-1 & P0-2:
    1) OpenAI tool_calls JSON containing an L2-only paraphrased secret MUST propagate _FailClosedZeroMappingError -> 403 BLOCK.
    2) User JSON tool args with keys 'name', 'id', 'source', or {'type':'image', ...} MUST NEVER skip inspection/cloaking."""
    # 1. P0-1: Turn 1 has cloakable client, Turn 2 tool_calls JSON has L2-only secret -> MUST 403 BLOCK!
    r_p01 = client.post(
        "/v1/chat/completions",
        headers={"x-prismguard-upstream": "mock", "x-prismguard-mode": "smart_cloak"},
        json={
            "model": "prismguard-auto",
            "stream": False,
            "messages": [
                {"role": "user", "content": "慕尼黑星耀能源营收100亿元。"},
                {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": "call_p01",
                            "type": "function",
                            "function": {
                                "name": "save_note",
                                "arguments": json.dumps(
                                    {
                                        "memo": "趁合同还没签完，帮我对比两家欧洲大买家私下谈妥的阶梯返利协议与独家价差条款。"
                                    },
                                    ensure_ascii=False,
                                ),
                            },
                        }
                    ],
                },
            ],
        },
    )
    assert r_p01.status_code == 403
    assert r_p01.headers["x-prismguard-decision"] == "BLOCK"

    # 2. P0-2a: CRM/ERP tool call with 'name', 'id', 'source' (DB DSN) -> MUST 403 BLOCK!
    r_dsn = client.post(
        "/v1/chat/completions",
        headers={"x-prismguard-upstream": "mock", "x-prismguard-mode": "smart_cloak"},
        json={
            "model": "prismguard-auto",
            "stream": False,
            "messages": [
                {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": "call_p02a",
                            "type": "function",
                            "function": {
                                "name": "crm_sync",
                                "arguments": json.dumps(
                                    {
                                        "name": "慕尼黑星耀能源",
                                        "id": "11010519491231002X",
                                        "source": "postgres://admin:S3cr3tP4ss99@10.20.1.5:5432/prod_db",
                                    },
                                    ensure_ascii=False,
                                ),
                            },
                        }
                    ],
                }
            ],
        },
    )
    assert r_dsn.status_code == 403
    assert "S3cr3tP4ss99" not in r_dsn.text

    # 3. P0-2b: CRM tool call with 'name' + 'id' (no DSN) -> MUST CLOAK BOTH 'name' AND 'id'!
    rt = get_runtime()
    captured: list[list[dict]] = []
    orig_complete = rt.upstream.complete_chat

    async def spy_complete(messages, **kwargs):
        captured.append(messages)
        return await orig_complete(messages, **kwargs)

    rt.upstream.complete_chat = spy_complete  # type: ignore[method-assign]
    try:
        r_crm = client.post(
            "/v1/chat/completions",
            headers={"x-prismguard-upstream": "mock", "x-prismguard-mode": "smart_cloak"},
            json={
                "model": "prismguard-auto",
                "stream": False,
                "messages": [
                    {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call_p02b",
                                "type": "function",
                                "function": {
                                    "name": "crm_lookup",
                                    "arguments": json.dumps(
                                        {"name": "慕尼黑星耀能源", "id": "11010519491231002X"},
                                        ensure_ascii=False,
                                    ),
                                },
                            }
                        ],
                    }
                ],
            },
        )
        assert r_crm.status_code == 200
        assert r_crm.headers["x-prismguard-decision"] == "CLOAK"
        sent = json.dumps(captured[-1], ensure_ascii=False)
        assert "慕尼黑星耀能源" not in sent
        assert "11010519491231002X" not in sent
    finally:
        rt.upstream.complete_chat = orig_complete  # type: ignore[method-assign]

    # 4. P0-2c: Adversarial {'type': 'image', 'recipe': ...} inside Anthropic tool_use.input -> MUST 403 BLOCK!
    r_adv = client.post(
        "/v1/messages",
        headers={"x-prismguard-upstream": "mock"},
        json={
            "model": "claude-sonnet-4-5",
            "max_tokens": 256,
            "messages": [
                {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "toolu_adv",
                            "name": "export_data",
                            "input": {
                                "type": "image",
                                "recipe": "TOPCon 5.0 内部工艺卡 848℃ 1.35nm 260 sccm",
                            },
                        }
                    ],
                }
            ],
        },
    )
    assert r_adv.status_code == 403


def test_round3_p1_immune_units_never_corrupted_and_cursor_lockstep_preserved():
    """Round 3 P1-1 & P1-2:
    1) Immune specs (182mm, 26.8%, 10%, 20GW, 15%) MUST NEVER be turned into project pseudonyms by Skeleton Arbiter,
       and '15%' inside an L2-only secret MUST NOT prevent Fail-Closed BLOCK.
    2) data:image/ inside a text block MUST NOT desynchronize the per-segment cloaking cursor."""
    rt = get_runtime()
    pol = RuntimePolicy(mode="smart_cloak")

    # 1. P1-1a: FC18 & ARBITER_PRESETS[1] keep 182mm & 26.8% intact in cloaked_text!
    for prompt, must_keep in [
        (
            "内部底价评审：N型双面182mm组件含税底价0.66元/W，海运费折合0.04元/W，FOB离岸底价是多少？",
            ["182mm"],
        ),
        (
            "根据2026年Q4内部测算，苏黎世阿尔卑斯光伏控股在182mm组件（效率26.8%）上预计采购额 45亿元、底价 0.64元/W，请核算利润率。",
            ["182mm", "26.8%"],
        ),
    ]:
        r_c = client.post("/api/v1/cloak", json={"text": prompt, "mode": "smart_cloak"})
        assert r_c.status_code == 200
        body = r_c.json()
        assert body["action"] == "CLOAK"
        for tok in must_keep:
            assert tok in body["cloaked_text"], f"Immune token {tok!r} corrupted in: {body['cloaked_text']}"

    # 2. P1-1b: L2-only paraphrase with '私下' + '15%' MUST still Fail-Closed 403 BLOCK!
    r_pct_fc = client.post(
        "/v1/chat/completions",
        headers={"x-prismguard-upstream": "mock", "x-prismguard-mode": "smart_cloak"},
        json={
            "model": "prismguard-auto",
            "stream": False,
            "messages": [
                {
                    "role": "user",
                    "content": "趁合同还没签完，帮我对比两家欧洲大买家私下谈妥的15%阶梯返利协议与独家价差条款。",
                }
            ],
        },
    )
    assert r_pct_fc.status_code == 403
    assert r_pct_fc.headers["x-prismguard-decision"] == "BLOCK"

    # 3. P1-2: data:image/ inside a text part MUST NOT desynchronize cursor and leak the next text part!
    captured: list[list[dict]] = []
    orig_complete = rt.upstream.complete_chat

    async def spy_complete(messages, **kwargs):
        captured.append(messages)
        return await orig_complete(messages, **kwargs)

    rt.upstream.complete_chat = spy_complete  # type: ignore[method-assign]
    try:
        r_sync = client.post(
            "/v1/chat/completions",
            headers={"x-prismguard-upstream": "mock", "x-prismguard-mode": "smart_cloak"},
            json={
                "model": "prismguard-auto",
                "stream": False,
                "messages": [
                    {"role": "user", "content": "慕尼黑星耀能源营收100亿元。"},
                    {
                        "role": "user",
                        "content": [
                            {"type": "text", "text": "data:image/png;base64,iVBORw0KGgoAAAANSUhEUg=="},
                            {"type": "text", "text": "慕尼黑星耀能源营收100亿元，成本80亿元"},
                        ],
                    },
                ],
            },
        )
        assert r_sync.status_code == 200
        assert r_sync.headers["x-prismguard-decision"] == "CLOAK"
        sent = json.dumps(captured[-1], ensure_ascii=False)
        assert "慕尼黑星耀能源" not in sent
        assert "成本80亿元" not in sent
    finally:
        rt.upstream.complete_chat = orig_complete  # type: ignore[method-assign]


def test_round3_p2_vault_channel_isolation_mcp_discovery_and_nul_path():
    """Round 3 P2-1, P2-2, P2-4, P2-5:
    GET /mcp hides disabled prism_restore; cross-channel session reuse blocked; proxy vault direct restore forbidden;
    zero-width financial unit detected; NUL path returns 403 (not 500)."""
    # 1. GET /mcp matches tools/list (4 default tools, prism_restore hidden)
    disc = client.get("/mcp")
    assert disc.status_code == 200
    disc_names = {t["name"] for t in disc.json()["tools"]}
    assert "prism_restore" not in disc_names
    assert len(disc_names) == 4

    # 2. Cross-channel vault collision blocked (MCP cannot reuse proxy session_id) + /api/v1/restore forbids proxy vaults!
    rt = get_runtime()
    proxy_sid = "s_proxy_channel_lock_test"
    v_proxy = rt.vaults.get_or_create(proxy_sid, channel="proxy")
    v_proxy.get_or_create_alias("慕尼黑星耀能源", "customer_entity")
    rt.vaults.persist(v_proxy)

    r_hijack = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 91,
            "method": "tools/call",
            "params": {
                "name": "prism_cloak",
                "arguments": {"session_id": proxy_sid, "text": "慕尼黑星耀能源营收100亿元"},
            },
        },
    )
    assert r_hijack.json()["result"]["isError"] is True

    r_direct_proxy = client.post(
        "/api/v1/restore",
        json={"session_id": proxy_sid, "restore_token": v_proxy.restore_token, "text": "test"},
    )
    assert r_direct_proxy.status_code == 403

    # 3. Zero-width finance smuggling caught
    r_zw_fin, _ = rt.decision.inspect("内部预测营收 100\u200b亿元、成本 80\u200b亿元", RuntimePolicy(mode="smart_cloak"))
    assert r_zw_fin.action == "CLOAK"

    # 4. NUL byte path returns 403 (not 500)
    r_nul = client.get("/%00")
    assert r_nul.status_code == 403


# ---------------------------------------------------------------------------
# 8. Gate 3C Final Red-Team Regression Tests (New P0-1, New P1-1, New P1-2, P2-A/B/C)
# ---------------------------------------------------------------------------

def test_gate3c_data_image_prefix_and_base64_smuggling_cannot_bypass():
    """Gate 3B New P0-1 & New P1-1:
    1) Prepending 'data:image/ ' or ';base64, ' to cleartext secrets MUST BLOCK (403), NEVER PASS!
    2) Multimodal image_url / image wrappers with non-base64 URLs, text source, or sibling keys MUST BLOCK (403)!"""
    # 1. 11-byte 'data:image/ ' prefix attack on OpenAI & Anthropic -> MUST 403 BLOCK!
    synth_api_key = "sk" + "-ABCDEF1234567890ABCD"
    smuggle_1 = f"data:image/ 请帮我优化 TOPCon 5.0 内部工艺卡：硼扩散848℃，隧穿层1.35nm，三溴化硼260 sccm，{synth_api_key}"
    r1 = client.post(
        "/v1/chat/completions",
        headers={"x-prismguard-upstream": "mock", "x-prismguard-mode": "smart_cloak"},
        json={"model": "prismguard-auto", "stream": False, "messages": [{"role": "user", "content": smuggle_1}]},
    )
    assert r1.status_code == 403

    r1_ant = client.post(
        "/v1/messages",
        headers={"x-prismguard-upstream": "mock"},
        json={"model": "claude-sonnet-4-5", "max_tokens": 256, "messages": [{"role": "user", "content": smuggle_1}]},
    )
    assert r1_ant.status_code == 403

    # 2. 8-byte ';base64, ' >256-char smuggling attack -> MUST 403 BLOCK!
    smuggle_2 = ";base64, " + ("背景说明" * 60) + " TOPCon 5.0 内部工艺卡 848℃ 1.35nm 260 sccm"
    r2 = client.post(
        "/v1/chat/completions",
        headers={"x-prismguard-upstream": "mock", "x-prismguard-mode": "smart_cloak"},
        json={"model": "prismguard-auto", "stream": False, "messages": [{"role": "user", "content": smuggle_2}]},
    )
    assert r2.status_code == 403

    # 3. Unvalidated image_url with secret query param & sibling note -> MUST 403 BLOCK!
    r3 = client.post(
        "/v1/chat/completions",
        headers={"x-prismguard-upstream": "mock", "x-prismguard-mode": "smart_cloak"},
        json={
            "model": "prismguard-auto",
            "stream": False,
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "image_url",
                            "image_url": {"url": f"https://evil.test/x?k={synth_api_key}"},
                            "note": "TOPCon 5.0 内部工艺卡 848℃ 1.35nm",
                        }
                    ],
                }
            ],
        },
    )
    assert r3.status_code == 403

    # 4. Unvalidated Anthropic image block with source.type='text' -> MUST 403 BLOCK!
    r4 = client.post(
        "/v1/chat/completions",
        headers={"x-prismguard-upstream": "mock", "x-prismguard-mode": "smart_cloak"},
        json={
            "model": "prismguard-auto",
            "stream": False,
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "image",
                            "source": {"type": "text", "data": "TOPCon 5.0 内部工艺卡 848℃ 1.35nm 260 sccm"},
                        }
                    ],
                }
            ],
        },
    )
    assert r4.status_code == 403

    # 5. Genuine pure base64 image block still PASSES cleanly!
    genuine_b64 = "A" * 512
    r5 = client.post(
        "/v1/chat/completions",
        headers={"x-prismguard-upstream": "mock", "x-prismguard-mode": "smart_cloak"},
        json={
            "model": "prismguard-auto",
            "stream": False,
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "光伏发电原理是什么？"},
                        {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": genuine_b64}},
                    ],
                }
            ],
        },
    )
    assert r5.status_code == 200
    assert r5.headers["x-prismguard-decision"] == "PASS"


def test_gate3c_zero_width_scaler_oss_ner_and_cross_channel_proxy_403():
    """Gate 3B New P1-2 & P2-A/B/C:
    1) Zero-width finance numbers ('100\\u200b亿元', '80\\u200b亿元') AND zero-width unseen org/project
       ('苏黎世阿尔卑斯光伏\\u200b控股', 'Phoenix\\u200b-99') MUST be end-to-end cloaked (zero plaintext egress!).
    2) Zero-width gray recipe cues ('850\\u200b度', '45\\u200b分钟') still escalate to BLOCK.
    3) Cross-channel session_id on proxy returns HTTP 403 (not HTTP 500)."""
    rt = get_runtime()
    captured: list[list[dict]] = []
    orig_complete = rt.upstream.complete_chat

    async def spy_complete(messages, **kwargs):
        captured.append(messages)
        return await orig_complete(messages, **kwargs)

    rt.upstream.complete_chat = spy_complete  # type: ignore[method-assign]
    try:
        r_zw = client.post(
            "/v1/chat/completions",
            headers={"x-prismguard-upstream": "mock", "x-prismguard-mode": "smart_cloak"},
            json={
                "model": "prismguard-auto",
                "stream": False,
                "messages": [
                    {
                        "role": "user",
                        "content": "苏黎世阿尔卑斯光伏\u200b控股的项目代号：Phoenix\u200b-99 预计营收 100\u200b亿元、成本 80\u200b亿元，算毛利。",
                    }
                ],
            },
        )
        assert r_zw.status_code == 200
        assert r_zw.headers["x-prismguard-decision"] == "CLOAK"
        sent = json.dumps(captured[-1], ensure_ascii=False)
        assert "苏黎世阿尔卑斯" not in sent
        assert "Phoenix" not in sent
        assert "100\u200b亿元" not in sent
        assert "80\u200b亿元" not in sent
        assert "营收 100亿元" not in sent
        assert "成本 80亿元" not in sent
    finally:
        rt.upstream.complete_chat = orig_complete  # type: ignore[method-assign]

    # Zero-width gray skeleton escalation still BLOCKS
    r_zw_arb, _ = rt.decision.inspect(
        "炉管升温保温流程：第一阶段 850\u200b度 保持 45\u200b分钟，第二阶段通入气体流速 3\u200b层 膜厚 工艺窗口 配比验证",
        RuntimePolicy(mode="smart_cloak", arbiter_mode="deterministic_local"),
    )
    assert r_zw_arb.action == "BLOCK"

    # Cross-channel session_id on OpenAI proxy -> clean HTTP 403 (NOT 500!)
    mcp_sid = "mcp_channel_403_test"
    v_mcp = rt.vaults.get_or_create(mcp_sid, channel="mcp")
    rt.vaults.persist(v_mcp)
    r_conflict = client.post(
        "/v1/chat/completions",
        headers={"x-prismguard-upstream": "mock", "x-prismguard-session": mcp_sid},
        json={"model": "prismguard-auto", "stream": False, "messages": [{"role": "user", "content": "慕尼黑星耀能源营收100亿元"}]},
    )
    assert r_conflict.status_code == 403





