"""Comprehensive V3.1 Tests: Intent-Adaptive Magnitude-Preserving Perturbation & PAPILLON Symbolic Delegation."""

from __future__ import annotations

import json
import random
import re

from fastapi.testclient import TestClient

from app.cloak.scaler import ConformalScaler
from app.cloak.sse_restorer import StreamRestorer
from app.cloak.vault import (
    VaultManager,
    classify_magnitude_tier,
    detect_reporting_intent,
    generate_same_magnitude_scale_factor,
)
from app.engine.kb_store import KnowledgeBaseStore
from app.engine.l1_scanner import L1Scanner
from app.main import app


client = TestClient(app)


def _run_chunks(restorer: StreamRestorer, chunks: list[str]):
    out = []
    traces = []
    for ch in chunks:
        s, tr = restorer.feed(ch)
        out.append(s)
        traces.extend(tr)
    rem, tr_end = restorer.flush()
    out.append(rem)
    traces.extend(tr_end)
    return "".join(out), traces


def test_tier_guarded_same_magnitude_never_crosses_business_tiers():
    """Verify V3.1 tier-guarded narrow-band factors stay in [0.78,0.90] U [1.10,1.24]
    and NEVER cross corporate management scale thresholds (10亿 / 50亿 / 100亿 / 200亿 / 500亿)."""
    cases = [
        # (name, [(family, base_cny), ...])
        ("48.6亿 & 38.2亿 (below 50亿)", [("CNY", 48.6e8), ("CNY", 38.2e8)]),
        ("300亿 & 240亿 (200亿-500亿 giant)", [("CNY", 300e8), ("CNY", 240e8)]),
        ("30亿 (10亿-50亿 growth)", [("CNY", 30e8)]),
        ("100亿 & 80亿 (100亿 boundary)", [("CNY", 100e8), ("CNY", 80e8)]),
        ("50亿 & 40亿 (50亿 boundary)", [("CNY", 50e8), ("CNY", 40e8)]),
    ]
    for label, anchors in cases:
        tiers = [(val, classify_magnitude_tier(fam, val)[:2]) for fam, val in anchors]
        for _ in range(100):
            k = generate_same_magnitude_scale_factor(anchors)
            assert (0.78 <= k <= 0.90) or (1.10 <= k <= 1.24), f"{label}: k={k} out of narrow band"
            assert abs(k - 1.0) >= 0.099, f"{label}: k={k} too close to 1.0"
            for val, (lo, hi) in tiers:
                scaled = val * k
                assert lo <= scaled < hi, f"{label}: {val/1e8:.2f}亿 * {k} = {scaled/1e8:.2f}亿 crossed [{lo/1e8}, {hi/1e8})"


def test_auto_intent_adaptive_routing():
    """Executive reporting prompts auto-select same_magnitude; pure calculation selects wide_anonymous."""
    kb = KnowledgeBaseStore()
    l1 = L1Scanner(kb)
    scaler = ConformalScaler()
    vm = VaultManager()

    report_prompt = (
        "财报还没对外发公告，帮我把几个事业部本季预计营收48.6亿元和营业成本38.2亿元的盈利缺口算清楚，"
        "给大区总准备汇报要点。"
    )
    has_intent, cues = detect_reporting_intent(report_prompt)
    assert has_intent is True
    assert any(c in cues for c in ("大区总", "汇报要点", "汇报"))

    v_rep = vm.get_or_create("v31_auto_report", force_new_factor=True)
    res_rep = scaler.cloak_text(report_prompt, l1.scan(report_prompt), v_rep, numeric_profile="auto_intent")
    assert res_rep.effective_profile == "same_magnitude"
    assert res_rep.reporting_intent is True
    assert res_rep.scale_factor is not None
    assert 0.78 <= res_rep.scale_factor <= 0.90  # Must go downward so 48.6亿 stays strictly < 50亿!
    scaled_vals = [float(m.group(1)) for m in re.finditer(r"(\d+(?:\.\d+)?)亿元", res_rep.cloaked_text)]
    assert len(scaled_vals) == 2
    assert all(10.0 <= v < 50.0 for v in scaled_vals), f"Tier crossed: {scaled_vals}"
    # Gross margin invariant preserved identically: (48.6 - 38.2)/48.6 = 21.399%
    assert abs(((scaled_vals[0] - scaled_vals[1]) / scaled_vals[0]) - ((48.6 - 38.2) / 48.6)) < 1e-3

    math_prompt = "慕尼黑星耀能源营收100亿元，成本80亿元，帮我算毛利和毛利率。"
    v_math = vm.get_or_create("v31_auto_math", force_new_factor=True)
    res_math = scaler.cloak_text(math_prompt, l1.scan(math_prompt), v_math, numeric_profile="auto_intent")
    assert res_math.effective_profile == "wide_anonymous"
    assert res_math.reporting_intent is False


def test_papillon_tier_symbolic_zero_exact_egress_and_sse_restore():
    """Verify PAPILLON tier_symbolic sends 0 exact amounts externally, distinguishes 300亿 vs 30亿
    tiers cleanly, and restores every [[FIN_*]] slot across arbitrary 1-5 char SSE chunks."""
    kb = KnowledgeBaseStore()
    l1 = L1Scanner(kb)
    scaler = ConformalScaler()
    vm = VaultManager()

    # 1. Two-number financial reporting prompt (48.6亿 vs 38.2亿)
    p_gap = "财报未公告，慕尼黑星耀能源本季预计营收48.6亿元、成本38.2亿元，请算盈利缺口并给大区总写评价。"
    v1 = vm.get_or_create("v31_sym_gap", force_new_factor=True)
    c1 = scaler.cloak_text(p_gap, l1.scan(p_gap), v1, numeric_profile="tier_symbolic")

    assert c1.effective_profile == "tier_symbolic"
    assert c1.scale_factor is None
    assert c1.active_currency_scaled is False
    # ZERO exact figures or entity names may appear in outbound text!
    for secret in ("慕尼黑星耀能源", "48.6", "38.2", "10.4", "104,000"):
        assert secret not in c1.cloaked_text, f"Leaked {secret} in tier_symbolic cloaked_text!"
    assert "[[FIN_1]]" in c1.cloaked_text
    assert "[[FIN_2]]" in c1.cloaked_text
    assert "[[FIN_DIFF]]" in c1.cloaked_text
    assert "21.40%" in c1.cloaked_text
    assert "数十亿成长盘面" in c1.cloaked_text

    # Simulate cloud reply mentioning slots + an external benchmark "行业平均50亿元" (must NOT be divided!)
    alias = v1.entity_to_alias["慕尼黑星耀能源"]
    cloud_reply = (
        f"针对**{alias}**（数十亿成长盘面）：营收[[FIN_1]]、成本[[FIN_2]]，"
        f"毛利**[[FIN_DIFF]]**（折合[[FIN_DIFF_WAN]]，毛利率21.40%），"
        f"增长10%新增[[FIN_INC10]]；参考行业平均50亿元门槛。"
    )
    rng = random.Random(20260401)
    chunks = []
    pos = 0
    while pos < len(cloud_reply):
        step = rng.randint(1, 5)
        chunks.append(cloud_reply[pos : pos + step])
        pos += step

    restorer = StreamRestorer(v1)
    restored, traces = _run_chunks(restorer, chunks)
    assert "慕尼黑星耀能源" in restored
    assert "48.6亿元" in restored
    assert "38.2亿元" in restored
    assert "10.40亿元" in restored
    assert "104,000万元" in restored
    assert "1.04亿元" in restored
    assert "行业平均50亿元" in restored
    assert "[[FIN_" not in restored
    assert any(t.kind == "symbolic_slot" for t in traces)

    # 2. Single-number 300亿 vs 30亿 differentiation check
    p_300 = "未公告财报：华东事业部营收300亿元，同比增长10%，请给领导撰写定性评价。"
    p_30 = "未公告财报：华东事业部营收30亿元，同比增长10%，请给领导撰写定性评价。"
    v300 = vm.get_or_create("v31_sym_300", force_new_factor=True)
    v30 = vm.get_or_create("v31_sym_30", force_new_factor=True)
    c300 = scaler.cloak_text(p_300, l1.scan(p_300), v300, numeric_profile="tier_symbolic")
    c30 = scaler.cloak_text(p_30, l1.scan(p_30), v30, numeric_profile="tier_symbolic")

    assert "300" not in c300.cloaked_text
    assert "30" not in c30.cloaked_text
    assert "10%" in c300.cloaked_text and "10%" in c30.cloaked_text
    assert "数百亿巨头盘面" in c300.cloaked_text
    assert "数十亿成长盘面" in c30.cloaked_text
    assert c300.magnitude_tier != c30.magnitude_tier


def _extract_console_sse(raw_sse: str) -> tuple[dict, str]:
    cloaked_ev: dict = {}
    restored_parts: list[str] = []
    for block in raw_sse.split("\n\n"):
        ev_name = ""
        data_line = ""
        for line in block.splitlines():
            if line.startswith("event:"):
                ev_name = line[6:].strip()
            elif line.startswith("data:"):
                data_line += line[5:].strip()
        if not data_line:
            continue
        payload = json.loads(data_line)
        if ev_name == "cloaked_request":
            cloaked_ev = payload
        elif ev_name == "restored_chunk":
            restored_parts.append(payload.get("delta", ""))
    return cloaked_ev, "".join(restored_parts)


def test_300b_vs_30b_qualitative_commentary_differentiation_e2e(tmp_path):
    """End-to-end /api/console/stream verification for 300亿 +10% vs 30亿 +10% under tier_symbolic & same_magnitude."""
    from app.main import create_app
    from app.proxy.audit import AuditStore
    from app.runtime import GatewayConfig, GatewayRuntime, get_runtime

    base = get_runtime()
    vault_db = tmp_path / "v31_e2e_vaults.db"
    audit_db = tmp_path / "v31_e2e_audit.db"
    iso_rt = GatewayRuntime(
        config=GatewayConfig(
            kb_db_path=None,
            vault_db_path=vault_db,
            audit_db_path=audit_db,
            eager_ner_warmup=False,
        ),
        kb=base.kb,
        l1=base.l1,
        l2=base.l2,
        oss_ner=base.oss_ner,
        arbiter=base.arbiter,
        decision=base.decision,
        vaults=VaultManager(shared_db_path=vault_db),
        audit=AuditStore(db_path=audit_db),
        upstream=base.upstream,
    )
    iso_client = TestClient(create_app(runtime_override=iso_rt))

    for profile in ("tier_symbolic", "same_magnitude"):
        r_big = iso_client.post(
            "/api/console/stream",
            json={
                "prompt": "财报还没对外发公告，华东光储事业部本年预计营收300亿元、成本240亿元，同比增长10%，给大区总准备汇报评价要点。",
                "session_id": f"e2e_300_{profile}",
                "upstream_mode": "mock",
                "mode": "smart_cloak",
                "numeric_profile": profile,
            },
        )
        r_small = iso_client.post(
            "/api/console/stream",
            json={
                "prompt": "财报还没对外发公告，华东光储事业部本年预计营收30亿元、成本24亿元，同比增长10%，给大区总准备汇报评价要点。",
                "session_id": f"e2e_30_{profile}",
                "upstream_mode": "mock",
                "mode": "smart_cloak",
                "numeric_profile": profile,
            },
        )
        assert r_big.status_code == 200 and r_small.status_code == 200
        clk_big, rep_big = _extract_console_sse(r_big.text)
        clk_small, rep_small = _extract_console_sse(r_small.text)
        assert clk_big["effective_profile"] == profile
        assert clk_small["effective_profile"] == profile
        if profile == "tier_symbolic":
            assert "300" not in clk_big["cloaked_text"] and "240" not in clk_big["cloaked_text"]
            assert "30" not in clk_small["cloaked_text"] and "24" not in clk_small["cloaked_text"]
        assert "数百亿巨头盘面" in rep_big
        assert "数十亿成长盘面" in rep_small
        # Restored exact figures present in assembled SSE replies
        assert "60.00亿元" in rep_big
        assert "6.00亿元" in rep_small
        # Qualitative advice genuinely differs between giant base and growth base
        assert "高基数" in rep_big
        assert "成长期" in rep_small


def test_v31_policy_api_openai_header_and_mcp_zero_leak():
    """Verify Policy API, OpenAI header override, and MCP prism_cloak + local restore for V3.1 profiles."""
    # 1. Policy API toggle & engines status
    old_pol = client.get("/api/policy").json()
    try:
        r_put = client.put("/api/policy", json={"numeric_cloak_profile": "tier_symbolic"})
        assert r_put.status_code == 200
        assert r_put.json()["numeric_cloak_profile"] == "tier_symbolic"

        st = client.get("/api/engines/status").json()
        assert st["conformal_cloak"]["numeric_cloak_profile"] == "tier_symbolic"
        assert st["conformal_cloak"]["papillon_symbolic_delegation"] is True

        # 2. OpenAI proxy with explicit X-PrismGuard-Numeric-Profile header
        r_oai = client.post(
            "/v1/chat/completions",
            headers={
                "x-prismguard-upstream": "mock",
                "x-prismguard-mode": "smart_cloak",
                "x-prismguard-numeric-profile": "tier_symbolic",
                "x-prismguard-session": "oai_v31_sym",
            },
            json={
                "model": "deepseek-v4.1-flash",
                "stream": False,
                "messages": [
                    {
                        "role": "user",
                        "content": "未公告财报：慕尼黑星耀能源营收300亿元、成本240亿元，同比增长10%，请给领导写汇报评价。",
                    }
                ],
            },
        )
        assert r_oai.status_code == 200
        assert r_oai.headers.get("x-prismguard-numeric-profile") == "tier_symbolic"
        body = r_oai.json()
        preview = body["prismguard"]["cloaked_request_preview"]
        assert "300" not in preview and "240" not in preview and "慕尼黑星耀能源" not in preview
        reply = body["choices"][0]["message"]["content"]
        assert "慕尼黑星耀能源" in reply
        assert "300亿元" in reply
        assert "60.00亿元" in reply
        assert "[[FIN_" not in reply

        # 3. MCP prism_cloak with tier_symbolic: zero exact leak in MCP response + local /api/v1/restore works!
        mcp_r = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {
                    "name": "prism_cloak",
                    "arguments": {
                        "text": "未公告预测：慕尼黑星耀能源预计营收48.6亿元、成本38.2亿元，给大区总汇报。",
                        "numeric_profile": "tier_symbolic",
                    },
                },
            },
        )
        assert mcp_r.status_code == 200
        raw_txt = mcp_r.json()["result"]["content"][0]["text"]
        data = json.loads(raw_txt)
        raw_check = json.dumps({k: v for k, v in data.items() if k not in {"latency", "latency_ms"}}, ensure_ascii=False)
        assert "48.6" not in raw_check and "38.2" not in raw_check and "10.4" not in raw_check
        assert data["effective_numeric_profile"] == "tier_symbolic"
        assert "数十亿成长盘面" in data["magnitude_tier"]
        # V4.0 Zero-Token-Leak: MCP tool_result omits restore_token; local trusted /api/v1/restore restores scoped MCP session
        assert "restore_token" not in data

        # Local trusted restore reconstructs [[FIN_1]], [[FIN_2]], [[FIN_DIFF]] from SQLite WAL Vault!
        rest_r = client.post(
            "/api/v1/restore",
            json={
                "session_id": data["session_id"],
                "text": "汇报结论：营收[[FIN_1]]，成本[[FIN_2]]，盈利缺口[[FIN_DIFF]]。",
            },
        )
        assert rest_r.status_code == 200
        rest_txt = rest_r.json()["restored_text"]
        assert "48.6亿元" in rest_txt
        assert "38.2亿元" in rest_txt
        assert "10.40亿元" in rest_txt
    finally:
        client.put("/api/policy", json={"numeric_cloak_profile": old_pol.get("numeric_cloak_profile", "auto_intent")})


def test_multi_replica_sqlite_vault_persists_v31_symbolic_slots(tmp_path):
    """Verify SQLite WAL shared vault faithfully persists symbolic_slots, numeric_profile & magnitude_tier."""
    db_file = tmp_path / "v31_shared_vaults.db"
    rep_a = VaultManager(shared_db_path=db_file)
    rep_b = VaultManager(shared_db_path=db_file)

    kb = KnowledgeBaseStore()
    l1 = L1Scanner(kb)
    scaler = ConformalScaler()

    v_a = rep_a.get_or_create("v31_pod_sess_1", channel="mcp")
    prompt = "未公告财报：营收300亿元、成本240亿元，请给总裁汇报。"
    scaler.cloak_text(prompt, l1.scan(prompt), v_a, numeric_profile="tier_symbolic")
    rep_a.persist(v_a)

    v_b = rep_b.get("v31_pod_sess_1")
    assert v_b is not None
    assert v_b.numeric_profile == "tier_symbolic"
    assert v_b.factor_locked is True
    assert "数百亿巨头盘面" in v_b.magnitude_tier
    assert v_b.symbolic_slots.get("[[FIN_1]]") == "300亿元"
    assert v_b.symbolic_slots.get("[[FIN_DIFF]]") == "60.00亿元"

    restorer = StreamRestorer(v_b)
    restored, _ = _run_chunks(restorer, list("营收[[FIN_1]]，毛利[[FIN_DIFF]]。"))
    assert restored == "营收300亿元，毛利60.00亿元。"
