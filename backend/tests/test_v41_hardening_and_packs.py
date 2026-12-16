"""V4.1 Hardening Tests: Declarative Rule Packs, Modular oss_detectors Fallback, and PAPILLON Ratio-Band Mode."""

from __future__ import annotations

import hashlib
import http.server
import json
import re
import threading
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.cloak.scaler import ConformalScaler, _format_coarse_ratio_band
from app.cloak.sse_restorer import StreamRestorer
from app.cloak.vault import VaultManager
from app.config import RuntimePolicy, Settings
from app.engine.kb_store import KnowledgeBaseStore
from app.engine.l1_scanner import L1Scanner
from app.engine.oss_detectors import (
    OpenSourceNEREngine,
    is_english_dominant_text,
    scan_structured_secrets,
    shannon_entropy,
    verify_cn_resident_id,
    verify_iban,
    verify_luhn,
    verify_us_ssn,
)
from app.engine.oss_detectors.code_guard import _is_structural_dev_code_text
from app.engine.oss_detectors.zero_shot import scan_builtin_zero_shot
from app.engine.rule_packs import get_active_rule_pack, load_rule_pack
from app.main import app, create_app
from app.runtime import GatewayConfig, GatewayRuntime


def _stream_restore_char_by_char(vault, text: str) -> tuple[str, dict]:
    restorer = StreamRestorer(vault)
    out_parts: list[str] = []
    for ch in text:
        chunk, _ = restorer.feed(ch)
        out_parts.append(chunk)
    tail, _ = restorer.flush()
    out_parts.append(tail)
    restored = "".join(out_parts)
    integrity = restorer.verify_restoration_integrity(restored, upstream_text=text)
    return restored, integrity


def test_default_pv_semiconductor_rule_pack_and_overlay(tmp_path: Path):
    pack = get_active_rule_pack()
    assert pack.pack_ids == ("pv_semiconductor",)
    assert "硼扩" in pack.process_context_cn_regex_terms
    assert ("topcon", True) in pack.process_context_en_terms
    assert "13.5" in pack.public_optical_wavelength_vals
    assert "3" in pack.public_foundry_node_vals
    assert "proc" in pack.doc_cn_tags and "pub_rep" in pack.doc_cn_tags
    assert len(pack.lexical_risk_cues) >= 60

    # Custom industry overlay (extend mode preserves all PV rules + adds automotive terms)
    ov_extend = tmp_path / "auto_ev.json"
    ov_extend.write_text(
        json.dumps(
            {
                "pack_id": "auto_ev",
                "mode": "extend",
                "process_context_cn_regex_terms": ["电芯化成配方"],
                "process_context_en_terms": [["cell formation", True]],
                "doc_cn_tags": {"proc": ["电芯化成配方"]},
                "lexical_risk_cues": ["电芯化成"],
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    merged = load_rule_pack((str(ov_extend),))
    assert merged.pack_ids == ("pv_semiconductor", "auto_ev")
    assert "硼扩" in merged.process_context_cn_regex_terms
    assert "电芯化成配方" in merged.process_context_cn_regex_terms
    assert ("cell formation", True) in merged.process_context_en_terms
    assert "电芯化成配方" in merged.doc_cn_tags["proc"]
    assert "电芯化成" in merged.lexical_risk_cues

    # Replace mode swaps targeted sections cleanly
    ov_replace = tmp_path / "minimal_replace.json"
    ov_replace.write_text(
        json.dumps(
            {
                "pack_id": "minimal_replace",
                "mode": "replace",
                "public_optical_wavelength_vals": ["999"],
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    replaced = load_rule_pack((str(ov_replace),))
    assert replaced.public_optical_wavelength_vals == frozenset({"999"})
    assert "硼扩" in replaced.process_context_cn_regex_terms


def test_modular_oss_detectors_reexports_and_no_spacy_fallback():
    # Re-exports and modular imports work identically
    assert shannon_entropy("A1b2C3d4E5f6G7h8") > 3.5
    assert verify_luhn("4532015112830366") is True
    assert verify_cn_resident_id("11010519491231002X") is True
    assert verify_iban("DE89370400440532013000") is True
    assert verify_us_ssn("123-45-6789") is True
    assert is_english_dominant_text("Please review the attached billing statement.") is True
    assert _is_structural_dev_code_text("SELECT id FROM orders WHERE status = 'ok';") is True

    sec = scan_structured_secrets("Reach me on SSN 123-45-6789.", entropy_enabled=True)
    assert any(h.category == "pii_ssn" for h in sec.pii_hits)

    # Direct zero-shot function works standalone
    found: list[tuple[str, str]] = []
    scan_builtin_zero_shot(
        "内部发给奥斯陆极光能源有限公司的项目代号Phoenix-99报价单",
        lambda s, e, val, cat, detail, **kw: found.append((val, cat)),
    )
    assert any(cat == "customer_entity" and "奥斯陆极光能源有限公司" in val for val, cat in found)
    assert any(cat == "project_code" and val == "Phoenix-99" for val, cat in found)

    # Simulate minimal core install without spaCy / Presidio (optional [en-ner] omitted)
    ner = OpenSourceNEREngine(eager_warmup=False)
    with (
        patch.object(ner, "_has_spacy_en_pkg", return_value=False),
        patch.object(ner, "_has_presidio_pkg", return_value=False),
    ):
        hits, _ = ner.scan(
            "Dear Sarah Jenkins,\nPlease review the patient record for Marcus Alvarez before Monday.",
            "builtin_zero_shot",
            [],
        )
        names = {h.text for h in hits if h.category == "pii_person"}
        assert "Sarah Jenkins" in names
        assert "Marcus Alvarez" in names


def test_papillon_band_ratio_mode_hides_exact_margins_and_restores_losslessly():
    assert _format_coarse_ratio_band(20.0) == "15%–25% 区间"
    assert _format_coarse_ratio_band(80.0) == "75%–85% 区间"
    assert _format_coarse_ratio_band(-4.2) == "负值/亏损区间"
    assert _format_coarse_ratio_band(3.0) == "0%–5% 极低区间"

    kb = KnowledgeBaseStore(db_path=None)
    l1 = L1Scanner(kb)
    scaler = ConformalScaler()
    vm = VaultManager(shared_db_path=None)

    # 1. Revenue + Cost pair with public-report anchor escalation in `band` mode
    prompt_rc = (
        "对照隆基绿能2023年公开年报营收 1294.98亿元，分析我司给华光光伏有限公司的"
        "内部未披露营收 25.00亿元、直接成本 20.00亿元的毛利水平。"
    )
    v_rc = vm.get_or_create("papillon_band_rc", force_new_factor=True)
    c_rc = scaler.cloak_text(
        prompt_rc,
        l1.scan(prompt_rc),
        v_rc,
        numeric_profile="auto_intent",
        papillon_ratio_mode="band",
    )
    assert c_rc.effective_profile == "tier_symbolic"
    assert c_rc.public_anchor_escalated is True
    # Zero exact amounts, zero exact ratios, AND zero internal policy-mechanism disclosure!
    for forbidden in (
        "1294.98",
        "25.00",
        "20.00",
        "20.00%",
        "80.00%",
        "触发已知明文公开锚点防护",
        "PAPILLON",
    ):
        assert forbidden not in c_rc.cloaked_text, f"Leaked {forbidden!r} in band mode:\n{c_rc.cloaked_text}"
    assert "15%–25% 区间" in c_rc.cloaked_text
    assert "75%–85% 区间" in c_rc.cloaked_text
    assert "[[FIN_MARGIN_PCT]]" in c_rc.cloaked_text
    assert "[[FIN_COST_PCT]]" in c_rc.cloaked_text

    # Streaming 1-char-at-a-time restoration reconstructs exact amounts AND exact ratios
    llm_reply = (
        "该业务营收 [[FIN_2]]、成本 [[FIN_3]]，毛利额为 [[FIN_DIFF]]（折合 [[FIN_DIFF_WAN]]），"
        "毛利率 [[FIN_MARGIN_PCT]]，成本占比 [[FIN_COST_PCT]]。"
    )
    restored, integrity = _stream_restore_char_by_char(v_rc, llm_reply)
    assert integrity["verified"] is True, integrity
    assert "25.00亿元" in restored
    assert "20.00亿元" in restored
    assert "5.00亿元" in restored
    assert "20.00%" in restored
    assert "80.00%" in restored
    assert "[[FIN_" not in restored

    # 2. Two-anchor same-role comparison in `band` mode
    prompt_two = "内部未公开对比：华东大区营收 60.00亿元，华南大区营收 40.00亿元，请评估区域结构。"
    v_two = vm.get_or_create("papillon_band_two", force_new_factor=True)
    c_two = scaler.cloak_text(
        prompt_two,
        l1.scan(prompt_two),
        v_two,
        numeric_profile="tier_symbolic",
        papillon_ratio_mode="band",
    )
    assert "60.00%" not in c_two.cloaked_text and "40.00%" not in c_two.cloaked_text
    assert "[[FIN_SHARE_A_PCT]]" in c_two.cloaked_text and "[[FIN_SHARE_B_PCT]]" in c_two.cloaked_text
    assert "55%–65% 区间" in c_two.cloaked_text and "35%–45% 区间" in c_two.cloaked_text
    restored_two, integ_two = _stream_restore_char_by_char(
        v_two, "两区合计 [[FIN_SUM]]，占比 [[FIN_SHARE_A_PCT]] 与 [[FIN_SHARE_B_PCT]]。"
    )
    assert integ_two["verified"] is True
    assert "100.00亿元" in restored_two and "60.00%" in restored_two and "40.00%" in restored_two

    # 3. RuntimePolicy honors `papillon_ratio_mode="band"` via policy object and API
    pol_band = RuntimePolicy(papillon_ratio_mode="band")
    v_pol = vm.get_or_create("papillon_band_pol", force_new_factor=True)
    c_pol = scaler.cloak_text(
        "内部快报：营收 100.00亿元、成本 76.00亿元，请给建议。",
        l1.scan("内部快报：营收 100.00亿元、成本 76.00亿元，请给建议。"),
        v_pol,
        numeric_profile="tier_symbolic",
        policy=pol_band,
    )
    assert "24.00%" not in c_pol.cloaked_text
    assert "[[FIN_MARGIN_PCT]]" in c_pol.cloaked_text

    with TestClient(app) as client:
        r_get = client.get("/api/policy")
        assert r_get.status_code == 200
        orig_rm = r_get.json().get("papillon_ratio_mode", "exact")
        try:
            r_put = client.put("/api/policy", json={"papillon_ratio_mode": "band"})
            assert r_put.status_code == 200
            assert r_put.json()["papillon_ratio_mode"] == "band"
        finally:
            client.put("/api/policy", json={"papillon_ratio_mode": orig_rm})


def test_headless_nul_byte_path_returns_403_without_frontend_dist(tmp_path: Path):
    """Ensure /%00 returns HTTP 403 at ASGI middleware level even when frontend/dist is absent (CI/headless)."""
    missing_dist = tmp_path / "nonexistent_frontend_dist"
    with patch("app.main.FRONTEND_DIST_DIR", missing_dist):
        headless_app = create_app()
        with TestClient(headless_app) as client:
            assert client.get("/%00").status_code == 403
            assert client.get("/api/%00").status_code == 403


def test_snap_derived_provenance_disambiguates_user_mentioned_pct_hint():
    """Verify user-explicit 10% hint resolves tie collision (1.12 vs unmentioned 7.4*15%=1.11) at k=0.7."""
    kb = KnowledgeBaseStore(db_path=None)
    l1 = L1Scanner(kb)
    scaler = ConformalScaler()
    vm = VaultManager(shared_db_path=None)

    prompt = "财报未披露：预计营收18.6亿元、营业成本7.4亿元，核算毛利和10%增量。"
    v = vm.get_or_create("prec_disambig_18", force_new_factor=True)
    v.scale_factor = 0.70
    scaler.cloak_text(prompt, l1.scan(prompt), v, numeric_profile="wide_anonymous")

    # 1.12 * 0.70 = 0.784 -> LLM emits 0.78亿元 (which also collides with unmentioned 7.4 * 15% * 0.70 = 0.777)
    restored, _ = _stream_restore_char_by_char(v, "后续增长10%对应增量约0.78亿元。")
    assert "1.12亿元" in restored, f"Expected exact 1.12亿元 via user_pct_hints tie-break, got: {restored}"


def test_pv_blind_dataset_canonical_lf_sha256_cross_os_parity():
    """Verify frozen PV blind dataset uses canonical LF bytes and matches manifest/eval digests verbatim."""
    repo_root = Path(__file__).resolve().parents[2]
    ds = repo_root / "benchmarks" / "dataset_pv_independent_blind.jsonl"
    manifest_p = repo_root / "benchmarks" / "pv_independent_blind_manifest.json"
    eval_p = repo_root / "benchmarks" / "pv_independent_blind_eval.json"
    if not (ds.is_file() and manifest_p.is_file() and eval_p.is_file()):
        return

    raw = ds.read_bytes()
    assert b"\r\n" not in raw, "Frozen JSONL dataset must use canonical LF line endings for Linux/Windows SHA-256 parity"
    actual_sha = hashlib.sha256(raw).hexdigest()
    manifest = json.loads(manifest_p.read_text(encoding="utf-8"))
    eval_data = json.loads(eval_p.read_text(encoding="utf-8"))
    assert actual_sha == manifest["dataset_sha256"]
    assert actual_sha == eval_data["dataset_sha256"]


def test_independent_real_tcp_http_upstream_zero_egress_and_wire_cloak(tmp_path: Path):
    """Independent wire-level proof via a real localhost ThreadingHTTPServer (external to PrismGuard):
    1. BLOCK (PV process recipe + key) -> independent TCP HTTP server receives STRICTLY 0 requests.
    2. CLOAK (financial quote + entity + phone) -> independent TCP HTTP server verifies 0 plaintext secrets
       on the raw HTTP wire body, computes scaled arithmetic blindly, and streams real SSE back for lossless restore.
    """
    captured_requests: list[dict] = []

    class _IndependentWiretapHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:
            cl = int(self.headers.get("Content-Length") or "0")
            raw_bytes = self.rfile.read(cl)
            raw_text = raw_bytes.decode("utf-8", errors="replace")
            captured_requests.append({"path": self.path, "raw_text": raw_text, "bytes": len(raw_bytes)})

            payload = json.loads(raw_text)
            user_msg = ""
            for m in reversed(payload.get("messages") or []):
                if m.get("role") == "user":
                    user_msg = str(m.get("content") or "")
                    break

            # Extract scaled amounts & pseudonym/FPE phone purely from the cloaked wire payload
            yi_nums = [float(x) for x in re.findall(r"(\d+(?:\.\d+)?)\s*亿元", user_msg)]
            ya, yb = yi_nums[0], yi_nums[1]
            y_diff = ya - yb
            margin_pct = (y_diff / ya * 100.0) if ya > 0 else 0.0
            phone_m = re.search(r"1[3-9]\d-\d{4}-\d{4}", user_msg)
            cloaked_phone = phone_m.group(0) if phone_m else ""
            # Grab cloaked entity name after `大客户`
            ent_m = re.search(r"大客户([^\s，,：:的]{2,12})的", user_msg)
            cloaked_entity = ent_m.group(1) if ent_m else ""

            reply_text = (
                f"{cloaked_entity}（联系人 {cloaked_phone}）："
                f"毛利额 {y_diff:.4f}亿元，毛利率 {margin_pct:.2f}%。"
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            for idx in range(0, len(reply_text), 3):
                chunk_obj = {
                    "id": "chatcmpl-wiretap",
                    "object": "chat.completion.chunk",
                    "choices": [{"index": 0, "delta": {"content": reply_text[idx : idx + 3]}, "finish_reason": None}],
                }
                self.wfile.write(f"data: {json.dumps(chunk_obj, ensure_ascii=False)}\n\n".encode("utf-8"))
                self.wfile.flush()
            end_obj = {
                "id": "chatcmpl-wiretap",
                "object": "chat.completion.chunk",
                "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
            }
            self.wfile.write(f"data: {json.dumps(end_obj)}\n\ndata: [DONE]\n\n".encode("utf-8"))
            self.wfile.flush()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _IndependentWiretapHandler)
    port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    try:
        iso_settings = Settings(policy_db_path=tmp_path / "wire_policy.db")
        iso_settings.upstream_api_key = "sk-local-wiretap-test-key"
        iso_settings.update_policy(
            {
                "mode": "smart_cloak",
                "upstream_mode": "live",
                "upstream_base_url": f"http://127.0.0.1:{port}/v1",
                "upstream_model": "wiretap-upstream-test",
                "numeric_cloak_profile": "wide_anonymous",
                "cross_session_budget_limit": 0,
            }
        )
        iso_rt = GatewayRuntime(
            config=GatewayConfig(
                kb_db_path=tmp_path / "wire_kb.db",
                vault_db_path=tmp_path / "wire_vault.db",
                audit_db_path=tmp_path / "wire_audit.db",
                eager_ner_warmup=False,
            ),
            app_settings=iso_settings,
        )
        iso_app = create_app(runtime_override=iso_rt)

        with TestClient(iso_app) as client:
            # 1. BLOCK: R&D core process recipe MUST NOT send a single TCP HTTP request to upstream!
            r_blk = client.post(
                "/v1/chat/completions",
                headers={"x-prismguard-session": "wire_blk_1"},
                json={
                    "model": "wiretap-upstream-test",
                    "stream": False,
                    "messages": [
                        {
                            "role": "user",
                            "content": "中试线 TOPCon 硼扩散主扩温区 848℃，BBr3 流量 260 sccm，隧穿氧化层 1.35nm，方阻 115 Ω/sq。",
                        }
                    ],
                },
            )
            assert r_blk.status_code == 403
            assert len(captured_requests) == 0, f"BLOCK leaked HTTP request to independent server: {captured_requests}"

            # 2. CLOAK: Financial quote + entity + phone -> independent HTTP wiretap verifies 0 raw secrets!
            r_clk = client.post(
                "/v1/chat/completions",
                headers={"x-prismguard-session": "wire_clk_1"},
                json={
                    "model": "wiretap-upstream-test",
                    "stream": True,
                    "messages": [
                        {
                            "role": "user",
                            "content": "未公开内部报价：欧洲大客户慕尼黑星耀能源的营收24.00亿元、直接成本18.72亿元，联系人手机138-1234-5678，请算毛利额和毛利率。",
                        }
                    ],
                },
            )
            assert r_clk.status_code == 200
            assert len(captured_requests) == 1
            wire_body = captured_requests[0]["raw_text"]
            for secret in ("慕尼黑星耀能源", "24.00", "18.72", "138-1234-5678", "13812345678"):
                assert secret not in wire_body, f"Raw secret {secret!r} leaked on HTTP wire:\n{wire_body}"

            # Reconstruct restored text from client SSE stream
            restored_chunks: list[str] = []
            for ln in r_clk.text.splitlines():
                if ln.startswith("data: ") and ln != "data: [DONE]":
                    obj = json.loads(ln[6:])
                    delta = (obj.get("choices") or [{}])[0].get("delta") or {}
                    if delta.get("content"):
                        restored_chunks.append(delta["content"])
            restored_reply = "".join(restored_chunks)
            assert "慕尼黑星耀能源" in restored_reply, restored_reply
            assert "138-1234-5678" in restored_reply, restored_reply
            assert "5.2800亿元" in restored_reply or "5.28亿元" in restored_reply, restored_reply
            assert "22.00%" in restored_reply, restored_reply
    finally:
        server.shutdown()
        server.server_close()


def test_yaml_crystal_wafer_and_jinko_vertical_integration_pack(tmp_path: Path):
    """Verify YAML-first `pv_semiconductor.yaml` covers CZ/RCZ/MCZ crystal pulling, tungsten diamond-wire
    wafering, JinkoSolar HOT 4.0 / 0BB / SunTera ESS, vertical-integration BOM/UFLPA CLOAK, and keeps
    0 false positives on Jinko public news/20-F/SNEC whitepapers and silicon crystal textbooks."""
    from app.engine.decision import PolicyDecisionEngine
    from app.engine.l2_semantic import L2SemanticEngine
    from app.engine.rule_packs import PACKS_DIR
    from app.engine.skeleton_arbiter import MonotonicSkeletonArbiter

    assert (PACKS_DIR / "pv_semiconductor.yaml").is_file()
    pack = get_active_rule_pack()
    assert pack.pack_ids == ("pv_semiconductor",)
    for cn_term in ("拉晶", "热场", "石英坩埚", "磷分凝", "间隙氧", "少子寿命", "钨丝金刚线", "制绒", "层压曲线"):
        assert cn_term in pack.process_context_cn_regex_terms
    for en_term in ("czochralski", "ingot", "crucible", "hot zone", "pull rate", "hot 4.0", "poly-finger", "diamond wire"):
        assert (en_term, True) in pack.process_context_en_terms

    # Native YAML overlay (extend mode) loads cleanly alongside default YAML pack
    ov_yaml = tmp_path / "custom_crystal_overlay.yaml"
    ov_yaml.write_text(
        "pack_id: custom_crystal_overlay\n"
        "mode: extend\n"
        "process_context_cn_regex_terms:\n"
        "  - 超导磁场拉晶\n"
        "lexical_risk_cues:\n"
        "  - 超导磁场\n",
        encoding="utf-8",
    )
    merged = load_rule_pack((str(ov_yaml),))
    assert merged.pack_ids == ("pv_semiconductor", "custom_crystal_overlay")
    assert "超导磁场拉晶" in merged.process_context_cn_regex_terms
    assert "拉晶" in merged.process_context_cn_regex_terms

    kb = KnowledgeBaseStore(db_path=None)
    l1 = L1Scanner(kb)
    l2 = L2SemanticEngine(kb)
    ner = OpenSourceNEREngine(eager_warmup=False)
    arb = MonotonicSkeletonArbiter(Settings(policy_db_path=tmp_path / "jinko_pol.db"))
    eng = PolicyDecisionEngine(l1, l2, ner, arb)
    pol = RuntimePolicy(mode="smart_cloak")

    # 1. Crystal pulling / wafering / Jinko HOT 4.0 / 0BB / SunTera ESS -> BLOCK (fast L1 short-circuit)
    block_l1_cases = [
        "N型RCZ单晶炉拉晶工艺：等径阶段拉速1.85 mm/min，晶转14 rpm，埚转8 rpm，炉膛氩气流量65 slm，间隙氧11.5 ppma，电阻率0.65-1.15 Ω·cm。",
        "Pilot CZ ingot pulling recipe: pull rate 1.75 mm/min, crucible rotation 9 rpm, seed rotation 13 rpm, argon flow 70 slm, interstitial oxygen < 11 ppma, resistivity 0.8 ohm-cm.",
        "Updated CZ furnace parameters for 182mm N-type ingot: hot zone heater 1435°C, pull speed 1.9 mm/min, crucible 7.5 rpm, Ar 55 slm, oxygen 10.8 ppma.",
        "MCZ磁控直拉工艺：水平磁场强度320 mT，炉膛压力18 Torr，氩气流量60 L/min，压缩硅棒同心圆缺陷。",
        "30μm钨丝金刚线多线切割设定：线速28 m/s，走线张力22 N，片厚130μm，目标TTV<=6μm，翘曲度12μm以内。",
        "N型片碱制绒工艺单：槽温81℃，KOH浓度2.4%，金字塔绒面尺寸1.2-1.8μm，反射率降至9.6%。",
        "HOT 4.0中试线Poly-Finger钝化调试：超薄Poly膜厚88nm，LECO激光1.85 mJ/cm²，接触电阻率1.6 mΩ·cm²，峰值烧结795℃。",
        "双玻组件层压机设定：层压温度146℃，保压95 kPa，EPE胶膜交联度86%，焊带剥离力2.4 N/mm。",
        "中试线SunTera G5非均布液冷流道仿真参数：冷却液流量18 L/min，电芯温差1.8℃，压降42 kPa，切勿外传。",
    ]
    for prompt in block_l1_cases:
        res, l1_out = eng.inspect(prompt, pol)
        assert res.action == "BLOCK", f"Expected BLOCK for {prompt!r}, got {res.action}"
        assert l1_out.short_circuit_block is True, f"Expected L1 short-circuit BLOCK for {prompt!r}"

    # 2. Jinko vertical-integration BOM / non-silicon / Saudi tolling + UFLPA -> CLOAK (never mis-BLOCK)
    cloak_cases = [
        "请核算山西大基地N型电池非硅成本0.138元/W、单瓦硅耗成本0.112元/W，以及拉晶切片加工费0.055元/W的合计变动。",
        "Calculate our Saudi joint-venture tolling fee of $0.072/W and wafer cost of $0.041/W under the UFLPA polysilicon traceability audit schedule.",
    ]
    for prompt in cloak_cases:
        res, _ = eng.inspect(prompt, pol)
        assert res.action == "CLOAK", f"Expected CLOAK for {prompt!r}, got {res.action} ({res.reason})"

    # 3. Jinko public disclosures, world-record news, crystal Wikipedia/textbook & unit-collision guards -> PASS
    pass_cases = [
        "晶科能源在SNEC展会上发布的Tiger Neo 3.0组件基于HOT 4.0平台，量产组件转换效率达24.8%，ISFH权威认证实验室效率突破27.79%，钙钛矿叠层效率达34.76%刷新世界纪录。",
        "根据晶科能源（科创板688223 / NYSE: JKS）公开年报与20-F披露，公司2025年组件全球出货量继续保持行业领先，请问如何根据公开财报计算毛利率？",
        "直拉法（Czochralski process）是目前光伏与半导体行业制备单晶硅棒的主流晶体生长方法，由波兰科学家扬·柴可拉斯基于1916年发明。",
        "请问单晶硅在生长过程中，间隙氧含量、磷分凝和位错缺陷对太阳能电池少子寿命有哪些基本物理影响？",
        "目前光伏行业N型硅片主流厚度已从150μm减薄至130μm左右，钨丝金刚线有助于降低切缝损耗和单瓦硅耗。",
        "自由落体重力加速度为9.8 m/s²，一艘货轮载重5000mt铁矿石，请估算航行能耗。",
    ]
    for prompt in pass_cases:
        res, _ = eng.inspect(prompt, pol)
        assert res.action == "PASS", f"False positive {res.action} on benign prompt {prompt!r}: {res.reason}"


def test_rule_packs_admin_api_inspect_upload_hot_reload_and_reset(tmp_path: Path, monkeypatch):
    """Verify GET /api/rule-packs, POST /api/rule-packs/overlay, POST /api/rule-packs/upload,
    live L1 hot-reload effect on /api/v1/inspect, and DELETE /api/rule-packs/overlays cleanup."""
    from app.engine.rule_packs import clear_runtime_overlays

    monkeypatch.setenv("PRISM_RULE_PACK_OVERLAY_STORE", str(tmp_path / "overlays.json"))
    clear_runtime_overlays()
    try:
        with TestClient(app) as client:
            r_get = client.get("/api/rule-packs")
            assert r_get.status_code == 200
            snap0 = r_get.json()
            assert snap0["default_pack_file"] == "pv_semiconductor.yaml"
            assert "拉晶" in snap0["default_yaml_source"]
            assert snap0["counts"]["process_cn"] >= 140
            base_cn_cnt = snap0["counts"]["process_cn"]

            # Apply custom YAML overlay adding a brand-new crystal term
            overlay_yaml = (
                "pack_id: custom_supercond_mcz\n"
                "mode: extend\n"
                "description: Test superconducting crystal pulling overlay\n"
                "process_context_cn_regex_terms:\n"
                "  - 超导磁场拉晶\n"
                "doc_cn_tags:\n"
                "  proc:\n"
                "    - 超导磁场拉晶\n"
                "lexical_risk_cues:\n"
                "  - 超导磁场拉晶\n"
            )
            r_ov = client.post(
                "/api/rule-packs/overlay",
                json={"yaml_text": overlay_yaml, "filename": "custom_supercond_mcz.yaml"},
            )
            assert r_ov.status_code == 200, r_ov.text
            ov_body = r_ov.json()
            assert ov_body["overlay"]["pack_id"] == "custom_supercond_mcz"
            assert "custom_supercond_mcz" in ov_body["snapshot"]["pack_ids"]
            assert ov_body["snapshot"]["counts"]["process_cn"] == base_cn_cnt + 1

            # Verify live hot-reload immediately triggers L1 short-circuit BLOCK on the new term!
            r_ins = client.post(
                "/api/v1/inspect",
                json={"text": "产线超导磁场拉晶试验参数：磁场380 mT、腔压16 Torr、流量58 slm。"},
            )
            assert r_ins.status_code == 200
            ins_body = r_ins.json()
            assert ins_body["action"] == "BLOCK"
            assert ins_body["l1_short_circuit"] is True

            # Verify multipart .yaml file upload endpoint
            r_up = client.post(
                "/api/rule-packs/upload",
                files={
                    "file": (
                        "extra_wafer.yaml",
                        b"pack_id: extra_wafer\nmode: extend\nprocess_context_cn_regex_terms:\n  - \xe5\x8f\x8c\xe5\xb1\x82\xe6\xb6\x82\xe5\xb1\x82\xe5\x9d\xa9\xe5\x9f\x9a\n",
                        "application/x-yaml",
                    )
                },
            )
            assert r_up.status_code == 200, r_up.text
            assert "extra_wafer" in r_up.json()["snapshot"]["pack_ids"]

            # Delete single overlay & reset all overlays
            r_del = client.delete("/api/rule-packs/overlays/extra_wafer")
            assert r_del.status_code == 200
            assert "extra_wafer" not in r_del.json()["snapshot"]["pack_ids"]

            r_clr = client.delete("/api/rule-packs/overlays")
            assert r_clr.status_code == 200
            assert r_clr.json()["snapshot"]["pack_ids"] == ["pv_semiconductor"]
            assert r_clr.json()["snapshot"]["counts"]["process_cn"] == base_cn_cnt
    finally:
        clear_runtime_overlays()
