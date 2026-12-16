"""V4.1 Hardening Tests: Declarative Rule Packs, Modular oss_detectors Fallback, and PAPILLON Ratio-Band Mode."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.cloak.scaler import ConformalScaler, _format_coarse_ratio_band
from app.cloak.sse_restorer import StreamRestorer
from app.cloak.vault import VaultManager
from app.config import RuntimePolicy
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
from app.main import app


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
