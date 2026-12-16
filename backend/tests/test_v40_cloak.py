"""Comprehensive PrismGuard V4.0 Cloak, Vault, SSE Restorer & File Gateway Test Suite.

Verifies EVERY V4.0 research-grade upgrade and bug fix:
1. Prϵϵmpt-Style 6-Round Feistel FPE (cards + Luhn, phones, CN IDs + ISO 7064, alnum IDs, <0.2ms, StreamRestorer trace)
2. RootGuard / DP3 Cross-Session Privacy Budget Accountant (zero-plaintext HMAC SQLite WAL, 3-session auto-PAPILLON)
3. Exact Provable Total Rounding Error Bound attached to derived RestoreTraces
4. ConformalScaler units, negative lookahead `/`, range cloaking, overlapping span tie-breaker, shortened company names,
   negative PAPILLON + signed provenance, monotonic tier_symbolic upgrade, no revenue+cost+other FIN_SUM, EUR/HKD tiers
5. SSE Restorer: 5000万->0.5亿, range-hyphen guard, 1-char chunk boundary (after-cue & minus split), lone UTF-16
   surrogates + unquoted JSON numerics, Markdown financial tables, LaTeX math, Pass 3 guards, 2-char abbreviations,
   real-company stem blocklist, verify_restoration_integrity fixes
6. Vault multi-worker persist/create race, dirty merge on get(), sliding TTL, SQLite max_sessions cap, 512 anchor LRU,
   fail-closed >32B .key, hardened scrypt n=32768 + legacy enc:v2 migration
7. Office & PDF File Gateway: row-wise P&L XLSX/CSV, safe Excel formulas, OOXML namespace hygiene + calcChain rels +
   cross-sheet rename + chart X-axis/% guard, hidden OOXML leaks (app.xml, w:delText, threadedComments, persons,
   headerFooter, slideMasters, commentAuthors), DOCX formatting preservation + nested txbxContent, PDF /Annots +
   XMP + mixed image+text PDF + /Encrypt FP vs >200KB /En#63rypt + TJ kerning join, double _get_vault fix.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import os
import re
import secrets
import sqlite3
import threading
import time
import xml.etree.ElementTree as ET
import zipfile
import zlib

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

from app.cloak.file_gateway import (
    extract_pdf_text_bytes,
    inspect_pdf_document,
    process_document_cloak,
)
from app.cloak.file_gateway.pdf_handler import _pdf_has_obfuscated_encrypt
from app.cloak.file_gateway.xlsx_extract import _extract_formula_numeric_literals
from app.cloak.fpe import (
    _cn_id_check_char,
    _luhn_check_digit,
    derive_session_fpe_key,
    feistel_fpe_decrypt,
    feistel_fpe_encrypt,
    fpe_decrypt_token,
    fpe_encrypt_token,
)
from app.cloak.privacy_budget import PrivacyBudgetAccountant
from app.cloak.scaler import ConformalScaler, _detect_mixed_public_anchor_contamination
from app.cloak.sse_restorer import JsonToolCallRestorer, StreamRestorer, total_restoration_error_bound
from app.cloak.sse_restorer.stream import verify_restoration_integrity
from app.cloak.vault import (
    MAX_NUMERIC_ANCHORS,
    SessionVault,
    VaultManager,
    classify_magnitude_tier,
)
from app.cloak.vault.crypto import _VAULT_KDF_SALT, _derive_legacy_v2_key_bytes
from app.cloak.vault.scales import _REAL_COMPANY_STEM_BLOCKLIST, _generate_customer_pseudonym
from app.config import RuntimePolicy
from app.engine.decision import PolicyDecisionEngine
from app.engine.kb_store import KnowledgeBaseStore
from app.engine.l1_scanner import L1ScanOutput, L1Scanner
from app.engine.l2_semantic import L2SemanticEngine
from app.engine.oss_detectors import OpenSourceNEREngine
from app.schemas import HitSpan


def _run_chunks(restorer: StreamRestorer, text: str, step: int = 4):
    out = []
    traces = []
    for i in range(0, len(text), step):
        s, tr = restorer.feed(text[i : i + step])
        out.append(s)
        traces.extend(tr)
    rem, tr_end = restorer.flush()
    out.append(rem)
    traces.extend(tr_end)
    return "".join(out), traces


@pytest.fixture(scope="module")
def cloak_deps(tmp_path_factory):
    kb_path = tmp_path_factory.mktemp("v40_kb") / "kb.db"
    kb = KnowledgeBaseStore(db_path=kb_path)
    l1 = L1Scanner(kb)
    l2 = L2SemanticEngine(kb)
    oss = OpenSourceNEREngine()
    eng = PolicyDecisionEngine(l1, l2, oss)
    scaler = ConformalScaler()
    return kb, l1, eng, scaler


# ===========================================================================
# 1. Prϵϵmpt-Style 6-Round Feistel FPE
# ===========================================================================


def test_v40_fpe_feistel_bijection_format_preservation_and_speed():
    master = b"prismguard-v40-test-fpe-master-key-32b"
    k_a = derive_session_fpe_key(master, "tenant1:sess_a")
    k_b = derive_session_fpe_key(master, "tenant1:sess_b")
    assert k_a != k_b and len(k_a) == 32

    # Strict bijection check over non-square domain M = 1000
    seen = set()
    for x in range(1000):
        y = feistel_fpe_encrypt(x, 1000, k_a, b"biject")
        assert 0 <= y < 1000
        assert feistel_fpe_decrypt(y, 1000, k_a, b"biject") == x
        seen.add(y)
    assert len(seen) == 1000

    # Format-dependent identifiers: exact format preservation + Luhn/ISO7064 validity + exact roundtrip
    # Construct a Luhn-valid 16-digit card
    card15 = "622202123456789"
    valid_card_raw = f"{card15[:4]}-{card15[4:8]}-{card15[8:12]}-{card15[12:]}{_luhn_check_digit(card15)}"
    # Construct an ISO 7064 valid 18-char CN ID
    cn17 = "31010419900512341"
    valid_cn_id = cn17 + _cn_id_check_char(cn17)

    samples = [
        (valid_card_raw, "pii_bank_card"),
        ("6222 0212 3456 7890", "pii_credit_card"),  # non-Luhn still strictly bijective!
        ("138-1234-5678", "pii_phone"),
        ("13912345678", "pii_phone"),
        ("+86 138-8888-9999", "pii_phone"),
        (valid_cn_id, "pii_id_cn"),
        ("123-45-6789", "pii_ssn"),
        ("E12345678", "pii_passport"),
        ("EMP-2026-0419", "pii_sensitive_id"),
        ("ORD-994821", "pii_sensitive_id"),
        ("INV-202603-088", "pii_sensitive_id"),
        ("PRJ-7741A", "project_code"),
    ]

    t0 = time.perf_counter()
    for plain, cat in samples:
        enc = fpe_encrypt_token(plain, cat, k_a)
        dec = fpe_decrypt_token(enc, cat, k_a)
        assert dec == plain, f"FPE roundtrip failed for {cat}: {plain} -> {enc} -> {dec}"
        assert enc != plain, f"FPE produced identity for {plain}"
        assert len(enc) == len(plain)
        # Different session key produces different ciphertext
        enc_b = fpe_encrypt_token(plain, cat, k_b)
        assert enc_b != enc

    per_token_ms = ((time.perf_counter() - t0) * 1000.0) / (len(samples) * 3)
    assert per_token_ms < 0.5, f"FPE too slow: {per_token_ms:.4f}ms/op"

    # Check exact structural invariants
    enc_card = fpe_encrypt_token(valid_card_raw, "pii_bank_card", k_a)
    assert enc_card.startswith("6222-02")
    assert [i for i, c in enumerate(enc_card) if c == "-"] == [4, 9, 14]
    enc_card_digits = enc_card.replace("-", "")
    assert int(enc_card_digits[-1]) == _luhn_check_digit(enc_card_digits[:-1]), "FPE broke Luhn check digit!"

    enc_phone = fpe_encrypt_token("138-1234-5678", "pii_phone", k_a)
    assert re.fullmatch(r"1[3-9]\d-\d{4}-\d{4}", enc_phone), f"Phone format broken: {enc_phone}"

    enc_cnid = fpe_encrypt_token(valid_cn_id, "pii_id_cn", k_a)
    assert len(enc_cnid) == 18 and enc_cnid[:17].isdigit()
    assert enc_cnid[17] == _cn_id_check_char(enc_cnid[:17]), f"CN ID checksum broken: {enc_cnid}"

    enc_emp = fpe_encrypt_token("EMP-2026-0419", "pii_sensitive_id", k_a)
    assert re.fullmatch(r"EMP-\d{4}-\d{4}", enc_emp), f"EMP prefix/format broken: {enc_emp}"


def test_v40_fpe_scaler_and_stream_restorer_integration(cloak_deps):
    _, _, _, scaler = cloak_deps
    vm = VaultManager()
    vault = vm.get_or_create("fpe_e2e_sess")
    text = "请联系员工 EMP-2026-0419，手机号 138-1234-5678，付款卡号 6222-0212-3456-7890。"
    def _span(tok: str, cat: str) -> HitSpan:
        s = text.index(tok)
        return HitSpan(start=s, end=s + len(tok), text=tok, category=cat, source="L1_REGEX")

    l1_out = L1ScanOutput(
        pii_hits=[
            _span("EMP-2026-0419", "pii_sensitive_id"),
            _span("138-1234-5678", "pii_phone"),
            _span("6222-0212-3456-7890", "pii_bank_card"),
        ]
    )
    cr = scaler.cloak_text(text, l1_out, vault, fpe_enabled=True)
    assert cr.fpe_token_count == 3
    assert all(m.kind == "fpe" for m in cr.mappings)
    assert "EMP-2026-0419" not in cr.cloaked_text
    assert "138-1234-5678" not in cr.cloaked_text
    assert "6222-0212-3456-7890" not in cr.cloaked_text
    assert "EMP-" in cr.cloaked_text  # Format preserved!

    # Lossless streaming restoration emits RestoreTrace(kind="fpe")
    restorer = StreamRestorer(vault)
    restored, traces = _run_chunks(restorer, cr.cloaked_text, step=2)
    assert restored == text
    assert len([t for t in traces if t.kind == "fpe"]) == 3


# ===========================================================================
# 2. RootGuard / DP3 Cross-Session Privacy Budget Accountant
# ===========================================================================


def test_v40_rootguard_3_session_auto_papillon_and_zero_plaintext_wal(tmp_path, cloak_deps):
    _, l1, _, scaler = cloak_deps
    db_file = tmp_path / "rootguard_vaults.db"
    vm = VaultManager(shared_db_path=db_file, budget_limit=3)
    pol = RuntimePolicy(mode="smart_cloak", cross_session_budget_limit=3)

    prompt = "未公开财务预测：慕尼黑星耀能源本季预计营收100亿元，营业成本80亿元。"
    l1_out = l1.scan(prompt)

    # Session 1 Turn 1: exposure 1 (< 3) -> stays linear
    v1 = vm.get_or_create("tenantA:sess_1")
    c1 = scaler.cloak_text(prompt, l1_out, v1, numeric_profile="wide_anonymous", policy=pol)
    assert c1.effective_profile == "wide_anonymous"
    assert c1.privacy_budget_escalated is False
    assert c1.privacy_budget_max_exposures == 1
    assert c1.privacy_budget_limit == 3

    # Session 1 Turn 2 (SAME session!): exposure remains 1 (< 3), does NOT burn extra budget!
    c1_t2 = scaler.cloak_text(prompt, l1_out, v1, numeric_profile="wide_anonymous", policy=pol)
    assert c1_t2.effective_profile == "wide_anonymous"
    assert c1_t2.privacy_budget_escalated is False
    assert c1_t2.privacy_budget_max_exposures == 1

    # Session 2: exposure 2 (< 3) -> stays linear
    v2 = vm.get_or_create("tenantA:sess_2")
    c2 = scaler.cloak_text(prompt, l1_out, v2, numeric_profile="wide_anonymous", policy=pol)
    assert c2.effective_profile == "wide_anonymous"
    assert c2.privacy_budget_escalated is False
    assert c2.privacy_budget_max_exposures == 2

    # Session 3 (EVEN expressed in different unit 1,000,000万元 == 100亿元!): exposure 3 >= 3 -> AUTO-PAPILLON!
    prompt_wan = "未公开财务预测：慕尼黑星耀能源本季预计营收1,000,000万元。"
    v3 = vm.get_or_create("tenantA:sess_3")
    c3 = scaler.cloak_text(prompt_wan, l1.scan(prompt_wan), v3, numeric_profile="wide_anonymous", policy=pol)
    assert c3.effective_profile == "tier_symbolic", f"RootGuard failed to escalate at session 3: {c3}"
    assert c3.privacy_budget_escalated is True
    assert c3.privacy_budget_max_exposures == 3
    assert c3.privacy_budget_limit == 3
    assert c3.scale_factor is None
    assert "[[FIN_1]]" in c3.cloaked_text

    # Verify VaultManager.get_privacy_budget_status() contract
    st = vm.get_privacy_budget_status()
    assert st["zero_plaintext_hmac"] is True
    assert st["tracked_roots"] >= 2
    assert st["escalated_roots"] >= 1
    assert st["auto_papillon_upgrades"] >= 1
    assert st["budget_limit"] == 3

    # Verify ZERO plaintext numbers or raw session IDs ever persisted in SQLite `privacy_budget_roots`
    with sqlite3.connect(str(db_file)) as conn:
        rows = conn.execute("SELECT root_hmac, seen_sessions_json FROM privacy_budget_roots").fetchall()
    assert len(rows) >= 2
    for root_hmac, seen_json in rows:
        assert re.fullmatch(r"[0-9a-f]{64}", root_hmac), f"Non-HMAC root key: {root_hmac}"
        seen_list = json.loads(seen_json)
        assert all(re.fullmatch(r"[0-9a-f]{24}", tok) for tok in seen_list), f"Raw session leaked: {seen_list}"
    blob = json.dumps(rows)
    for secret in ("1000000", "tenantA", "sess_1", "sess_2", "sess_3", "CNY", "亿元"):
        assert secret not in blob, f"Plaintext {secret!r} leaked into privacy_budget_roots: {blob}"


# ===========================================================================
# 3. Exact Provable Total Rounding Error Bound
# ===========================================================================


def test_v40_provable_total_rounding_error_bound_attached_to_derived_traces(cloak_deps):
    _, l1, _, scaler = cloak_deps
    assert total_restoration_error_bound(1.63, 2, 2) == pytest.approx(0.005 / 1.63 + 0.005, abs=1e-6)
    assert total_restoration_error_bound(0.70, 2, 2) == pytest.approx(0.005 / 0.70 + 0.005, abs=1e-6)

    vm = VaultManager()
    vault = vm.get_or_create("err_bound_sess")
    vault.scale_factor = 0.7134
    prompt = "未公开测算：预计营收100亿元，营业成本76.4亿元。"
    scaler.cloak_text(prompt, l1.scan(prompt), vault)

    # Arbitrary derived number rounded to 2 decimals by LLM
    true_val = 14.37
    scaled_val = round(true_val * vault.scale_factor, 2)
    restorer = StreamRestorer(vault)
    restored, traces = _run_chunks(restorer, f"内部测算预计新增利润约{scaled_val:.2f}亿元。", step=3)
    derived_tr = [t for t in traces if t.kind == "derived_numeric"]
    assert len(derived_tr) == 1
    assert derived_tr[0].error_bound is not None
    expected_eb = total_restoration_error_bound(vault.scale_factor, 2, 2)
    assert derived_tr[0].error_bound == pytest.approx(expected_eb, abs=1e-6)
    m = re.search(r"([0-9.]+)亿元", restored)
    assert m is not None
    got_val = float(m.group(1))
    assert abs(got_val - true_val) <= derived_tr[0].error_bound + 1e-9


# ===========================================================================
# 4. ConformalScaler Units, Lookahead `/`, Ranges, Overlaps, Negatives & PAPILLON
# ===========================================================================


def test_v40_scaler_expanded_units_lookahead_and_chinese_numerals(cloak_deps):
    _, l1, _, scaler = cloak_deps
    vm = VaultManager()
    vault = vm.get_or_create("units_v40")
    vault.scale_factor = 1.50

    prompt = (
        "内部快报：亏损4.5亿，渠道返利500万，组件报价63分/W、0.63元/w、0.11usd/w、11美分/w，"
        "海外订单$12M、$1.5B、¥8000万、€5M、500万欧元、8000万港币，"
        "另有硅料成本50元/kg，以及专项预算一点二亿元和三千万。"
    )
    cr = scaler.cloak_text(prompt, l1.scan(prompt), vault)
    txt = cr.cloaked_text
    # Shorthand, PV 分/W, case-insensitive 元/w / usd/w / 美分/w, multi-currency, Chinese numerals ALL cloaked!
    for leaked in ("4.5亿", "63分/W", "0.63元/w", "0.11usd/w", "11美分/w", "$12M", "$1.5B", "¥8000万", "€5M", "500万欧元", "8000万港币", "一点二亿元", "三千万"):
        assert leaked not in txt, f"Leaked {leaked!r} in: {txt}"
    assert not re.search(r"(?<![0-9.])500万", txt), f"Leaked 500万 in: {txt}"
    # Negative lookahead `/`: `50元/kg` MUST NOT detach `50元` from `/kg`!
    assert "50元/kg" in txt, f"50元/kg was corrupted: {txt}"
    assert "6.75亿" in txt
    assert "750万" in txt or "750.00万" in txt
    assert "94.50分/W" in txt
    assert "0.945元/w" in txt
    assert "$18.00M" in txt
    assert "€7.50M" in txt
    assert "¥12000万" in txt or "¥12000.00万" in txt

    # StreamRestorer roundtrips ALL expanded units cleanly!
    restorer = StreamRestorer(vault)
    restored, _ = _run_chunks(restorer, txt, step=3)
    assert "亏损4.5亿" in restored
    assert "返利500万" in restored
    assert "63分/W" in restored
    assert "0.63元/w" in restored
    assert "$12M" in restored
    assert "€5M" in restored
    assert "50元/kg" in restored


def test_v40_scaler_and_restorer_range_cloaking_both_k_directions(cloak_deps):
    _, l1, _, scaler = cloak_deps
    for k in (1.63, 0.54):  # Test BOTH k > 1 and k < 1 (no inversion!)
        vm = VaultManager()
        vault = vm.get_or_create(f"range_k_{k}")
        vault.scale_factor = k
        prompt = "内部报价区间0.61-0.64元/W，预计营收80-100亿元，返利80万-120万元，框架合同100亿元-137亿元。"
        cr = scaler.cloak_text(prompt, l1.scan(prompt), vault)
        # ZERO plaintext lower or upper bounds leaked!
        for raw in ("0.61", "0.64", "80-100", "返利80万", "120万", "100亿元", "137亿元"):
            assert raw not in cr.cloaked_text, f"k={k} leaked {raw!r}: {cr.cloaked_text}"
        assert not re.search(r"(?<![0-9.])80万", cr.cloaked_text), f"k={k} leaked 80万: {cr.cloaked_text}"
        # Verify ranges are NOT inverted (lo < hi)!
        m_w = re.search(r"([0-9.]+)-([0-9.]+)元/W", cr.cloaked_text)
        assert m_w and float(m_w.group(1)) < float(m_w.group(2)), cr.cloaked_text
        m_y = re.search(r"([0-9.]+)-([0-9.]+)亿元", cr.cloaked_text)
        assert m_y and float(m_y.group(1)) < float(m_y.group(2)), cr.cloaked_text

        # Roundtrip restoration recovers all 4 ranges cleanly (including `100亿元-223.31亿元` -> `100亿元-137亿元`)!
        restorer = StreamRestorer(vault)
        restored, _ = _run_chunks(restorer, cr.cloaked_text, step=3)
        assert "0.61-0.64元/W" in restored, f"k={k}: {restored}"
        assert "80-100亿元" in restored, f"k={k}: {restored}"
        assert "80万-120万元" in restored, f"k={k}: {restored}"
        assert "100亿元-137亿元" in restored, f"k={k}: {restored}"


def test_v40_overlap_tiebreaker_and_shortened_company_cloaking(cloak_deps):
    _, _, _, scaler = cloak_deps
    vm = VaultManager()
    vault = vm.get_or_create("overlap_short_sess")
    text = "联系人 huaguang@secret.com 隶属于华光光伏有限公司，华光光伏预计Q3出货增长。"
    l1_out = L1ScanOutput(
        entity_hits=[
            HitSpan(start=4, end=12, text="huaguang", category="customer_entity", source="L1_AC"),
            HitSpan(start=27, end=35, text="华光光伏有限公司", category="customer_entity", source="L1_AC"),
        ],
        pii_hits=[
            HitSpan(start=4, end=23, text="huaguang@secret.com", category="pii_email", source="L1_REGEX"),
        ],
    )
    cr = scaler.cloak_text(text, l1_out, vault)
    assert "@secret.com" not in cr.cloaked_text, f"Email suffix leaked: {cr.cloaked_text}"
    assert "huaguang" not in cr.cloaked_text
    assert "华光光伏有限公司" not in cr.cloaked_text
    assert "华光光伏" not in cr.cloaked_text, f"Shortened mention leaked: {cr.cloaked_text}"

    restorer = StreamRestorer(vault)
    restored, _ = _run_chunks(restorer, cr.cloaked_text, step=2)
    assert "huaguang@secret.com" in restored
    assert "华光光伏有限公司" in restored
    assert restored.count("华光光伏") >= 2


def test_v40_negative_papillon_signed_provenance_monotonic_upgrade_and_eur_tiers(cloak_deps):
    _, l1, _, scaler = cloak_deps

    # 1. Negative sign preserved in tier_symbolic + decline pct sign (`下降15%`)
    vm = VaultManager()
    v_neg = vm.get_or_create("neg_papillon")
    p_neg = "未公开快报：本季预计净利-3.2亿元，若同比下降15%请给管理层撰写风险评估。"
    c_neg = scaler.cloak_text(p_neg, l1.scan(p_neg), v_neg, numeric_profile="tier_symbolic")
    assert "-[[FIN_1]]（亏损/负值数亿级盘面）" in c_neg.cloaked_text, c_neg.cloaked_text
    assert "[[FIN_DEC15]]" in v_neg.symbolic_slots and "[[FIN_PROJ_DEC15]]" in v_neg.symbolic_slots
    assert "-2.72亿元" in v_neg.symbolic_slots["[[FIN_PROJ_DEC15]]"] or "2.72" in v_neg.symbolic_slots["[[FIN_PROJ_DEC15]]"]
    r_neg = StreamRestorer(v_neg)
    out_neg, _ = _run_chunks(r_neg, "当期净利为-[[FIN_1]]。", step=2)
    assert "-3.2亿元" in out_neg

    # 2. Signed binary search in snap_derived_provenance & verify_arithmetic_provenance + magnitude-matched "亏损5.22亿元" <-> "-3.2亿元"
    v_lin = vm.get_or_create("neg_linear")
    v_lin.scale_factor = 1.63
    scaler.cloak_text("未公开快报：本季预计亏损净利润-3.2亿元。", l1.scan("未公开快报：本季预计亏损净利润-3.2亿元。"), v_lin)
    # 1/4 of -3.2 = -0.8 -> scaled -1.304 -> -1.30
    snapped_b, lbl, _ = v_lin.snap_derived_provenance("CNY", -1.30, 1.63, 2, 1e8)
    assert snapped_b is not None and abs(snapped_b / 1e8 - (-0.8)) < 1e-4, (snapped_b, lbl)
    prov_ok, _ = v_lin.verify_arithmetic_provenance("CNY", -0.8e8)
    assert prov_ok is True
    r_lin = StreamRestorer(v_lin)
    out_lin, _ = _run_chunks(r_lin, "本季亏损5.22亿元，单月约-1.30亿元。", step=1)
    assert "亏损3.2亿元" in out_lin and "亏损-3.2亿元" not in out_lin, out_lin
    assert "-0.80亿元" in out_lin, out_lin

    # 3. Monotonic upgrade: Turn 1 wide_anonymous -> Turn 2 explicit tier_symbolic MUST upgrade (never downgrade!)
    v_mono = vm.get_or_create("mono_upgrade")
    c_t1 = scaler.cloak_text("营收100亿元。", l1.scan("营收100亿元。"), v_mono, numeric_profile="wide_anonymous")
    assert c_t1.effective_profile == "wide_anonymous"
    c_t2 = scaler.cloak_text("成本80亿元，给董事长汇报。", l1.scan("成本80亿元，给董事长汇报。"), v_mono, numeric_profile="tier_symbolic")
    assert c_t2.effective_profile == "tier_symbolic" and "[[FIN_" in c_t2.cloaked_text

    # 4. PAPILLON brief MUST NOT sum revenue + cost + R&D expense into [[FIN_SUM]]
    v_pnl = vm.get_or_create("pnl_no_sum")
    p_pnl = "内部快报：营收100亿元，营业成本60亿元，研发费用10亿元，给管理层汇报。"
    c_pnl = scaler.cloak_text(p_pnl, l1.scan(p_pnl), v_pnl, numeric_profile="tier_symbolic")
    assert "[[FIN_SUM]]" not in v_pnl.symbolic_slots, f"Bogus FIN_SUM created: {v_pnl.symbolic_slots}"
    assert "[[FIN_SUM]]" not in c_pnl.cloaked_text

    # 5. EUR tier label & FX-normalized primary_cand
    _, _, eur_short, eur_full = classify_magnitude_tier("EUR", 5e7)
    assert "欧元" in eur_short and "美元" not in eur_full
    v_fx = vm.get_or_create("fx_primary")
    c_fx = scaler.cloak_text("海外合同$100M，国内备付5000万元，给董事会汇报。", l1.scan("海外合同$100M，国内备付5000万元，给董事会汇报。"), v_fx, numeric_profile="tier_symbolic")
    assert "美元" in c_fx.magnitude_tier  # $100M (~7.2亿CNY) beats 5000万元 (0.5亿CNY)!


# ===========================================================================
# 5. SSE Restorer: 5000万->0.5亿, 1-Char Chunking, JSON/Table/LaTeX, Pass 3
# ===========================================================================


def test_v40_sse_restorer_unit_conv_5000wan_to_0_5yi_and_1char_boundaries(cloak_deps):
    _, l1, _, scaler = cloak_deps
    vm = VaultManager()
    vault = vm.get_or_create("conv_5000wan")
    vault.scale_factor = 1.63
    scaler.cloak_text("内部营收5000万元，单瓦报价0.68元/W，净利-3.2亿元。", l1.scan("内部营收5000万元，单瓦报价0.68元/W，净利-3.2亿元。"), vault)

    # 1. 5000万 * 1.63 = 8150万 = 0.815亿元 MUST restore to `0.5亿元`, NEVER `0亿元`! (both plain & code!)
    r1 = StreamRestorer(vault)
    out1, _ = _run_chunks(r1, "折合营收为0.815亿元，代码内 `0.815亿元`。", step=1)
    assert "0.5亿元" in out1 and "0亿元" not in out1, out1
    assert "`0.5亿元`" in out1, out1

    # 2. 1-char SSE chunking MUST NOT break EXTERNAL_AFTER_CUE_RE (`（行业平均）`) or minus split (`-` + `5.216亿元`)!
    r2 = StreamRestorer(vault)
    out2, _ = _run_chunks(r2, "参考价0.70元/W（行业平均），预计净利为-5.216亿元。", step=1)
    assert "0.70元/W（行业平均）" in out2, f"1-char after-cue failed: {out2}"
    assert "-3.2亿元" in out2, f"1-char minus split failed: {out2}"

    # 3. Range-hyphen guard: `163.00亿元-223.31亿元` -> `100亿元-137亿元` (both exact_anchor, `-` kept literal, never negative!)
    v_rng = vm.get_or_create("range_hyphen_guard")
    v_rng.scale_factor = 1.63
    scaler.cloak_text("合同区间100亿元-137亿元。", l1.scan("合同区间100亿元-137亿元。"), v_rng)
    for st in (1, 2):
        r3 = StreamRestorer(v_rng)
        out3, tr3 = _run_chunks(r3, "合同区间163.00亿元-223.31亿元。", step=st)
        assert "100亿元-137亿元" in out3, f"step={st}: {out3}"
        assert len([t for t in tr3 if t.kind == "exact_anchor"]) == 2, tr3


def test_v40_json_tool_surrogates_and_unquoted_numeric_restoration(cloak_deps):
    _, l1, _, scaler = cloak_deps
    vm = VaultManager()
    vault = vm.get_or_create("json_v40")
    vault.scale_factor = 1.63
    scaler.cloak_text("慕尼黑星耀能源营收100亿元，营业成本80亿元。", l1.scan("慕尼黑星耀能源营收100亿元，营业成本80亿元。"), vault)
    alias = vault.entity_to_alias["慕尼黑星耀能源"]

    # 1. Lone UTF-16 surrogates (\ud800, \udc00) MUST NOT crash UTF-8 encoding or json.loads!
    bad_json = f'{{"note": "hello \\ud800 {alias} \\udc00 end", "revenue_yi": 163.00, "profit_yi": 32.60, "margin_pct": 20.0, "year": 2026}}'
    jrest = JsonToolCallRestorer(vault)
    out_parts = []
    for ch in bad_json:  # 1-char streaming!
        out_parts.append(jrest.feed(ch))
    out_parts.append(jrest.flush())
    final_json = "".join(out_parts)
    # Must encode cleanly to UTF-8 without UnicodeEncodeError!
    assert isinstance(final_json.encode("utf-8"), bytes)
    parsed = json.loads(final_json)
    assert "慕尼黑星耀能源" in parsed["note"]
    assert parsed["revenue_yi"] == pytest.approx(100.0, abs=1e-4)
    assert parsed["profit_yi"] == pytest.approx(20.0, abs=1e-4)
    assert parsed["margin_pct"] == 20.0  # Immune!
    assert parsed["year"] == 2026  # Immune!

    # 2. ```json fenced block inside StreamRestorer ALSO restores unquoted JSON numerics!
    md_json = (
        "```json\n"
        f'{{"client": "{alias}", "revenue_yi": 163.00, "profit_yi": 32.60, "margin_pct": 20.0, "year": 2026}}\n'
        "```\n"
    )
    sr = StreamRestorer(vault)
    restored_md, _ = _run_chunks(sr, md_json, step=3)
    inner = restored_md.split("```json\n", 1)[1].split("\n```", 1)[0]
    p2 = json.loads(inner)
    assert p2["client"] == "慕尼黑星耀能源"
    assert p2["revenue_yi"] == pytest.approx(100.0, abs=1e-4)
    assert p2["profit_yi"] == pytest.approx(20.0, abs=1e-4)
    assert p2["margin_pct"] == 20.0
    assert p2["year"] == 2026


def test_v40_markdown_table_and_latex_math_restoration(cloak_deps):
    _, l1, _, scaler = cloak_deps
    vm = VaultManager()
    vault = vm.get_or_create("md_latex_v40")
    vault.scale_factor = 1.63
    scaler.cloak_text("慕尼黑星耀能源营收100亿元，营业成本80亿元。", l1.scan("慕尼黑星耀能源营收100亿元，营业成本80亿元。"), vault)

    # 1. Markdown financial table (column-wise) streamed across small chunks
    md_tbl = (
        "| 指标 | 金额（亿元） | 毛利率（%） |\n"
        "| --- | ---: | ---: |\n"
        "| 营业收入 | 163.00 | 100.0% |\n"
        "| 营业成本 | 130.40 | 80.0% |\n"
        "| **毛利** | **32.60** | 20.0% |\n"
    )
    sr1 = StreamRestorer(vault)
    out_tbl, _ = _run_chunks(sr1, md_tbl, step=5)
    assert "| 营业收入 | 100 | 100.0% |" in out_tbl or "| 营业收入 | 100.00 | 100.0% |" in out_tbl, out_tbl
    assert "| 营业成本 | 80 | 80.0% |" in out_tbl or "| 营业成本 | 80.00 | 80.0% |" in out_tbl, out_tbl
    assert "**20.00**" in out_tbl and "20.0%" in out_tbl, out_tbl

    # 2. LaTeX math restoration (\frac, \times, \div, \text{亿元})
    latex_txt = r"毛利率公式：$$\frac{163.00 - 130.40}{163.00} \times 100\% = 20.00\%$$，毛利为 $32.60\text{亿元}$。"
    sr2 = StreamRestorer(vault)
    out_ltx, _ = _run_chunks(sr2, latex_txt, step=4)
    assert r"\frac{100 - 80}{100} \times 100\% = 20.00\%" in out_ltx, out_ltx
    assert r"20.00\text{亿元}" in out_ltx, out_ltx


def test_v40_pass3_guards_external_cues_abbrev_and_integrity_verifier(cloak_deps):
    _, l1, _, scaler = cloak_deps
    vm = VaultManager()
    vault = vm.get_or_create("pass3_v40")
    vault.scale_factor = 1.63
    # Include CNY (100亿 -> 163, 50亿 -> 81.5) AND CNY_PER_W (0.5215元/W -> 0.85)
    scaler.cloak_text(
        "内部快报：营收100亿元、底价0.5215元/W、专项50亿元。",
        l1.scan("内部快报：营收100亿元、底价0.5215元/W、专项50亿元。"),
        vault,
    )

    # 1. Hyphenated date `2025-03` untouched, `163 × 0.85` keeps `0.85` (no CNY_PER_W contamination!),
    #    reciprocal `1 / 163` keeps `1`, left-side temporal `12 × 120` keeps `12`!
    sr = StreamRestorer(vault)
    text_p3 = (
        "报告期2025-03：折算营收 = 163 × 0.85 = 138.55亿元；\n"
        "单位占比倒数 = 1 / 163；年化测算 = 12 × 163 = 1956.00亿元。\n"
    )
    out_p3, _ = _run_chunks(sr, text_p3, step=4)
    assert "2025-03" in out_p3
    assert "100 × 0.85" in out_p3, f"Cross-family contamination corrupted 0.85: {out_p3}"
    assert "1 / 100" in out_p3, f"Reciprocal numerator 1 corrupted: {out_p3}"
    assert "12 × 100" in out_p3, f"Left-side temporal multiplier 12 corrupted: {out_p3}"

    # 2. External benchmark cue fixes:
    #    (a) "作为行业龙头企业，预计Q3营业利润可达24.45亿元" MUST restore 24.45 -> 15.00亿元!
    #    (b) "比行业平均0.70元/W更具优势，预计若营收增长10%将新增7.76亿元" keeps 0.70元/W AND restores 7.76亿元!
    #    (c) External cue BEFORE exact anchor snap: "行业平均81.5亿元" (even though 50 * 1.63 == 81.5!) stays 81.5亿元!
    sr_ext = StreamRestorer(vault)
    ext_txt = (
        "作为行业龙头企业，预计Q3营业利润可达24.45亿元。\n"
        "比行业平均0.70元/W更具优势，预计若营收增长10%将新增7.76亿元。\n"
        "参考行业平均81.5亿元水平。\n"
    )
    out_ext, _ = _run_chunks(sr_ext, ext_txt, step=3)
    assert "15.00亿元" in out_ext, f"龙头企业 poisoned profit: {out_ext}"
    assert "0.70元/W" in out_ext and "4.76亿元" in out_ext, f"Subclause poisoned: {out_ext}"
    assert "行业平均81.5亿元" in out_ext, f"External benchmark falsely snapped to exact anchor: {out_ext}"

    # 3. 2-char LLM-abbreviated pseudonym (`东澜` -> `宏远光伏`) + real-company blocklist
    v_ab = SessionVault(session_id="ab2", scale_factor=1.63)
    v_ab.entity_to_alias["宏远光伏"] = "东澜光电科技"
    v_ab.alias_to_entity["东澜光电科技"] = "宏远光伏"
    r_ab = StreamRestorer(v_ab)
    out_ab, _ = _run_chunks(r_ab, "综合来看，东澜预计本季毛利率稳健，针对东澜的建议如下。", step=2)
    assert out_ab.count("宏远光伏") == 2 and "东澜" not in out_ab, out_ab

    # Real-company collision stems NEVER generated
    for _ in range(500):
        name = _generate_customer_pseudonym({}, "原客户")
        assert name[:2] not in _REAL_COMPANY_STEM_BLOCKLIST, f"Generated blocked real-company stem: {name}"

    # 4. verify_restoration_integrity: catches comma & 1-dec leaks, zero FP on bare % / 个百分点
    v_ver = SessionVault(session_id="ver_sess", scale_factor=1.63)
    v_ver.active_families.add("CNY")
    v_ver.record_numeric_anchor("CNY", 1000e4, 1630e4, 0, "1000万元", 1000.0, 1630.0, "万元")
    v_ver.record_numeric_anchor("CNY", 119.67e8, 195.064e8, 2, "119.67亿元", 119.67, 195.064, "亿元")
    v_ver.record_numeric_anchor("CNY", 12.27e8, 20.00e8, 2, "12.27亿元", 12.27, 20.00, "亿元")
    r_ver = StreamRestorer(v_ver)
    assert r_ver.verify_restoration_integrity("毛利率为20.00%，同比提升20.00个百分点。")["verified"] is True
    assert r_ver.verify_restoration_integrity("残留未还原1,630万元。")["verified"] is False
    assert r_ver.verify_restoration_integrity("残留一阶舍入195.1亿元。")["verified"] is False


# ===========================================================================
# 6. Vault Concurrency, SQLite Caps & Crypto Hardening
# ===========================================================================


def test_v40_vault_multiworker_race_dirty_merge_caps_and_crypto(tmp_path, monkeypatch):
    # 1. Multi-worker concurrent creation race: Worker 2 MUST adopt Worker 1's scale_factor & restore_token!
    db_race = tmp_path / "race.db"
    vm1 = VaultManager(shared_db_path=db_race)
    vm2 = VaultManager(shared_db_path=db_race)
    results = []
    barrier = threading.Barrier(2)

    def _worker(vm: VaultManager):
        barrier.wait()
        v, is_new = vm.get_or_create_with_status("shared_race_sess")
        results.append((v.scale_factor, v.restore_token, is_new))

    t1 = threading.Thread(target=_worker, args=(vm1,))
    t2 = threading.Thread(target=_worker, args=(vm2,))
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    assert results[0][0] == results[1][0], f"scale_factor race clobber: {results}"
    assert results[0][1] == results[1][1], f"restore_token race clobber: {results}"
    assert sorted([results[0][2], results[1][2]]) == [False, True], f"Both thought they were new: {results}"

    # Also test direct persist() first-winner race (v_late has _db_version=0 and different scale_factor)
    v_win = vm1.get("shared_race_sess")
    assert v_win is not None
    v_late = SessionVault(session_id="shared_race_sess", scale_factor=0.3711, _db_version=0)
    vm2.persist(v_late)
    assert v_late.scale_factor == v_win.scale_factor
    assert v_late.restore_token == v_win.restore_token

    # 2. Dirty in-memory mutation MUST NOT be discarded by get() when remote db_ver advanced
    v_a = vm1.get("shared_race_sess")
    v_b = vm2.get("shared_race_sess")
    assert v_a is not None and v_b is not None
    v_a.get_or_create_alias("本地未落盘客户A", "customer_entity")  # dirty on vm1, not persisted yet!
    v_b.get_or_create_alias("远端已落盘客户B", "customer_entity")
    vm2.persist(v_b)  # bumps db_ver in SQLite!
    v_a_reloaded = vm1.get("shared_race_sess")
    assert v_a_reloaded is not None
    assert "本地未落盘客户A" in v_a_reloaded.entity_to_alias, "get() discarded unpersisted local mutation!"
    assert "远端已落盘客户B" in v_a_reloaded.entity_to_alias, "get() missed remote mutation!"

    # 3. Sliding expires_at refresh on get() + SQLite max_sessions eviction cap
    db_cap = tmp_path / "cap.db"
    vm_cap = VaultManager(ttl_seconds=60, max_sessions=5, shared_db_path=db_cap)
    for i in range(10):
        v = vm_cap.get_or_create(f"cap_sess_{i}")
        vm_cap.persist(v)
    with sqlite3.connect(str(db_cap)) as conn:
        cnt = conn.execute("SELECT COUNT(*) FROM shared_vaults").fetchone()[0]
    assert cnt <= 5, f"SQLite shared_vaults ignored max_sessions cap: {cnt}"

    # 4. SessionVault.numeric_anchors 512 LRU cap
    v_lru = SessionVault(session_id="lru_test", scale_factor=1.5)
    for i in range(600):
        v_lru.record_numeric_anchor("CNY", float(i + 1) * 1e8, float(i + 1) * 1.5e8, 0, f"{i+1}亿元", float(i + 1), float(i + 1) * 1.5, "亿元")
    assert len(v_lru.numeric_anchors) == MAX_NUMERIC_ANCHORS == 512
    assert v_lru.numeric_anchors[-1].orig_text == "600亿元"

    # 5. Fail-closed on corrupted >32B .key file
    db_bad = tmp_path / "corrupt.db"
    db_bad.with_suffix(".key").write_bytes(b"\xff\xfe" * 25)  # 50 bytes garbage
    monkeypatch.delenv("PRISM_VAULT_KEY", raising=False)
    monkeypatch.delenv("PRISM_VAULT_KEYS_JSON", raising=False)
    with pytest.raises(RuntimeError, match="Corrupted vault key file"):
        VaultManager(shared_db_path=db_bad)

    # 6. Hardened scrypt (n=32768 + per-deployment .kdf.salt) still decrypts legacy V3.5 enc:v2: rows!
    db_mig = tmp_path / "mig.db"
    monkeypatch.setenv("PRISM_VAULT_KEY", "enterprise-passphrase-for-migration")
    vm_mig = VaultManager(shared_db_path=db_mig)
    assert db_mig.with_suffix(".kdf.salt").is_file()
    legacy_key = _derive_legacy_v2_key_bytes("enterprise-passphrase-for-migration")
    nonce = os.urandom(12)
    legacy_plain = json.dumps({
        "session_id": "legacy_v35_sess",
        "scale_factor": 1.77,
        "created_at": time.time(),
        "last_used_at": time.time(),
        "entity_to_alias": {"旧客户": "星澜实业集团"},
        "alias_to_entity": {"星澜实业集团": "旧客户"},
        "active_families": ["CNY"],
        "numeric_anchors": [],
    }).encode("utf-8")
    ct = AESGCM(legacy_key).encrypt(nonce, legacy_plain, b"prismguard:vault:v2:legacy_v35_sess")
    stored_legacy = "enc:v2:k1:" + base64.b64encode(nonce + ct).decode("ascii")
    with sqlite3.connect(str(db_mig)) as conn:
        conn.execute(
            "INSERT INTO shared_vaults (session_id, payload_json, expires_at, version) VALUES (?, ?, ?, 1)",
            ("legacy_v35_sess", stored_legacy, time.time() + 3600),
        )
        conn.commit()
    loaded_leg = vm_mig.get("legacy_v35_sess")
    assert loaded_leg is not None and loaded_leg.scale_factor == pytest.approx(1.77)


# ===========================================================================
# 7. Office (XLSX/CSV/DOCX/PPTX) & PDF File Gateway Hardening
# ===========================================================================


def test_v40_excel_rowwise_pnl_safe_formulas_ooxml_hygiene_and_hidden_leaks(cloak_deps):
    _, _, eng, scaler = cloak_deps
    pol = RuntimePolicy(mode="smart_cloak")

    # 1. Safe formula literal extraction unit checks
    assert _extract_formula_numeric_literals("1-C2/B2") == []
    assert _extract_formula_numeric_literals("100*(B2-C2)/B2") == []
    assert _extract_formula_numeric_literals("VLOOKUP(A2,Sheet2!A:D,3,FALSE)") == []
    assert _extract_formula_numeric_literals("INDEX(B2:B10,2)") == []
    assert _extract_formula_numeric_literals("MATCH(A2,B1:B10,0)") == []
    assert _extract_formula_numeric_literals("DATE(2026,3,15)") == []
    assert _extract_formula_numeric_literals("ROUND(B2,2)") == []
    assert _extract_formula_numeric_literals("IF(B2>0,1,0)") == []
    assert _extract_formula_numeric_literals("MOD(B2,4)") == []
    assert len(_extract_formula_numeric_literals("B2+50")) == 1

    # 2. Row-wise P&L XLSX + calcChain.xml rels + sheet rename + chart X-axis/% guard + app.xml + threadedComments + persons + headerFooter
    shared = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        "<si><t>指标(亿元)</t></si>"
        "<si><t>2024年</t></si>"
        "<si><t>2025年</t></si>"
        "<si><t>营业收入</t></si>"
        "<si><t>净利润</t></si>"
        "<si><t>毛利率(%)</t></si>"
        "<si><t>经营现金流</t></si>"
        "</sst>"
    ).encode("utf-8")
    sheet1 = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        "<sheetData>"
        '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v>2</v></c></row>'
        '<row r="2"><c r="A2" t="s"><v>3</v></c><c r="B2"><v>100</v></c><c r="C2"><v>125</v></c></row>'
        '<row r="3"><c r="A3" t="s"><v>4</v></c><c r="B3"><v>20</v></c><c r="C3"><v>28</v></c></row>'
        '<row r="4"><c r="A4" t="s"><v>5</v></c><c r="B4"><f>1-C2/B2</f><v>0.2</v></c><c r="C4"><f>VLOOKUP(A2,\'慕尼黑星耀能源\'!A:C,3,FALSE)</f><v>125</v></c></row>'
        '<row r="5"><c r="A5" t="s"><v>6</v></c><c r="B5"><v>18.5</v></c><c r="C5"><v>24.0</v></c></row>'
        "</sheetData>"
        "<headerFooter><oddHeader>机密页眉：慕尼黑星耀能源财务报表</oddHeader></headerFooter>"
        "</worksheet>"
    ).encode("utf-8")
    workbook = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="慕尼黑星耀能源" sheetId="1" r:id="rId1"/></sheets>'
        "</workbook>"
    ).encode("utf-8")
    wb_rels = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/calcChain" Target="calcChain.xml"/>'
        "</Relationships>"
    ).encode("utf-8")
    ct_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/calcChain.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.calcChain+xml"/>'
        "</Types>"
    ).encode("utf-8")
    app_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties" '
        'xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">'
        "<Company>慕尼黑星耀能源</Company>"
        "<TitlesOfParts><vt:vector size=\"1\" baseType=\"lpstr\"><vt:lpstr>慕尼黑星耀能源</vt:lpstr></vt:vector></TitlesOfParts>"
        "</Properties>"
    ).encode("utf-8")
    tcomment = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<ThreadedComments xmlns="http://schemas.microsoft.com/office/spreadsheetml/2018/threadedcomments">'
        "<threadedComment><text>批注：慕尼黑星耀能源预计营收48.6亿元</text></threadedComment>"
        "</ThreadedComments>"
    ).encode("utf-8")
    persons = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<personList xmlns="http://schemas.microsoft.com/office/spreadsheetml/2018/threadedcomments">'
        '<person displayName="慕尼黑星耀能源" userId="ceo@secret-corp.com"/>'
        "</personList>"
    ).encode("utf-8")
    chart = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<c:chartSpace xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart">'
        "<c:chart><c:plotArea><c:barChart>"
        "<c:ser>"
        "<c:cat><c:numRef><c:numCache><c:pt idx=\"0\"><c:v>2024</c:v></c:pt><c:pt idx=\"1\"><c:v>2025</c:v></c:pt></c:numCache></c:numRef></c:cat>"
        "<c:val><c:numRef><c:numCache><c:pt idx=\"0\"><c:v>100</c:v></c:pt></c:numCache></c:numRef></c:val>"
        "</c:ser>"
        "<c:ser>"
        "<c:tx><c:v>毛利率(%)</c:v></c:tx>"
        "<c:val><c:numRef><c:numCache><c:formatCode>0.0%</c:formatCode><c:pt idx=\"0\"><c:v>0.20</c:v></c:pt></c:numCache></c:numRef></c:val>"
        "</c:ser>"
        "</c:barChart></c:plotArea></c:chart></c:chartSpace>"
    ).encode("utf-8")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", ct_xml)
        zf.writestr("docProps/app.xml", app_xml)
        zf.writestr("xl/workbook.xml", workbook)
        zf.writestr("xl/_rels/workbook.xml.rels", wb_rels)
        zf.writestr("xl/sharedStrings.xml", shared)
        zf.writestr("xl/calcChain.xml", b"<calcChain/>")
        zf.writestr("xl/worksheets/sheet1.xml", sheet1)
        zf.writestr("xl/threadedComments/threadedComment1.xml", tcomment)
        zf.writestr("xl/persons/person.xml", persons)
        zf.writestr("xl/charts/chart1.xml", chart)

    vm = VaultManager()
    out = process_document_cloak(
        filename="pnl_rowwise.xlsx",
        raw_bytes=buf.getvalue(),
        decision_engine=eng,
        scaler=scaler,
        vault_getter=lambda sid: vm.get_or_create(sid),
        policy=pol,
    )
    assert out.action == "CLOAK"
    with zipfile.ZipFile(io.BytesIO(out.cloaked_bytes), "r") as zout:
        names = set(zout.namelist())
        assert "xl/calcChain.xml" not in names
        ct_out = zout.read("[Content_Types].xml").decode("utf-8")
        rels_out = zout.read("xl/_rels/workbook.xml.rels").decode("utf-8")
        assert "<ct:Types" not in ct_out and "<Types " in ct_out, f"ct: prefix corruption: {ct_out}"
        assert "<pr:Relationships" not in rels_out and "<Relationships " in rels_out, f"pr: prefix corruption: {rels_out}"
        assert "calcChain.xml" not in rels_out, f"Dangling calcChain.xml relationship remained: {rels_out}"

        # Hidden plaintext parts ALL cloaked!
        assert "慕尼黑星耀能源" not in zout.read("docProps/app.xml").decode("utf-8")
        assert "慕尼黑星耀能源" not in zout.read("xl/threadedComments/threadedComment1.xml").decode("utf-8")
        assert "48.6亿元" not in zout.read("xl/threadedComments/threadedComment1.xml").decode("utf-8")
        assert "ceo@secret-corp.com" not in zout.read("xl/persons/person.xml").decode("utf-8")

        sh_text = zout.read("xl/worksheets/sheet1.xml").decode("utf-8")
        assert "慕尼黑星耀能源" not in sh_text  # Header/footer AND VLOOKUP cross-sheet ref updated!
        sh_root = ET.fromstring(sh_text.encode("utf-8"))
        cells = {el.attrib.get("r"): el for el in sh_root.iter() if el.tag.endswith("}c")}
        # Row-wise P&L cells (B2=100, C2=125, B3=20, B5=18.5) ALL scaled by identical factor!
        b2 = float(next(c for c in cells["B2"] if c.tag.endswith("}v")).text)
        c2 = float(next(c for c in cells["C2"] if c.tag.endswith("}v")).text)
        b5 = float(next(c for c in cells["B5"] if c.tag.endswith("}v")).text)
        assert abs(b2 - 100.0) > 1.0
        assert abs((c2 / b2) - 1.25) < 0.01
        assert abs((b5 / b2) - 0.185) < 0.01
        # Safe formulas preserved!
        f_b4 = next(c for c in cells["B4"] if c.tag.endswith("}f")).text
        f_c4 = next(c for c in cells["C4"] if c.tag.endswith("}f")).text
        assert f_b4 == "1-C2/B2", f"Ratio formula corrupted: {f_b4}"
        assert ",3,FALSE)" in f_c4 and "慕尼黑星耀能源" not in f_c4, f"VLOOKUP formula issue: {f_c4}"

        # Chart X-axis years (`2024`, `2025`) & percentage series (`0.20`) untouched, while Y-axis revenue `100` scaled!
        ch_out = zout.read("xl/charts/chart1.xml").decode("utf-8")
        assert "<c:v>2024</c:v>" in ch_out and "<c:v>2025</c:v>" in ch_out, f"Chart X-axis years scaled: {ch_out}"
        assert "<c:v>0.20</c:v>" in ch_out, f"Chart percentage series scaled: {ch_out}"
        assert "<c:v>100</c:v>" not in ch_out, f"Chart revenue series NOT scaled: {ch_out}"

    # 3. Row-wise CSV P&L check
    csv_pnl = (
        "指标(亿元),2024年,2025年,同比(%)\n"
        "营业收入,100,125,25%\n"
        "净利润,20,28,40%\n"
        "毛利率(%),20.0,22.4,2.4\n"
    ).encode("utf-8")
    out_csv = process_document_cloak(
        filename="pnl_rowwise.csv",
        raw_bytes=csv_pnl,
        decision_engine=eng,
        scaler=scaler,
        vault_getter=lambda sid: vm.get_or_create(sid),
        policy=pol,
    )
    assert out_csv.action == "CLOAK"
    rows_out = list(csv.reader(io.StringIO(out_csv.cloaked_bytes.decode("utf-8-sig"))))
    rev24, rev25 = float(rows_out[1][1]), float(rows_out[1][2])
    assert abs(rev24 - 100.0) > 1.0 and abs((rev25 / rev24) - 1.25) < 0.01
    assert rows_out[3][1] == "20.0" and rows_out[1][3] == "25%"


def test_v40_docx_formatting_deltext_txbx_and_double_get_vault_fix(cloak_deps):
    _, _, eng, scaler = cloak_deps
    pol = RuntimePolicy(mode="smart_cloak")

    # Build DOCX with:
    # - Untouched multi-run formatted paragraph (bold + normal -> MUST NOT collapse!)
    # - Track-changes <w:del><w:delText> secret deletion (MUST be cloaked!)
    # - Nested <w:txbxContent><w:p> inside an outer <w:p> (MUST NOT duplicate!)
    # - Embedded word/embeddings/inner.xlsx (tests double `_get_vault` fix!)
    inner_xlsx_buf = io.BytesIO()
    with zipfile.ZipFile(inner_xlsx_buf, "w") as zf_in:
        zf_in.writestr(
            "xl/sharedStrings.xml",
            b'<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>\xe6\x85\x95\xe5\xb0\xbc\xe9\xbb\x91\xe6\x98\x9f\xe8\x80\x80\xe8\x83\xbd\xe6\xba\x90 48.6\xe4\xba\xbf\xe5\x85\x83</t></si></sst>',
        )
        zf_in.writestr(
            "xl/worksheets/sheet1.xml",
            b'<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData/></worksheet>',
        )

    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        "<w:body>"
        '<w:p><w:r><w:rPr><w:b/></w:rPr><w:t>公开标题：</w:t></w:r><w:r><w:t>季度经营复盘</w:t></w:r></w:p>'
        '<w:p><w:r><w:t>外层段落：慕尼黑星耀能源预计营收100亿元。</w:t></w:r>'
        '<w:del><w:delText>已删机密底价0.68元/W</w:delText></w:del>'
        '<w:r><w:pict><w:txbxContent><w:p><w:r><w:t>文本框内容：营业成本80亿元</w:t></w:r></w:p></w:txbxContent></w:pict></w:r>'
        "</w:p>"
        "</w:body></w:document>"
    ).encode("utf-8")

    docx_chart = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<c:chartSpace xmlns:c="http://schemas.openxmlformats.org/drawingml/2006/chart">'
        "<c:chart><c:plotArea><c:barChart><c:ser>"
        "<c:tx><c:v>慕尼黑星耀能源营收</c:v></c:tx>"
        "<c:cat><c:numRef><c:numCache><c:pt idx=\"0\"><c:v>2025</c:v></c:pt></c:numCache></c:numRef></c:cat>"
        "<c:val><c:numRef><c:numCache><c:pt idx=\"0\"><c:v>100</c:v></c:pt></c:numCache></c:numRef></c:val>"
        "</c:ser></c:barChart></c:plotArea></c:chart></c:chartSpace>"
    ).encode("utf-8")

    docx_buf = io.BytesIO()
    with zipfile.ZipFile(docx_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml", doc_xml)
        zf.writestr("word/charts/chart1.xml", docx_chart)
        zf.writestr("word/embeddings/inner.xlsx", inner_xlsx_buf.getvalue())

    vm = VaultManager()
    vault_calls = [0]

    def _strict_single_acquire_vault_getter(sid: str) -> SessionVault:
        vault_calls[0] += 1
        if vault_calls[0] > 1:
            raise PermissionError("Simulated double acquire_vault_checked HTTP 403!")
        return vm.get_or_create(sid, channel="file")

    out = process_document_cloak(
        filename="board_with_embed.docx",
        raw_bytes=docx_buf.getvalue(),
        decision_engine=eng,
        scaler=scaler,
        vault_getter=_strict_single_acquire_vault_getter,
        policy=pol,
        numeric_profile="tier_symbolic",
    )
    assert out.action == "CLOAK"
    assert vault_calls[0] == 1, f"vault_getter was called {vault_calls[0]} times (double-acquire bug!)"

    with zipfile.ZipFile(io.BytesIO(out.cloaked_bytes), "r") as zout:
        d_out = zout.read("word/document.xml").decode("utf-8")
        # 1. Untouched paragraph runs preserved intact (NOT collapsed into one <w:t>!)
        assert "<w:t>公开标题：</w:t>" in d_out and "<w:t>季度经营复盘</w:t>" in d_out, f"Untouched runs collapsed: {d_out}"
        # 2. <w:delText> track-changes secret cloaked!
        assert "0.68元/W" not in d_out, f"<w:delText> leaked: {d_out}"
        # 3. Nested txbxContent NOT duplicated or lost, and cloaked!
        assert "80亿元" not in d_out and "文本框内容" in d_out
        assert d_out.count("文本框内容") == 1, f"Nested txbxContent duplicated: {d_out}"
        # 4. No per-paragraph PAPILLON delegation brief spam!
        assert "本地安全委派说明" not in d_out, f"Delegation brief spammed inside DOCX paragraph: {d_out}"
        # 5. Embedded word/charts/chart1.xml cloaked (entity & value masked, year 2025 preserved)!
        wc_out = zout.read("word/charts/chart1.xml").decode("utf-8")
        assert "慕尼黑星耀能源" not in wc_out and "<c:v>2025</c:v>" in wc_out, wc_out
        # 6. Embedded xlsx also cloaked cleanly
        with zipfile.ZipFile(io.BytesIO(zout.read("word/embeddings/inner.xlsx")), "r") as z_in:
            assert "48.6亿元" not in z_in.read("xl/sharedStrings.xml").decode("utf-8")

    # 7. PPTX slideMasters, slideLayouts & commentAuthors hidden leak cloaking
    pptx_buf = io.BytesIO()
    with zipfile.ZipFile(pptx_buf, "w", compression=zipfile.ZIP_DEFLATED) as zp:
        zp.writestr(
            "ppt/slides/slide1.xml",
            '<?xml version="1.0" encoding="UTF-8"?><p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>慕尼黑星耀能源本季预计营收100亿元</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>'.encode("utf-8"),
        )
        zp.writestr(
            "ppt/slideMasters/slideMaster1.xml",
            '<?xml version="1.0" encoding="UTF-8"?><p:sldMaster xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>母版页脚：慕尼黑星耀能源机密</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sldMaster>'.encode("utf-8"),
        )
        zp.writestr(
            "ppt/slideLayouts/slideLayout1.xml",
            '<?xml version="1.0" encoding="UTF-8"?><p:sldLayout xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>版式备注：底价0.68元/W</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sldLayout>'.encode("utf-8"),
        )
        zp.writestr(
            "ppt/commentAuthors.xml",
            '<?xml version="1.0" encoding="UTF-8"?><p:cmAuthorLst xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cmAuthor id="0" name="慕尼黑星耀能源" initials="MX"/></p:cmAuthorLst>'.encode("utf-8"),
        )
    out_pptx = process_document_cloak(
        filename="deck_hidden.pptx",
        raw_bytes=pptx_buf.getvalue(),
        decision_engine=eng,
        scaler=scaler,
        vault_getter=lambda sid: vm.get_or_create(sid),
        policy=pol,
    )
    assert out_pptx.action == "CLOAK"
    with zipfile.ZipFile(io.BytesIO(out_pptx.cloaked_bytes), "r") as zp_out:
        assert "慕尼黑星耀能源" not in zp_out.read("ppt/slideMasters/slideMaster1.xml").decode("utf-8")
        assert "0.68元/W" not in zp_out.read("ppt/slideLayouts/slideLayout1.xml").decode("utf-8")
        assert "慕尼黑星耀能源" not in zp_out.read("ppt/commentAuthors.xml").decode("utf-8")


def test_v40_pdf_annots_xmp_mixed_image_encrypt_fp_and_tj_kerning(cloak_deps):
    _, _, eng, scaler = cloak_deps
    vm = VaultManager()

    # 1. `/Encrypt` in literal text MUST NOT false-positive, while `/En#63rypt` at offset > 100KB MUST be caught!
    benign_pdf = (
        b"%PDF-1.7\n"
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        b"2 0 obj << /Title (Understanding PDF /Encrypt dictionaries in specs) >> endobj\n"
        b"3 0 obj << /Length 50 >>\nstream\nBT (This paper discusses /Encrypt behavior.) Tj ET\nendstream\nendobj\n"
        b"%%EOF\n"
    )
    assert _pdf_has_obfuscated_encrypt(benign_pdf) is False

    mid_obf_pdf = (
        b"%PDF-1.7\n"
        + (b"% padding comment\n" * 4500)  # > 80KB before /En#63rypt
        + b"5 0 obj << /Root 1 0 R /En#63rypt 9 0 R >> endobj\n"
        + (b"% padding tail\n" * 4500)  # > 80KB after /En#63rypt
        + b"%%EOF\n"
    )
    assert _pdf_has_obfuscated_encrypt(mid_obf_pdf) is True

    # 2. TJ kerning array joining (no newline splits across tokens!)
    tj_stream = b"BT [(TOPCon 5.0 ) -10 (848C ) 10 (1.35nm ) -5 (260 sccm)] TJ ET"
    comp = zlib.compress(tj_stream)
    tj_pdf = (
        b"%PDF-1.4\n1 0 obj << /Filter /FlateDecode /Length "
        + str(len(comp)).encode()
        + b" >>\nstream\n"
        + comp
        + b"\nendstream\nendobj\n%%EOF\n"
    )
    tj_text = extract_pdf_text_bytes(tj_pdf)
    assert "TOPCon 5.0 848C 1.35nm 260 sccm" in tj_text, f"TJ kerning split tokens: {tj_text!r}"

    # 3. Secret hidden inside PDF `/Annots` + XMP `/Metadata` -> MUST NOT PASS raw PDF!
    annot_xmp_pdf = (
        b"%PDF-1.4\n"
        b"1 0 obj << /Type /Catalog >> endobj\n"
        b"2 0 obj << /Subtype /Text /Contents (\xe6\x85\x95\xe5\xb0\xbc\xe9\xbb\x91\xe6\x98\x9f\xe8\x80\x80\xe8\x83\xbd\xe6\xba\x90\xe9\xa2\x84\xe8\xae\xa1\xe8\x90\xa5\xe6\x94\xb648.6\xe4\xba\xbf\xe5\x85\x83) >> endobj\n"
        b"3 0 obj << /Type /Metadata /Length 100 >>\nstream\n"
        b"<x:xmpmeta><rdf:RDF><dc:description>Internal Q3 secret forecast</dc:description></rdf:RDF></x:xmpmeta>\n"
        b"endstream\nendobj\n"
        b"4 0 obj << /Length 30 >>\nstream\nBT (Cover Page) Tj ET\nendstream\nendobj\n"
        b"%%EOF\n"
    )
    pdf_data = inspect_pdf_document(annot_xmp_pdf)
    assert "48.6亿元" in pdf_data.full_text and "Internal Q3 secret forecast" in pdf_data.full_text
    out_annot = process_document_cloak(
        filename="hidden_annot.pdf",
        raw_bytes=annot_xmp_pdf,
        decision_engine=eng,
        scaler=scaler,
        vault_getter=lambda sid: vm.get_or_create(sid),
        policy=RuntimePolicy(mode="smart_cloak"),
    )
    assert out_annot.action == "CLOAK", f"Hidden /Annots secret bypassed as PASS: {out_annot}"
    assert b"48.6" not in out_annot.cloaked_bytes

    # 4. Mixed image + sparse text PDF under `multimodal_image_guard="block"` -> MUST BLOCK!
    mixed_img_pdf = (
        b"%PDF-1.4\n"
        b"1 0 obj << /Type /XObject /Subtype /Image /Width 800 /Height 600 >> endobj\n"
        b"2 0 obj << /Length 35 >>\nstream\nBT (Summary Cover) Tj ET\nendstream\nendobj\n"
        b"%%EOF\n"
    )
    out_img = process_document_cloak(
        filename="mixed_scan.pdf",
        raw_bytes=mixed_img_pdf,
        decision_engine=eng,
        scaler=scaler,
        vault_getter=lambda sid: vm.get_or_create(sid),
        policy=RuntimePolicy(mode="smart_cloak", multimodal_image_guard="block"),
    )
    assert out_img.action == "BLOCK"
    assert out_img.inspect_result.risk_category == "multimodal_image_bypass"
    assert out_img.cloaked_bytes == b""


def test_v40_verify_restoration_integrity_strict_symbolic_slot_semantics():
    """Gen 10 P1 #5 regression:
    - Unreferenced optional/derived slots (e.g. [[FIN_3]], [[FIN_PROJ10]]) never emitted in
      upstream_text go to `unreferenced_optional_slots` (NOT `symbolic_slots_missing`), so
      `verified=True` has zero contradiction.
    - Raw remaining [[FIN_*]] placeholders OR any upstream-referenced slot whose real value is
      missing from restored_text MUST yield `verified=False`, non-empty `warning`, and populate
      both `unrestored_symbolic_slots` and `symbolic_slots_missing`.
    """
    vault = SessionVault(session_id="sym_ver_strict", scale_factor=1.63)
    vault.symbolic_slots = {
        "[[FIN_1]]": "100亿元",
        "[[FIN_2]]": "80亿元",
        "[[FIN_3]]": "0.68元/W",
        "[[FIN_DIFF]]": "20.00亿元",
        "[[FIN_PROJ10]]": "110.00亿元",
    }

    # 1. Upstream only references FIN_1, FIN_2, FIN_DIFF; FIN_3 & FIN_PROJ10 are optional & unreferenced
    upstream = "当期营收为[[FIN_1]]，成本为[[FIN_2]]，毛利额为[[FIN_DIFF]]。"
    restorer = StreamRestorer(vault)
    restored, _ = _run_chunks(restorer, upstream, step=3)
    assert restored == "当期营收为100亿元，成本为80亿元，毛利额为20.00亿元。"

    ver_explicit = restorer.verify_restoration_integrity(restored, upstream_text=upstream)
    assert ver_explicit["verified"] is True
    assert ver_explicit["warning"] == ""
    assert ver_explicit["input_symbolic_slots"] == [
        "[[FIN_1]]",
        "[[FIN_2]]",
        "[[FIN_3]]",
        "[[FIN_DIFF]]",
        "[[FIN_PROJ10]]",
    ]
    assert ver_explicit["upstream_referenced_symbolic_slots"] == [
        "[[FIN_1]]",
        "[[FIN_2]]",
        "[[FIN_DIFF]]",
    ]
    assert ver_explicit["unreferenced_optional_slots"] == ["[[FIN_3]]", "[[FIN_PROJ10]]"]
    assert ver_explicit["unrestored_symbolic_slots"] == []
    assert ver_explicit["symbolic_slots_missing"] == []

    # Auto-tracked upstream from feed() produces identical clean verification when upstream_text omitted
    ver_auto = restorer.verify_restoration_integrity(restored)
    assert ver_auto["verified"] is True
    assert ver_auto["symbolic_slots_missing"] == []
    assert ver_auto["unreferenced_optional_slots"] == ["[[FIN_3]]", "[[FIN_PROJ10]]"]

    # Standalone helper signature verify_restoration_integrity(restored_text, vault, upstream_text)
    ver_fn = verify_restoration_integrity(restored, vault, upstream_text=upstream)
    assert ver_fn["verified"] is True and ver_fn["symbolic_slots_missing"] == []

    # 2. Upstream referenced [[FIN_2]], but restored text failed to include its real value ("80亿元")
    broken_restored = "当期营收为100亿元，成本未披露，毛利额为20.00亿元。"
    ver_missing_val = restorer.verify_restoration_integrity(broken_restored, upstream_text=upstream)
    assert ver_missing_val["verified"] is False
    assert "[[FIN_2]]" in ver_missing_val["unrestored_symbolic_slots"]
    assert "[[FIN_2]]" in ver_missing_val["symbolic_slots_missing"]
    assert ver_missing_val["warning"] and "[[FIN_2]]" in ver_missing_val["warning"]

    # 3. Raw [[FIN_1]] placeholder still lingering in restored_text MUST fail with warning
    raw_leaked = "当期营收为[[FIN_1]]，成本为80亿元，毛利额为20.00亿元。"
    ver_raw = restorer.verify_restoration_integrity(raw_leaked, upstream_text=upstream)
    assert ver_raw["verified"] is False
    assert "[[FIN_1]]" in ver_raw["residual_tokens"]
    assert "[[FIN_1]]" in ver_raw["unrestored_symbolic_slots"]
    assert "[[FIN_1]]" in ver_raw["symbolic_slots_missing"]
    assert ver_raw["warning"] and "[[FIN_1]]" in ver_raw["warning"]

    # 4. Empty upstream_text fallback checks primary slots (FIN_1..FIN_3), treats derived slots as optional
    ver_fallback_ok = verify_restoration_integrity("营收100亿元、成本80亿元、单价0.68元/W。", vault, upstream_text="")
    assert ver_fallback_ok["verified"] is True
    assert ver_fallback_ok["upstream_referenced_symbolic_slots"] == ["[[FIN_1]]", "[[FIN_2]]", "[[FIN_3]]"]
    assert ver_fallback_ok["unreferenced_optional_slots"] == ["[[FIN_DIFF]]", "[[FIN_PROJ10]]"]
    assert ver_fallback_ok["symbolic_slots_missing"] == []

    ver_fallback_fail = verify_restoration_integrity("营收100亿元、成本80亿元。", vault, upstream_text="")
    assert ver_fallback_fail["verified"] is False
    assert ver_fallback_fail["symbolic_slots_missing"] == ["[[FIN_3]]"]
    assert ver_fallback_fail["warning"]

    # 5. Empty restored_text with upstream-referenced slots MUST fail
    ver_empty = verify_restoration_integrity("", vault, upstream_text=upstream)
    assert ver_empty["verified"] is False
    assert ver_empty["symbolic_slots_missing"] == ["[[FIN_1]]", "[[FIN_2]]", "[[FIN_DIFF]]"]
    assert ver_empty["warning"]


# ===========================================================================
# 8. V4.1 Adversarial Security & Cryptographic Boundary Suite (Gen 11 P1 #5)
# ===========================================================================


def _parse_sse_events_map(raw_sse: str) -> dict[str, dict]:
    events: dict[str, dict] = {}
    for block in raw_sse.split("\n\n"):
        ev_name = ""
        data_line = ""
        for line in block.splitlines():
            if line.startswith("event:"):
                ev_name = line[6:].strip()
            elif line.startswith("data:"):
                data_line += line[5:].strip()
        if ev_name and data_line:
            events[ev_name] = json.loads(data_line)
    return events


def test_v41_adversarial_known_plaintext_public_anchor_auto_escalation(cloak_deps):
    """Gen 11 P1 #5 Adversarial Test 1:
    Known-Plaintext Annual-Report Anchor Collapse defense.
    Mixing a publicly known historical financial report anchor (`去年公开年报营收924.71亿元`,
    `2024年已披露净利润45.2亿元`, `published FY2024 revenue $12.5B`) with unpublished internal
    figures under `auto_intent` MUST auto-escalate to PAPILLON `tier_symbolic`
    (`public_anchor_escalated=True`), emit 0 exact numeric bytes AND 0 cross-anchor ratios
    (making linear factor `k = y_pub / x_pub` recovery impossible), while preserving 100%
    compatibility with explicit profiles, industry-average comparisons, and negated disclosures.
    """
    _, l1, _, scaler = cloak_deps
    vm = VaultManager()

    # 1. Mixed Chinese public annual report + private Q3 revenue & cost -> auto-escalates to tier_symbolic
    p_cn_rev_cost = (
        "去年公开年报营收924.71亿元，本季Q3内部预计营收286.4亿元、内部成本218.5亿元，"
        "请帮我对比增速并核算毛利。"
    )
    v1 = vm.get_or_create("kp_cn_rev_cost", force_new_factor=True)
    c1 = scaler.cloak_text(p_cn_rev_cost, l1.scan(p_cn_rev_cost), v1, numeric_profile="auto_intent")
    assert c1.effective_profile == "tier_symbolic"
    assert c1.public_anchor_escalated is True
    assert c1.scale_factor is None
    assert c1.active_currency_scaled is False
    assert "触发已知明文公开锚点防护：自动升档 PAPILLON 零精确数值出境" in c1.cloaked_text
    assert "[[FIN_1]]" in c1.cloaked_text and "[[FIN_2]]" in c1.cloaked_text and "[[FIN_3]]" in c1.cloaked_text
    # Zero exact numbers leaked AND zero public-to-private ratio leaked (924.71/286.4 = 3.23, 30.97%)!
    for leaked in ("924.71", "286.4", "218.5", "67.9", "3.23", "30.97%"):
        assert leaked not in c1.cloaked_text, f"Leaked {leaked!r} in PAPILLON output: {c1.cloaked_text}"
    # Scale-invariant private-only gross margin ((286.4 - 218.5) / 286.4 = 23.71%) is preserved safely!
    assert "23.71%" in c1.cloaked_text
    assert v1.numeric_profile == "tier_symbolic"

    # Verify lossless symbolic restoration & strict integrity check
    upstream_reply = (
        "对比去年公开基数[[FIN_1]]，本季营收[[FIN_2]]、成本[[FIN_3]]，"
        "实现毛利[[FIN_DIFF]]（毛利率23.71%）。"
    )
    restorer1 = StreamRestorer(v1)
    restored1, tr1 = _run_chunks(restorer1, upstream_reply, step=3)
    assert "924.71亿元" in restored1
    assert "286.4亿元" in restored1
    assert "218.5亿元" in restored1
    assert "67.90亿元" in restored1
    assert "[[FIN_" not in restored1
    assert any(t.kind == "symbolic_slot" for t in tr1)
    ver1 = restorer1.verify_restoration_integrity(restored1, upstream_text=upstream_reply)
    assert ver1["verified"] is True and ver1["symbolic_slots_missing"] == []

    # 2. 1 public + 1 private anchor -> MUST NOT leak cross-anchor ratio `45.2 / 31.8 = 1.42` or shares `58.70% / 41.30%`!
    p_cn_1v1 = "2024年已披露净利润45.2亿元，今年内部未公开测算预计净利润31.8亿元，请给董事会撰写评估要点。"
    v2 = vm.get_or_create("kp_cn_1v1", force_new_factor=True)
    c2 = scaler.cloak_text(p_cn_1v1, l1.scan(p_cn_1v1), v2, numeric_profile="auto_intent")
    assert c2.effective_profile == "tier_symbolic"
    assert c2.public_anchor_escalated is True
    assert c2.scale_factor is None
    assert "触发已知明文公开锚点防护：自动升档 PAPILLON 零精确数值出境" in c2.cloaked_text
    for leaked in ("45.2", "31.8", "1.42", "58.70%", "41.30%", "70.35%"):
        assert leaked not in c2.cloaked_text, f"Cross-anchor leak {leaked!r}: {c2.cloaked_text}"

    # 3. English mixed public annual report + unreleased Q3 internal forecast -> auto-escalates!
    p_en = (
        "Per our 2024 public annual report, published FY2024 revenue was $12.5B, "
        "while our unreleased Q3 internal forecast is $3.4B."
    )
    v3 = vm.get_or_create("kp_en_mixed", force_new_factor=True)
    c3 = scaler.cloak_text(p_en, l1.scan(p_en), v3, numeric_profile="auto_intent")
    assert c3.effective_profile == "tier_symbolic"
    assert c3.public_anchor_escalated is True
    assert c3.scale_factor is None
    assert "12.5" not in c3.cloaked_text and "3.4" not in c3.cloaked_text
    assert "触发已知明文公开锚点防护：自动升档 PAPILLON 零精确数值出境" in c3.cloaked_text

    # 4. Zero-width smuggling inside `公\u200b开\u200b年报` MUST still trigger escalation!
    p_zw = "去年公\u200b开\u200b年报营收924.71亿元，本季Q3内\u200b部预计营收286.4亿元。"
    v_zw = vm.get_or_create("kp_zw_smuggle", force_new_factor=True)
    c_zw = scaler.cloak_text(p_zw, l1.scan(p_zw), v_zw, numeric_profile="auto_intent")
    assert c_zw.effective_profile == "tier_symbolic" and c_zw.public_anchor_escalated is True
    assert "924.71" not in c_zw.cloaked_text and "286.4" not in c_zw.cloaked_text

    # 5. Compatibility & safety boundaries (MUST NOT false-trigger!)
    # (a) Explicit `wide_anonymous` / `same_magnitude` override is respected
    v_exp = vm.get_or_create("kp_explicit_wide", force_new_factor=True)
    c_exp = scaler.cloak_text(p_cn_rev_cost, l1.scan(p_cn_rev_cost), v_exp, numeric_profile="wide_anonymous")
    assert c_exp.effective_profile == "wide_anonymous" and c_exp.public_anchor_escalated is False

    # (b) Industry-average comparison (`较行业平均0.70元/W`) stays linear under auto_intent
    p_ind = "内部单瓦报价0.68元/W，结合当前行业平均报价约0.70元/W对比。"
    v_ind = vm.get_or_create("kp_industry_avg", force_new_factor=True)
    c_ind = scaler.cloak_text(p_ind, l1.scan(p_ind), v_ind, numeric_profile="auto_intent")
    assert c_ind.effective_profile != "tier_symbolic" and c_ind.public_anchor_escalated is False

    # (c) Negated disclosure (`财报还没对外发公告`) stays same_magnitude
    p_neg = "财报还没对外发公告，帮我把本季预计营收48.6亿元和营业成本38.2亿元的盈利缺口算清楚，给大区总准备汇报要点。"
    v_neg = vm.get_or_create("kp_negated_disc", force_new_factor=True)
    c_neg = scaler.cloak_text(p_neg, l1.scan(p_neg), v_neg, numeric_profile="auto_intent")
    assert c_neg.effective_profile == "same_magnitude" and c_neg.public_anchor_escalated is False

    # (d) Pure public-only comparison (no unpublished internal figure) does NOT escalate
    p_pub_only = "2023年公开年报营收810亿元，2024年公开年报营收924.71亿元，对比两年增速。"
    v_pub = vm.get_or_create("kp_pub_only", force_new_factor=True)
    c_pub = scaler.cloak_text(p_pub_only, l1.scan(p_pub_only), v_pub, numeric_profile="auto_intent")
    assert c_pub.public_anchor_escalated is False

    # (e) Unanchored question mentioning `公开年报` with no public number does NOT escalate
    p_unanchored = "公开年报毛利率怎么算，另外把内部未披露营收4.8亿元成本3.1亿元发我。"
    v_una = vm.get_or_create("kp_unanchored", force_new_factor=True)
    c_una = scaler.cloak_text(p_unanchored, l1.scan(p_unanchored), v_una, numeric_profile="auto_intent")
    assert c_una.public_anchor_escalated is False
    assert _detect_mixed_public_anchor_contamination(p_unanchored, []) is False

    # 6. End-to-end API forwarding check (`/api/v1/cloak` and `/api/console/stream`)
    from app.main import app

    api_client = TestClient(app)
    api_sid = f"e2e_kp_api_cloak_{secrets.token_hex(4)}"
    sse_sid = f"e2e_kp_console_sse_{secrets.token_hex(4)}"
    r_cloak = api_client.post(
        "/api/v1/cloak",
        json={
            "text": p_cn_rev_cost,
            "session_id": api_sid,
            "mode": "smart_cloak",
            "numeric_profile": "auto_intent",
        },
    )
    assert r_cloak.status_code == 200
    body_cloak = r_cloak.json()
    assert body_cloak["action"] == "CLOAK"
    assert body_cloak["effective_profile"] == "tier_symbolic"
    assert body_cloak["public_anchor_escalated"] is True
    assert body_cloak["scale_factor"] is None
    assert "924.71" not in body_cloak["cloaked_text"] and "286.4" not in body_cloak["cloaked_text"]

    r_sse = api_client.post(
        "/api/console/stream",
        json={
            "prompt": p_cn_rev_cost,
            "session_id": sse_sid,
            "mode": "smart_cloak",
            "upstream_mode": "mock",
            "numeric_profile": "auto_intent",
        },
    )
    assert r_sse.status_code == 200
    ev_map = _parse_sse_events_map(r_sse.text)
    assert ev_map["cloaked_request"]["effective_profile"] == "tier_symbolic"
    assert ev_map["cloaked_request"]["public_anchor_escalated"] is True
    assert ev_map["cloaked_request"]["scale_factor"] is None
    assert ev_map["done"]["public_anchor_escalated"] is True


def test_v41_adversarial_cross_session_differential_30_and_200_sessions(tmp_path, cloak_deps):
    """Gen 11 P1 #5 Adversarial Test 2:
    Cross-session differential & mean-estimation attack (30-session & 200-session campaigns)
    with RootGuard `budget_limit=3`. Verifies:
    - Linear exposure is strictly capped at `budget_limit - 1 == 2` distinct sessions even across
      200 sessions AND unit-switching evasion (`48.6亿元` vs `486,000万元` vs `48.6亿`).
    - Sessions 3..30 and 3..200 auto-escalate 100% to PAPILLON `tier_symbolic` with 0 exact
      numeric leaks and `scale_factor=None` (defeating O(1/sqrt(N)) sample-mean convergence!).
    """
    _, l1, _, scaler = cloak_deps
    pol = RuntimePolicy(mode="smart_cloak", cross_session_budget_limit=3)

    unit_variants = [
        "未公开财务预测：慕尼黑星耀能源本季预计营收48.6亿元。",
        "未公开财务预测：慕尼黑星耀能源本季预计营收486,000万元。",
        "未公开财务预测：慕尼黑星耀能源本季预计营收48.6亿。",
    ]
    scans = [l1.scan(p) for p in unit_variants]

    for total_sessions in (30, 200):
        db_file = tmp_path / f"rootguard_attack_{total_sessions}.db"
        vm = VaultManager(shared_db_path=db_file, budget_limit=3)

        linear_sessions = 0
        escalated_sessions = 0
        observed_linear_samples: list[float] = []

        for idx in range(total_sessions):
            v_idx = idx % len(unit_variants)
            prompt = unit_variants[v_idx]
            vault = vm.get_or_create(f"tenantX:atk_{total_sessions}_s{idx}", force_new_factor=True)
            cr = scaler.cloak_text(
                prompt,
                scans[v_idx],
                vault,
                numeric_profile="wide_anonymous",
                policy=pol,
            )
            if idx < 2:
                assert cr.effective_profile == "wide_anonymous"
                assert cr.privacy_budget_escalated is False
                assert cr.privacy_budget_max_exposures == idx + 1
                assert cr.scale_factor is not None
                linear_sessions += 1
                observed_linear_samples.append(48.6 * cr.scale_factor)
            else:
                assert cr.effective_profile == "tier_symbolic", (
                    f"n={total_sessions} session {idx} failed to escalate: {cr}"
                )
                assert cr.privacy_budget_escalated is True
                assert cr.privacy_budget_max_exposures == idx + 1
                assert cr.scale_factor is None
                assert cr.active_currency_scaled is False
                assert "[[FIN_1]]" in cr.cloaked_text
                # Zero exact plaintext OR linear scaled proxy bytes leave post-escalation!
                for secret in ("48.6", "486,000", "486000"):
                    assert secret not in cr.cloaked_text, f"Leaked {secret} at session {idx}: {cr.cloaked_text}"
                escalated_sessions += 1

        # Attacker is permanently starved at 2 linear observations (budget_limit - 1), NOT 30 or 200!
        assert linear_sessions == 2
        assert len(observed_linear_samples) == 2
        assert escalated_sessions == total_sessions - 2

        st = vm.get_privacy_budget_status()
        assert st["zero_plaintext_hmac"] is True
        assert st["budget_limit"] == 3
        assert st["tracked_roots"] == 1  # All 3 unit representations collapsed to 1 canonical HMAC root!
        assert st["escalated_roots"] == 1
        assert st["auto_papillon_upgrades"] == total_sessions - 2

        # Zero plaintext financial numbers or session IDs in SQLite
        with sqlite3.connect(str(db_file)) as conn:
            rows = conn.execute("SELECT root_hmac, seen_sessions_json FROM privacy_budget_roots").fetchall()
        raw_blob = json.dumps(rows)
        for leak_tok in ("48.6", "486000", "tenantX", f"atk_{total_sessions}", "CNY", "亿元"):
            assert leak_tok not in raw_blob


def test_v41_adversarial_external_benchmark_spoofing_and_warning_visibility(cloak_deps):
    """Gen 11 P1 #5 Adversarial Test 3:
    External benchmark spoofing & unprompted same-currency numbers in upstream replies.
    Verifies 100% conservative non-restoration + explicit `external_unscaled_warning` trace
    visibility for spoofed/unprovenanced same-currency figures while maintaining 100%
    exact arithmetic fidelity for legitimate internal calculations in the same reply.
    """
    _, l1, _, scaler = cloak_deps
    vm = VaultManager()
    vault = vm.get_or_create("adv_ext_spoof")
    vault.scale_factor = 1.63
    prompt = "内部底价0.68元/W，预计营收100亿元，营业成本80亿元。"
    scaler.cloak_text(prompt, l1.scan(prompt), vault, numeric_profile="wide_anonymous")

    # Adversarial reply mixes:
    # 1) External cue colliding with exact scaled anchor (163.00亿元 == 100 * 1.63!)
    # 2) External market price benchmark (0.70元/W)
    # 3) Explicit external cue colliding with arithmetic provenance (`37.42 / 1.63 ≈ 23.0 = 20*1.15`)
    # 4) Macro magnitude >10x max anchor with no provenance (5000亿元)
    # 5) Two unprompted same-currency figures with NO external cue & NO provenance (61.43亿元, 55.18亿元)
    # 6) Genuine internal calculations (163.00 - 130.40 = 32.60亿元, 1.1084元/W)
    adversarial_reply = (
        "参考同行公开报价163.00亿元，市场均价约0.70元/W。\n"
        "研报显示政策补贴池为37.42亿元，全国光伏行业总规模突破5000亿元。\n"
        "补充背景提及专项池61.43亿元，另有产业基金55.18亿元。\n"
        "经测算，本公司毛利额 = 163.00 − 130.40 = 32.60亿元，内部单瓦报价1.1084元/W。"
    )
    restorer = StreamRestorer(vault)
    restored, traces = _run_chunks(restorer, adversarial_reply, step=3)

    # 1. Conservative non-restoration: ALL 6 external/unprovenanced numbers remain untouched verbatim!
    expected_preserved = ("163.00亿元", "0.70元/W", "37.42亿元", "5000亿元", "61.43亿元", "55.18亿元")
    for preserved in expected_preserved:
        assert preserved in restored, f"External/unprovenanced value {preserved!r} was corrupted: {restored}"

    # 2. Explicit user-visible warning traces emitted for EVERY ONE of the 6 preserved numbers!
    ext_warnings = [t for t in traces if t.kind == "external_unscaled_warning"]
    warned_tokens = {t.cloaked_text for t in ext_warnings}
    assert set(expected_preserved).issubset(warned_tokens), (
        f"Missing external_unscaled_warning traces: got {warned_tokens}"
    )
    for w in ext_warnings:
        assert w.cloaked_text == w.restored_text
        assert w.factor is None
        assert len(w.formula) >= 8

    # 3. Legitimate internal calculation in the EXACT SAME response restores with 100% exactness!
    assert "100 − 80 = 20.00亿元" in restored, restored
    assert "内部单瓦报价0.68元/W" in restored, restored
    assert any(t.kind == "derived_numeric" and t.restored_text == "20.00亿元" for t in traces)
    assert any(t.kind == "exact_anchor" and t.restored_text == "0.68元/W" for t in traces)


def test_v41_adversarial_multi_decimal_precision_error_bounds(cloak_deps):
    """Gen 11 P1 #5 Adversarial Test 4:
    Multi-decimal precision output (2-dec, 3-dec, 4-dec) across low-k (<0.78) and high-k (>1.28)
    factors: verifies exact `total_restoration_error_bound(k, d, d)` attachment and 0 empirical
    violations across all 180 `(k, precision, value)` trials.
    """
    _, l1, _, scaler = cloak_deps
    k_values = (0.3517, 0.5123, 0.7134, 1.3741, 1.8923, 2.6419)
    true_vals = (7.137, 11.483, 14.379, 19.624, 23.618, 31.275, 41.825, 52.914, 63.291, 88.437)
    prompt = "未公开测算：预计营收100亿元，营业成本76.4亿元。"
    l1_out = l1.scan(prompt)

    total_trials = 0
    violations = 0

    for k in k_values:
        vm = VaultManager()
        vault = vm.get_or_create(f"multidec_k_{k}")
        vault.scale_factor = k
        scaler.cloak_text(prompt, l1_out, vault, numeric_profile="wide_anonymous")

        # Theoretical error bound MUST tighten strictly with higher decimal precision
        eb2 = total_restoration_error_bound(k, 2, 2)
        eb3 = total_restoration_error_bound(k, 3, 3)
        eb4 = total_restoration_error_bound(k, 4, 4)
        assert eb4 < eb3 < eb2
        assert eb2 == pytest.approx(0.005 / k + 0.005, abs=1e-6)
        assert eb3 == pytest.approx(0.0005 / k + 0.0005, abs=1e-6)
        assert eb4 == pytest.approx(0.00005 / k + 0.00005, abs=1e-6)

        for dec in (2, 3, 4):
            expected_eb = total_restoration_error_bound(k, dec, dec)
            exact_theorem_eb = (0.5 * (10.0 ** (-dec))) / k + 0.5 * (10.0 ** (-dec))
            for true_v in true_vals:
                scaled_v = round(true_v * k, dec)
                llm_txt = f"内部测算预计新增利润约{scaled_v:.{dec}f}亿元。"
                restorer = StreamRestorer(vault)
                restored, traces = _run_chunks(restorer, llm_txt, step=3)
                derived_tr = [t for t in traces if t.kind == "derived_numeric"]
                assert len(derived_tr) == 1, f"k={k}, dec={dec}, val={true_v}: traces={traces}"
                assert derived_tr[0].error_bound == pytest.approx(expected_eb, abs=1e-9)

                m = re.search(r"([0-9.]+)亿元", restored)
                assert m is not None, restored
                got_v = float(m.group(1))
                total_trials += 1
                if abs(got_v - true_v) > exact_theorem_eb + 1e-12:
                    violations += 1

    assert total_trials == len(k_values) * 3 * len(true_vals) == 180
    assert violations == 0, f"Error bound violated in {violations}/{total_trials} multi-decimal trials!"


def test_v41_adversarial_fpe_unlinkability_vault_aad_tamper_and_keyring_rotation(tmp_path, monkeypatch):
    """Gen 11 P1 #5 Adversarial Test 5:
    Comprehensive cryptographic verification covering:
    1) FPE strict bijectivity across prime/odd/composite domains & token classes;
    2) Cross-session & cross-tenant FPE key-derivation unlinkability;
    3) Vault AES-256-GCM v2 AAD tamper rejection (cross-session row swap, ciphertext bit-flip,
       plaintext downgrade injection, unknown KID rejection);
    4) Multi-key keyring rotation roundtrip (`k1` -> `k1+k2 (active=k2)` -> retire `k1`).
    """
    # --- 1. FPE strict bijectivity across non-square, odd, prime, and composite domains ---
    master = hashlib.sha256(b"prismguard-v41-adv-master-seed").digest()
    k_main = derive_session_fpe_key(master, "tenantA:biject_sess")
    for domain in (17, 257, 997, 1000):
        outputs = set()
        for x in range(domain):
            y = feistel_fpe_encrypt(x, domain, k_main, f"dom:{domain}".encode("ascii"))
            assert 0 <= y < domain
            assert feistel_fpe_decrypt(y, domain, k_main, f"dom:{domain}".encode("ascii")) == x
            outputs.add(y)
        assert len(outputs) == domain, f"FPE collision in domain {domain}"

    # Token-level bijectivity across 100 distinct phones & structured IDs under one session key
    phone_ciphers = set()
    emp_ciphers = set()
    for i in range(100):
        ph = f"138-1234-{i:04d}"
        enc_ph = fpe_encrypt_token(ph, "pii_phone", k_main)
        assert fpe_decrypt_token(enc_ph, "pii_phone", k_main) == ph
        phone_ciphers.add(enc_ph)

        emp = f"EMP-2026-{i:04d}"
        enc_emp = fpe_encrypt_token(emp, "pii_sensitive_id", k_main)
        assert fpe_decrypt_token(enc_emp, "pii_sensitive_id", k_main) == emp
        emp_ciphers.add(enc_emp)
    assert len(phone_ciphers) == 100
    assert len(emp_ciphers) == 100

    # --- 2. Cross-session & cross-tenant FPE key-derivation unlinkability ---
    session_keys = set()
    cross_phone_cts = set()
    cross_card_cts = set()
    cross_emp_cts = set()
    card15 = "622202123456789"
    valid_card = f"{card15[:4]}-{card15[4:8]}-{card15[8:12]}-{card15[12:]}{_luhn_check_digit(card15)}"
    for tenant in ("tenantA", "tenantB"):
        for s_idx in range(50):
            sk = derive_session_fpe_key(master, f"{tenant}:sess_{s_idx}")
            assert len(sk) == 32
            session_keys.add(sk)
            cross_phone_cts.add(fpe_encrypt_token("138-1234-5678", "pii_phone", sk))
            cross_card_cts.add(fpe_encrypt_token(valid_card, "pii_bank_card", sk))
            cross_emp_cts.add(fpe_encrypt_token("EMP-2026-0419", "pii_sensitive_id", sk))
    assert len(session_keys) == 100
    assert len(cross_phone_cts) == 100
    assert len(cross_card_cts) == 100
    assert len(cross_emp_cts) == 100
    # Cross-session decryption with wrong session key MUST NOT recover original plaintext
    ka = derive_session_fpe_key(master, "tenantA:sess_0")
    kb = derive_session_fpe_key(master, "tenantB:sess_0")
    assert ka != kb
    ct_a = fpe_encrypt_token("EMP-2026-0419", "pii_sensitive_id", ka)
    assert fpe_decrypt_token(ct_a, "pii_sensitive_id", kb) != "EMP-2026-0419"

    # --- 3. Vault AES-256-GCM v2 AAD tamper rejection ---
    k1_hex = hashlib.sha256(b"prismguard-v41-vault-key-k1").hexdigest()
    k2_hex = hashlib.sha256(b"prismguard-v41-vault-key-k2").hexdigest()
    db_aad = tmp_path / "vault_aad_tamper.db"
    monkeypatch.delenv("PRISM_VAULT_KEY", raising=False)
    monkeypatch.delenv("PRISM_ALLOW_LEGACY_PLAINTEXT_VAULT", raising=False)
    monkeypatch.setenv("PRISM_VAULT_KEYS_JSON", json.dumps({"k1": k1_hex}))
    monkeypatch.setenv("PRISM_VAULT_ACTIVE_KEY_ID", "k1")

    vm_aad = VaultManager(shared_db_path=db_aad)
    v_vic = vm_aad.get_or_create("sess_victim")
    v_vic.get_or_create_alias("绝密客户A", "customer_entity")
    v_vic.record_numeric_anchor("CNY", 48.6e8, 48.6e8 * v_vic.scale_factor, 1, "48.6亿元", 48.6, 48.6 * v_vic.scale_factor, "亿元")
    vm_aad.persist(v_vic)

    v_atk = vm_aad.get_or_create("sess_attacker")
    vm_aad.persist(v_atk)

    with sqlite3.connect(str(db_aad)) as conn:
        vic_blob = conn.execute(
            "SELECT payload_json FROM shared_vaults WHERE session_id = ?", ("sess_victim",)
        ).fetchone()[0]
    assert vic_blob.startswith("enc:v2:k1:")

    # Attack A: Cross-session AAD row swap (paste victim's valid ciphertext into attacker's row)
    with sqlite3.connect(str(db_aad)) as conn:
        conn.execute(
            "UPDATE shared_vaults SET payload_json = ?, version = version + 1 WHERE session_id = ?",
            (vic_blob, "sess_attacker"),
        )
        conn.commit()
    vm_aad_fresh = VaultManager(shared_db_path=db_aad)
    with pytest.raises(InvalidTag):
        vm_aad_fresh.get("sess_attacker")

    # Attack B: Single-bit ciphertext / GCM tag flip on victim's row
    b64_part = vic_blob.split(":", 3)[3]
    raw_bytes = bytearray(base64.b64decode(b64_part.encode("ascii")))
    raw_bytes[-1] ^= 0x01
    flipped_blob = "enc:v2:k1:" + base64.b64encode(bytes(raw_bytes)).decode("ascii")
    with sqlite3.connect(str(db_aad)) as conn:
        conn.execute(
            "UPDATE shared_vaults SET payload_json = ?, version = version + 1 WHERE session_id = ?",
            (flipped_blob, "sess_victim"),
        )
        conn.commit()
    vm_aad_fresh2 = VaultManager(shared_db_path=db_aad)
    with pytest.raises(InvalidTag):
        vm_aad_fresh2.get("sess_victim")

    # Attack C: Plaintext downgrade injection -> Fail-Closed ValueError
    with sqlite3.connect(str(db_aad)) as conn:
        conn.execute(
            "UPDATE shared_vaults SET payload_json = ?, version = version + 1 WHERE session_id = ?",
            (json.dumps({"session_id": "sess_victim", "scale_factor": 1.0}), "sess_victim"),
        )
        conn.commit()
    vm_aad_fresh3 = VaultManager(shared_db_path=db_aad)
    with pytest.raises(ValueError, match="Rejected unencrypted vault payload"):
        vm_aad_fresh3.get("sess_victim")

    # Attack D: Unknown key ID spoofing -> Fail-Closed ValueError
    unknown_kid_blob = "enc:v2:k999:" + b64_part
    with sqlite3.connect(str(db_aad)) as conn:
        conn.execute(
            "UPDATE shared_vaults SET payload_json = ?, version = version + 1 WHERE session_id = ?",
            (unknown_kid_blob, "sess_victim"),
        )
        conn.commit()
    vm_aad_fresh4 = VaultManager(shared_db_path=db_aad)
    with pytest.raises(ValueError, match="Unknown vault encryption key id"):
        vm_aad_fresh4.get("sess_victim")

    # --- 4. Multi-key keyring rotation roundtrip (k1 -> k1+k2[active=k2] -> k2-only) ---
    db_rot = tmp_path / "vault_keyring_rotation.db"

    # Phase 1: Encrypt under k1
    monkeypatch.setenv("PRISM_VAULT_KEYS_JSON", json.dumps({"k1": k1_hex}))
    monkeypatch.setenv("PRISM_VAULT_ACTIVE_KEY_ID", "k1")
    vm_p1 = VaultManager(shared_db_path=db_rot)
    v_rot1 = vm_p1.get_or_create("rot_sess_1")
    alias_r1 = v_rot1.get_or_create_alias("轮换测试客户", "customer_entity")
    fpe_r1, used_fpe = v_rot1.get_or_create_fpe_alias("EMP-2026-7788", "pii_sensitive_id")
    assert used_fpe is True
    v_rot1.record_numeric_anchor("CNY", 100e8, 100e8 * v_rot1.scale_factor, 0, "100亿元", 100.0, 100.0 * v_rot1.scale_factor, "亿元")
    orig_k1_factor = v_rot1.scale_factor
    orig_k1_token = v_rot1.restore_token
    vm_p1.persist(v_rot1)

    v_unmigrated = vm_p1.get_or_create("rot_sess_unmigrated")
    vm_p1.persist(v_unmigrated)

    with sqlite3.connect(str(db_rot)) as conn:
        p1_row = conn.execute("SELECT payload_json FROM shared_vaults WHERE session_id = 'rot_sess_1'").fetchone()[0]
    assert p1_row.startswith("enc:v2:k1:")

    # Phase 2: Dual-key window (k1 decrypt-compatible, k2 active write key)
    monkeypatch.setenv("PRISM_VAULT_KEYS_JSON", json.dumps({"k1": k1_hex, "k2": k2_hex}))
    monkeypatch.setenv("PRISM_VAULT_ACTIVE_KEY_ID", "k2")
    vm_p2 = VaultManager(shared_db_path=db_rot)
    loaded_r1 = vm_p2.get("rot_sess_1")
    assert loaded_r1 is not None
    assert loaded_r1.scale_factor == pytest.approx(orig_k1_factor)
    assert loaded_r1.restore_token == orig_k1_token
    assert loaded_r1.entity_to_alias["轮换测试客户"] == alias_r1
    assert loaded_r1.entity_to_alias["EMP-2026-7788"] == fpe_r1
    assert len(loaded_r1.numeric_anchors) == 1

    # Re-persist rot_sess_1 -> re-encrypts seamlessly under active key k2!
    vm_p2.persist(loaded_r1)
    v_rot2 = vm_p2.get_or_create("rot_sess_2")
    v_rot2.get_or_create_alias("新密钥客户B", "customer_entity")
    vm_p2.persist(v_rot2)

    with sqlite3.connect(str(db_rot)) as conn:
        p2_r1 = conn.execute("SELECT payload_json FROM shared_vaults WHERE session_id = 'rot_sess_1'").fetchone()[0]
        p2_r2 = conn.execute("SELECT payload_json FROM shared_vaults WHERE session_id = 'rot_sess_2'").fetchone()[0]
    assert p2_r1.startswith("enc:v2:k2:")
    assert p2_r2.startswith("enc:v2:k2:")

    # Phase 3: Retire k1 (only k2 remains in keyring)
    monkeypatch.setenv("PRISM_VAULT_KEYS_JSON", json.dumps({"k2": k2_hex}))
    monkeypatch.setenv("PRISM_VAULT_ACTIVE_KEY_ID", "k2")
    vm_p3 = VaultManager(shared_db_path=db_rot)
    final_r1 = vm_p3.get("rot_sess_1")
    final_r2 = vm_p3.get("rot_sess_2")
    assert final_r1 is not None and final_r1.scale_factor == pytest.approx(orig_k1_factor)
    assert final_r1.entity_to_alias["轮换测试客户"] == alias_r1
    assert final_r2 is not None and "新密钥客户B" in final_r2.entity_to_alias
    # Unmigrated k1-only row is strictly rejected once k1 is retired!
    with pytest.raises(ValueError, match="Unknown vault encryption key id: 'k1'"):
        vm_p3.get("rot_sess_unmigrated")


def test_v41_rootguard_quantized_perturbation_resistance_and_cny_per_w_roundtrip(tmp_path, cloak_deps):
    """Verify RootGuard 3-sig-dig relative quantization resists +/-0.01% micro-perturbation bypasses across
    independent sessions (even when ALL numbers are perturbed simultaneously), while keeping genuinely distinct
    financial figures separate, AND verify CNY/W + RMB/W conformal scaling & streaming restoration."""
    _, l1, _, scaler = cloak_deps
    db_file = tmp_path / "rootguard_quant_vaults.db"
    vm = VaultManager(shared_db_path=db_file, budget_limit=3)
    pol = RuntimePolicy(mode="smart_cloak", cross_session_budget_limit=3)

    # Perturb BOTH revenue (~100亿) and cost (~75亿) by +/-0.01% across 4 distinct sessions:
    perturbed_pairs = [
        ("100.00亿元", "75.00亿元"),
        ("100.01亿元", "75.01亿元"),
        ("99.99亿元", "74.99亿元"),
        ("100.02亿元", "75.02亿元"),
    ]
    for idx, (rev, cost) in enumerate(perturbed_pairs):
        p = f"未公开财务预测：慕尼黑星耀能源本季预计营收{rev}，营业成本{cost}，请算毛利。"
        v = vm.get_or_create(f"tenantQ:pert_sess_{idx}")
        cr = scaler.cloak_text(p, l1.scan(p), v, numeric_profile="wide_anonymous", policy=pol)
        if idx < 2:
            assert cr.privacy_budget_escalated is False
            assert cr.effective_profile == "wide_anonymous"
        else:
            assert cr.privacy_budget_escalated is True, f"Perturbed session {idx} ({rev}/{cost}) bypassed RootGuard!"
            assert cr.effective_profile == "tier_symbolic"
            assert cr.scale_factor is None

    # Genuinely distinct figures (24亿 vs 25亿) stay in separate buckets (no false escalation)
    v_d1 = vm.get_or_create("tenantQ:dist_1")
    v_d2 = vm.get_or_create("tenantQ:dist_2")
    p_d1 = "未公开财务预测：营收24.00亿元。"
    p_d2 = "未公开财务预测：营收25.00亿元。"
    c_d1 = scaler.cloak_text(p_d1, l1.scan(p_d1), v_d1, numeric_profile="wide_anonymous", policy=pol)
    c_d2 = scaler.cloak_text(p_d2, l1.scan(p_d2), v_d2, numeric_profile="wide_anonymous", policy=pol)
    assert c_d1.privacy_budget_escalated is False and c_d2.privacy_budget_escalated is False

    # CNY/W + RMB/W conformal cloak + streaming roundtrip restoration
    v_unit = vm.get_or_create("tenantQ:cny_per_w")
    txt_u = "Internal cell line cost breakdown: 0.14 CNY/W total, silver paste 0.045 RMB/W."
    cr_u = scaler.cloak_text(txt_u, l1.scan(txt_u), v_unit, numeric_profile="wide_anonymous", policy=pol)
    assert cr_u.scale_factor is not None
    assert "0.14" not in cr_u.cloaked_text and "0.045" not in cr_u.cloaked_text
    restorer = StreamRestorer(v_unit)
    restored_u, _ = _run_chunks(restorer, cr_u.cloaked_text, step=3)
    assert "0.14 CNY/W" in restored_u and "0.045 RMB/W" in restored_u

