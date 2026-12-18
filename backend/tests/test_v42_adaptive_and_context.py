"""Unit & integration tests for V4.2 backend optimizations:
1. Adaptive ONNX dynamic micro-batching (`partition_adaptive_length_batches`)
2. Financial breakdown unit inheritance + consistency + lossless SSE restoration
3. Explicit-context corporate / non-Luhn bank account detection + Prϵϵmpt FPE
"""

from __future__ import annotations

import re

import numpy as np
import pytest

from app.cloak.fpe import derive_session_fpe_key, fpe_decrypt_token, fpe_encrypt_token, is_fpe_eligible
from app.cloak.scaler import ConformalScaler
from app.cloak.sse_restorer import StreamRestorer
from app.cloak.sse_restorer.stream import verify_restoration_integrity
from app.cloak.vault import VaultManager
from app.engine.kb_store import KnowledgeBaseStore
from app.engine.l1_scanner import L1Scanner
from app.engine.l2_semantic import L2SemanticEngine, partition_adaptive_length_batches
from app.engine.oss_detectors import scan_structured_secrets


def _stream_restore_char_by_char(restorer: StreamRestorer, text: str) -> str:
    out_parts: list[str] = []
    for ch in text:
        chunk, _ = restorer.feed(ch)
        if chunk:
            out_parts.append(chunk)
    tail, _ = restorer.flush()
    if tail:
        out_parts.append(tail)
    return "".join(out_parts)


# ---------------------------------------------------------------------------
# 1. Adaptive ONNX Dynamic Micro-Batching
# ---------------------------------------------------------------------------


class TestAdaptiveOnnxMicroBatching:
    def test_splits_mixed_small_batches_with_long_tail(self) -> None:
        # [12, 16, 20, 150]: 3 * (150 - 20) = 390 saved pad slots -> split into [0,1,2] + [3]
        assert partition_adaptive_length_batches([12, 16, 20, 150], micro_batch_size=8) == [
            [0, 1, 2],
            [3],
        ]
        # [28, 40, 44, 96]: 3 * (96 - 44) = 156 saved pad slots -> split into [0,1,2] + [3]
        assert partition_adaptive_length_batches([28, 40, 44, 96], micro_batch_size=8) == [
            [0, 1, 2],
            [3],
        ]
        # [12, 150]: 1 * 138 = 138 saved pad slots -> split
        assert partition_adaptive_length_batches([12, 150], micro_batch_size=8) == [[0], [1]]
        # [12, 16, 140, 150]: 2 * 124 = 248 saved pad slots -> split into [0,1] + [2,3]
        assert partition_adaptive_length_batches([12, 16, 140, 150], micro_batch_size=8) == [
            [0, 1],
            [2, 3],
        ]

    def test_keeps_homogeneous_batches_unsplit(self) -> None:
        assert partition_adaptive_length_batches([32, 34, 36, 40], micro_batch_size=8) == [
            [0, 1, 2, 3]
        ]
        assert partition_adaptive_length_batches([24, 28, 60, 64], micro_batch_size=8) == [
            [0, 1, 2, 3]
        ]
        assert partition_adaptive_length_batches([], micro_batch_size=8) == []
        assert partition_adaptive_length_batches([42], micro_batch_size=8) == [[0]]

    def test_preserves_index_mapping_on_unsorted_and_large_batches(self) -> None:
        chunks = partition_adaptive_length_batches([150, 12, 20, 16], micro_batch_size=8)
        assert chunks == [[1, 3, 2], [0]]

        large = [16, 18, 20, 22, 24, 26, 28, 30, 32, 34]
        large_chunks = partition_adaptive_length_batches(large, micro_batch_size=4)
        assert all(len(ch) <= 4 for ch in large_chunks)
        assert sorted(i for ch in large_chunks for i in ch) == list(range(len(large)))

    def test_real_onnx_encode_mixed_batch_preserves_order_and_semantics(self) -> None:
        kb = KnowledgeBaseStore()
        eng = L2SemanticEngine(kb)
        slot = eng._slots[0]
        texts = [
            "合计成本0.14元/W",
            "光伏单瓦报价测算",
            "财务毛利分析",
            (
                "根据公司2026年第三季度内部经营快报与未公开报价方案，"
                "针对海外大客户在高效电池组件产品线上的全口径成本拆解、"
                "单瓦制造费用、折旧分摊、辅材采购与阶梯返点测算逻辑，"
                "需严格核对各项分摊金额与综合毛利率底线避免对外泄露。"
            ),
        ]
        encoded = slot.tokenizer.encode_batch([t.lower() for t in texts])
        before_splits = eng.get_pool_telemetry()["adaptive_batch_splits"]

        vecs_unsplit = eng._run_encoded_chunk(slot, encoded)
        vecs_adaptive = eng.encode(texts)

        after_splits = eng.get_pool_telemetry()["adaptive_batch_splits"]
        assert vecs_adaptive.shape == vecs_unsplit.shape == (4, 512)
        assert after_splits >= before_splits + 1
        cos_sims = np.sum(vecs_unsplit * vecs_adaptive, axis=1)
        assert float(np.min(cos_sims)) >= 0.985


# ---------------------------------------------------------------------------
# 2. Financial Breakdown Unit Inheritance + Consistency + Restore
# ---------------------------------------------------------------------------


class TestFinancialBreakdownUnitInheritance:
    def _cloak_and_get_vault(
        self,
        text: str,
        *,
        numeric_profile: str = "wide_anonymous",
        forced_k: float | None = None,
    ):
        kb = KnowledgeBaseStore()
        l1 = L1Scanner(kb)
        vm = VaultManager()
        scaler = ConformalScaler()
        sid = "test-breakdown-session"
        vault = vm.get_or_create(sid)
        if forced_k is not None:
            vault.scale_factor = forced_k
            vault.factor_locked = True
        l1_out = l1.scan(text)
        res = scaler.cloak_text(
            text,
            l1_out,
            vault,
            numeric_profile=numeric_profile,  # type: ignore[arg-type]
        )
        return res, vault

    @pytest.mark.parametrize("forced_k", [1.6786, 0.3500, 2.4173])
    def test_pv_cost_breakdown_scales_consistently_and_restores_losslessly(self, forced_k: float) -> None:
        prompt = "合计成本0.14元/W，其中人工0.021、折旧0.038、水电0.024、辅材0.031、其他0.026。"
        res, vault = self._cloak_and_get_vault(prompt, forced_k=forced_k)

        # Every breakdown sub-item MUST be cloaked (zero plaintext leakage)
        for plain_item in ("0.14", "0.021", "0.038", "0.024", "0.031", "0.026"):
            assert plain_item not in res.cloaked_text

        # All 6 numbers share the exact same scale factor and CNY_PER_W family
        num_maps = [m for m in res.mappings if m.kind == "numeric"]
        assert len(num_maps) == 6
        assert all(m.category == "CNY_PER_W" for m in num_maps)
        assert all(m.unit == "元/W" for m in num_maps)
        assert all(m.factor == pytest.approx(forced_k, rel=1e-6) for m in num_maps)

        # Additive conservation: sum(scaled_items) == scaled_total within 0.1%
        scaled_vals = [float(re.sub(r"元/W$", "", m.cloaked)) for m in num_maps]
        scaled_total = scaled_vals[0]
        scaled_items_sum = sum(scaled_vals[1:])
        assert scaled_items_sum == pytest.approx(scaled_total, rel=1e-3)

        # 5 inherited breakdown anchors recorded in vault
        inherited_anchors = [a for a in vault.numeric_anchors if a.unit_inherited]
        assert len(inherited_anchors) == 5

        # Case A: LLM echoes bare breakdown WITHOUT units — 1-char SSE streaming round-trip!
        restorer_a = StreamRestorer(vault)
        restored_a = _stream_restore_char_by_char(restorer_a, f"核对结果：{res.cloaked_text}")
        assert restored_a == f"核对结果：{prompt}"
        audit_a = verify_restoration_integrity(restored_a, vault)
        assert audit_a["verified"] is True, audit_a

        # Case B: LLM echoes breakdown items WITH inherited unit `元/W`
        c_labor = num_maps[1].cloaked
        c_depr = num_maps[2].cloaked
        llm_with_unit = f"其中人工成本为{c_labor}元/W（占比15.00%），折旧成本为{c_depr}元/W（占比27.14%）。"
        restorer_b = StreamRestorer(vault)
        restored_b = _stream_restore_char_by_char(restorer_b, llm_with_unit)
        assert "0.021元/W" in restored_b
        assert "0.038元/W" in restored_b
        assert "15.00%" in restored_b
        assert "27.14%" in restored_b

        # Case C: LLM outputs an arithmetic sum formula
        formula_llm = (
            f"加总校验：{' + '.join(m.cloaked for m in num_maps[1:])} = {num_maps[0].cloaked}"
        )
        restorer_c = StreamRestorer(vault)
        restored_c = _stream_restore_char_by_char(restorer_c, formula_llm)
        assert "0.021 + 0.038 + 0.024 + 0.031 + 0.026 = 0.14元/W" in restored_c

    def test_macro_cny_breakdown_linear_and_papillon_symbolic(self) -> None:
        prompt = "2026年Q3内部预计总营收24.00亿元，其中海外14.5、国内9.5。"

        # Linear scaling
        res_lin, vault_lin = self._cloak_and_get_vault(prompt, forced_k=1.6786)
        assert "14.5" not in res_lin.cloaked_text
        assert "9.5" not in res_lin.cloaked_text
        assert "24.00" not in res_lin.cloaked_text
        restored_lin = _stream_restore_char_by_char(StreamRestorer(vault_lin), res_lin.cloaked_text)
        assert restored_lin == prompt

        # PAPILLON tier_symbolic: zero exact numbers egress, no bogus 48.00亿元 double-counted FIN_SUM!
        res_sym, vault_sym = self._cloak_and_get_vault(prompt, numeric_profile="tier_symbolic")
        cloaked_body = res_sym.cloaked_text.split("\n\n", 1)[0]
        for secret_num in ("24.00", "14.5", "9.5"):
            assert secret_num not in cloaked_body
        assert "60.42%" in res_sym.cloaked_text
        assert "39.58%" in res_sym.cloaked_text
        assert "[[FIN_SUM]]" not in res_sym.cloaked_text
        assert "48.00" not in " ".join(vault_sym.symbolic_slots.values())
        sym_echo = "海外营收[[FIN_2]]、国内营收[[FIN_3]]，合计[[FIN_1]]。"
        restored_sym = _stream_restore_char_by_char(StreamRestorer(vault_sym), sym_echo)
        assert restored_sym == "海外营收14.5、国内营收9.5，合计24.00亿元。"

    def test_parenthetical_and_english_breakdowns(self) -> None:
        cn_paren = "单瓦成本合计0.14元/W（其中人工0.021、折旧0.038、水电0.024、辅材0.031、其他0.026），预计下季度毛利率提升2%。"
        res_cn, vault_cn = self._cloak_and_get_vault(cn_paren, forced_k=1.6786)
        assert "2%" in res_cn.cloaked_text
        for plain_item in ("0.021", "0.038", "0.024", "0.031", "0.026"):
            assert plain_item not in res_cn.cloaked_text
        assert _stream_restore_char_by_char(StreamRestorer(vault_cn), res_cn.cloaked_text) == cn_paren

        en_prompt = (
            "Total unit cost is $0.14/W, including labor 0.021, depreciation 0.038, "
            "utilities 0.024, auxiliary 0.031, other 0.026."
        )
        res_en, vault_en = self._cloak_and_get_vault(en_prompt, forced_k=1.6786)
        for plain_item in ("0.14", "0.021", "0.038", "0.024", "0.031", "0.026"):
            assert plain_item not in res_en.cloaked_text
        assert _stream_restore_char_by_char(StreamRestorer(vault_en), res_en.cloaked_text) == en_prompt

    def test_false_positive_guards_on_non_financial_breakdowns(self) -> None:
        # 1. Percentages MUST stay immune
        p1 = "总投入100万元，其中研发占比35%、运营占比25%。"
        res1, vault1 = self._cloak_and_get_vault(p1, forced_k=1.6786)
        assert "35%" in res1.cloaked_text and "25%" in res1.cloaked_text
        assert not any(a.unit_inherited for a in vault1.numeric_anchors)

        # 2. Hardware/count units MUST stay immune
        p2 = "预算500万元，其中包括服务器12台、工位80个、周期6个月。"
        res2, vault2 = self._cloak_and_get_vault(p2, forced_k=1.6786)
        assert "12台" in res2.cloaked_text and "80个" in res2.cloaked_text and "6个月" in res2.cloaked_text
        assert not any(a.unit_inherited for a in vault2.numeric_anchors)

        # 3. Out-of-magnitude / ID labels MUST stay immune
        p3 = "合计成本0.14元/W，其中A线编号101、B线编号102。"
        res3, vault3 = self._cloak_and_get_vault(p3, forced_k=1.6786)
        assert "101" in res3.cloaked_text and "102" in res3.cloaked_text
        assert not any(a.unit_inherited for a in vault3.numeric_anchors)


# ---------------------------------------------------------------------------
# 3. Explicit-Context Corporate / Bank Account Detection + FPE
# ---------------------------------------------------------------------------


class TestExplicitContextBankAccountDetectionAndFPE:
    @pytest.mark.parametrize(
        "text,expected_acct",
        [
            ("我司银行账号：6222021234567890123，请核对回款。", "6222021234567890123"),
            ("对公账户为 1001234509006789012，户名示例公司。", "1001234509006789012"),
            ("请汇款至收款账号：7559-1234-5610-801", "7559-1234-5610-801"),
            ("对公账号 1100 6077 7018 8000 12345", "1100 6077 7018 8000 12345"),
            ("开户行：中国工商银行上海分行，账号：31001577800050012345", "31001577800050012345"),
            ("Please wire settlement to Bank account number: 1001234509006789012.", "1001234509006789012"),
        ],
    )
    def test_detects_non_luhn_and_corporate_bank_accounts(
        self, text: str, expected_acct: str
    ) -> None:
        out = scan_structured_secrets(text)
        hits = [h for h in out.pii_hits if h.text == expected_acct]
        assert len(hits) == 1
        assert hits[0].category in {"pii_bank_account", "pii_bank_card"}
        assert hits[0].locked is True

    def test_fpe_bijective_round_trip_for_bank_account(self) -> None:
        key = derive_session_fpe_key(b"test-master-secret", "sess-bank-01")
        samples = [
            "6222021234567890123",
            "1001234509006789012",
            "7559-1234-5610-801",
            "1100 6077 7018 8000 12345",
            "31001577800050012345",
        ]
        for acct in samples:
            assert is_fpe_eligible(acct, "pii_bank_account") is True
            enc = fpe_encrypt_token(acct, "pii_bank_account", key)
            assert enc != acct
            assert len(enc) == len(acct)
            # Preserves separator positions
            for idx, ch in enumerate(acct):
                if ch in " -":
                    assert enc[idx] == ch
            dec = fpe_decrypt_token(enc, "pii_bank_account", key)
            assert dec == acct

    def test_end_to_end_cloak_and_stream_restore_corporate_bank_account(self) -> None:
        prompt = "请核对客户开户行中国建设银行杭州分行，对公账号：33001616235053001234，合同金额120万元。"
        kb = KnowledgeBaseStore()
        l1 = L1Scanner(kb)
        vm = VaultManager()
        scaler = ConformalScaler()
        sid = "test-bank-e2e"
        vault = vm.get_or_create(sid)

        l1_out = l1.scan(prompt)
        assert any(h.category == "pii_bank_account" and h.text == "33001616235053001234" for h in l1_out.pii_hits)

        res = scaler.cloak_text(prompt, l1_out, vault, fpe_enabled=True)
        assert "33001616235053001234" not in res.cloaked_text
        assert res.fpe_token_count >= 1
        fpe_maps = [m for m in res.mappings if m.category == "pii_bank_account"]
        assert len(fpe_maps) == 1
        assert fpe_maps[0].kind == "fpe"
        assert len(fpe_maps[0].cloaked) == len("33001616235053001234")

        restored = _stream_restore_char_by_char(StreamRestorer(vault), f"已收到：{res.cloaked_text}")
        assert restored == f"已收到：{prompt}"

    def test_false_positive_guards_for_bank_account_detector(self) -> None:
        # 1. 11-digit CN mobile MUST NOT become pii_bank_account
        out_phone = scan_structured_secrets("收款账号联系手机号：13812345678")
        assert not any(h.category == "pii_bank_account" for h in out_phone.pii_hits)

        # 2. Valid 18-digit CN Resident ID MUST stay pii_id_cn
        out_id = scan_structured_secrets("开户行登记账号实名身份证：11010519491231002X")
        assert any(h.category == "pii_id_cn" for h in out_id.pii_hits)
        assert not any(h.category == "pii_bank_account" for h in out_id.pii_hits)

        # 3. Trivial placeholder digits MUST be ignored
        out_zero = scan_structured_secrets("测试对公账号：0000000000000000")
        assert not any(h.category == "pii_bank_account" for h in out_zero.pii_hits)

        # 4. Unrelated long tracking/order ID without bank context MUST NOT trigger
        out_order = scan_structured_secrets("物流运单编号：9988776655443322，预计明日送达。")
        assert not any(h.category == "pii_bank_account" for h in out_order.pii_hits)
