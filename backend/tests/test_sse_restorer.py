"""Comprehensive 8-Boundary Test Suite for SSE Sliding-Window StreamRestorer."""

from __future__ import annotations

from app.cloak.scaler import ConformalScaler
from app.cloak.sse_restorer import StreamRestorer
from app.cloak.vault import VaultManager
from app.engine.kb_store import KnowledgeBaseStore
from app.engine.l1_scanner import L1Scanner


def _make_cloaked_session(prompt: str, factor: float = 1.63):
    kb = KnowledgeBaseStore()
    l1 = L1Scanner(kb)
    vm = VaultManager()
    vault = vm.get_or_create("sse_test_session")
    vault.scale_factor = factor
    scaler = ConformalScaler()
    cloak_res = scaler.cloak_text(prompt, l1.scan(prompt), vault)
    return vault, cloak_res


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


def test_boundary_1_cross_chunk_entity_pseudonym_split():
    vault, cloak = _make_cloaked_session("请分析慕尼黑星耀能源在海宁三期黑曜项目的采购策略。")
    alias_cust = vault.entity_to_alias["慕尼黑星耀能源"]
    alias_proj = vault.entity_to_alias["海宁三期黑曜项目"]
    restorer = StreamRestorer(vault)

    # Split EVERY single character across chunks!
    full_cloaked = f"关于**{alias_cust}**在{alias_proj}的评估报告已完成。"
    chunks = list(full_cloaked)
    restored, traces = _run_chunks(restorer, chunks)

    assert "慕尼黑星耀能源" in restored
    assert "海宁三期黑曜项目" in restored
    assert alias_cust not in restored
    assert alias_proj not in restored
    assert len([t for t in traces if t.kind == "entity"]) == 2


def test_boundary_2_cross_chunk_decimal_comma_and_composite_unit_split():
    vault, _ = _make_cloaked_session("内部测算营收100亿元，单瓦报价0.68元/W。")
    restorer = StreamRestorer(vault)

    # Split right across comma, decimal point, and composite unit 元/W!
    chunks = ["核算结果：毛利折合", "326,", "000.", "00万", "元，单价为", "1.1", "084元/", "W。"]
    restored, traces = _run_chunks(restorer, chunks)

    assert "200,000.00万元" in restored
    assert "0.68元/W" in restored
    assert len(traces) == 2


def test_boundary_3_new_llm_derived_numbers_inverse_scaled():
    vault, _ = _make_cloaked_session("未公开财务预测：Q3营收100亿元，成本80亿元，请计算毛利和10%增长后的增量。", factor=1.63)
    restorer = StreamRestorer(vault)

    # LLM never received "20亿元" or "2亿元", it COMPUTED 32.60亿元 and 3.26亿元 on its own!
    chunks = [
        "1. 营收163.00亿元减去成本130.",
        "40亿元，得出**毛利32.",
        "60亿元**（毛利率20.0%）。\n",
        "2. 若增长10%，预计新增利润3.26亿",
        "元。",
    ]
    restored, traces = _run_chunks(restorer, chunks)

    assert "100亿元" in restored or "100.00亿元" in restored
    assert "80亿元" in restored or "80.00亿元" in restored
    assert "**毛利20.00亿元**" in restored
    assert "新增利润2.00亿元" in restored
    assert "20.0%" in restored
    assert "10%" in restored
    assert any(t.kind == "derived_numeric" for t in traces)


def test_boundary_4_unit_conversion_yi_to_wan():
    vault, _ = _make_cloaked_session("营收100亿元，成本80亿元。", factor=1.63)
    restorer = StreamRestorer(vault)

    # LLM converts 32.60 亿元 -> 326,000 万元
    chunks = ["毛利为32.60亿元，折合", "326,000", "万元。"]
    restored, _ = _run_chunks(restorer, chunks)

    assert "20.00亿元" in restored
    assert "200,000万元" in restored


def test_boundary_5_rounding_drift_anchor_snapping():
    # 48.6 * 1.63 = 79.218 -> LLM rounds to 79.22 -> 79.22 / 1.63 = 48.601226... -> snaps to exact 48.6!
    vault, _ = _make_cloaked_session("慕尼黑星耀能源营收48.6亿元，成本38.2亿元。", factor=1.63)
    restorer = StreamRestorer(vault)

    chunks = ["收入为79.22亿元，", "成本为62.27亿元。"]
    restored, traces = _run_chunks(restorer, chunks)

    assert "48.6亿元" in restored
    assert "38.2亿元" in restored
    assert all(t.kind == "exact_anchor" for t in traces)


def test_boundary_6_immune_suffixes_untouched():
    vault, _ = _make_cloaked_session("营收100亿元，成本80亿元。", factor=1.63)
    restorer = StreamRestorer(vault)

    text = "2026年Q3效率26.8%、良率98.5%、毛利率20.0%、同比增长1.5倍、硅片182mm、出货12.5GW、温度25℃。"
    restored, traces = _run_chunks(restorer, [text[:20], text[20:45], text[45:]])

    assert restored == text
    assert len(traces) == 0


def test_boundary_7_code_blocks_and_urls_exempt():
    vault, _ = _make_cloaked_session("营收100亿元，成本80亿元。", factor=1.63)
    restorer = StreamRestorer(vault)

    text = (
        "参考 https://example.com/163元 与行内代码 `price = '163亿元'`：\n"
        "```python\nrevenue = '163亿元'\n```\n"
        "1. 正式毛利为32.60亿元。"
    )
    chunks = [text[i : i + 11] for i in range(0, len(text), 11)]
    restored, _ = _run_chunks(restorer, chunks)

    assert "https://example.com/163元" in restored
    assert "`price = '163亿元'`" in restored
    assert "revenue = '163亿元'" in restored
    assert "1. 正式毛利为20.00亿元。" in restored


def test_boundary_8_zero_drop_flush_at_stream_end():
    vault, _ = _make_cloaked_session("营收100亿元，慕尼黑星耀能源。", factor=1.63)
    alias = vault.entity_to_alias["慕尼黑星耀能源"]
    restorer = StreamRestorer(vault)

    # Stream ends abruptly right after a partial alias prefix and a trailing bare number
    chunks = ["尾句测试：", alias[:2], " 数值163"]
    restored, _ = _run_chunks(restorer, chunks)
    assert restored == f"尾句测试：{alias[:2]} 数值163"


def test_property_based_1000_random_chunk_splits():
    """Property-based stress test: 1,000 randomized factor + multi-unit + derived-value + random chunk-split trials."""
    import random
    from app.cloak.vault import generate_secure_scale_factor

    rng = random.Random(20261225)
    kb = KnowledgeBaseStore()
    l1 = L1Scanner(kb)
    scaler = ConformalScaler()
    vm = VaultManager()

    customers = ["慕尼黑星耀能源", "莱茵光储集团", "北欧极光电力", "澳洲南十字光储", "客户-EU07"]
    units = ["亿元", "万元", "万美元", "亿美元", "元/W", "USD/W"]

    exact_pass = 0
    for trial in range(1000):
        cust = rng.choice(customers)
        unit = rng.choice(units)
        sep = " " if unit == "USD/W" and trial % 2 == 0 else ""
        if "W" in unit:
            rev = round(rng.uniform(0.40, 1.20), 2)
            cost = round(rev * rng.uniform(0.65, 0.88), 2)
        else:
            rev = round(rng.uniform(15.0, 4800.0), rng.choice([0, 1, 2]))
            cost = round(rev * rng.uniform(0.55, 0.85), rng.choice([0, 1, 2]))
        profit = round(rev - cost, 2)
        rev_str = f"{int(rev)}{sep}{unit}" if rev == int(rev) else f"{rev}{sep}{unit}"
        cost_str = f"{int(cost)}{sep}{unit}" if cost == int(cost) else f"{cost}{sep}{unit}"

        prompt = f"2026年Q3，{cust}营收{rev_str}，成本{cost_str}，效率26.8%，良率98.5%。"
        vault = vm.get_or_create(f"prop_{trial}", force_new_factor=True)
        k = vault.scale_factor
        cr = scaler.cloak_text(prompt, l1.scan(prompt), vault)

        # Simulate LLM returning cloaked entity + input values + NEW derived profit (profit * k)
        scaled_profit = round(profit * k, 2)
        alias = vault.entity_to_alias[cust]
        llm_reply = (
            f"针对{alias}（效率26.8%）：收入{cr.mappings[1].cloaked}，"
            f"成本{cr.mappings[2].cloaked}，新算毛利{scaled_profit:.2f}{sep}{unit}，良率98.5%。"
        )

        # Randomize chunk sizes 1..7 chars across the entire reply
        chunks = []
        pos = 0
        while pos < len(llm_reply):
            step = rng.randint(1, 7)
            chunks.append(llm_reply[pos : pos + step])
            pos += step

        restorer = StreamRestorer(vault)
        restored, _ = _run_chunks(restorer, chunks)

        ok_entity = cust in restored and alias not in restored
        ok_immune = "26.8%" in restored and "98.5%" in restored
        ok_inputs = (rev_str in restored) and (cost_str in restored)
        # Derived profit should match within 0.02 absolute or 0.5% relative tolerance
        import re as _re
        m_prof = _re.search(r"新算毛利(-?[\d,]+(?:\.\d+)?)\s*" + _re.escape(unit), restored)
        ok_derived = False
        if m_prof:
            got_p = float(m_prof.group(1).replace(",", ""))
            tol = max(0.02, abs(profit) * 0.005)
            ok_derived = abs(got_p - profit) <= tol

        if ok_entity and ok_immune and ok_inputs and ok_derived:
            exact_pass += 1

    assert exact_pass >= 995, f"Property-based SSE exact restoration rate {exact_pass}/1000 < 99.5%"


def test_live_llm_unitless_formula_and_conversion_constants_random_chunks():
    """Replay the EXACT real DeepSeek V4.1 Flash formula pattern across 100 random chunkings:
    must restore unit-less operands ('256 − 204.80' -> '100 − 80', '51.20 ÷ 256' -> '20.00 ÷ 100')
    while preserving '× 10,000', '× 100%', '182mm', and '20.00%'.
    """
    import random

    rng = random.Random(20260303)
    vault, _ = _make_cloaked_session(
        "根据2026年Q3内部经营快报，慕尼黑星耀能源在182mm组件（转化效率26.8%，良率98.5%）上预计营收100亿元、成本80亿元，单瓦报价0.68元/W。",
        factor=2.56,
    )
    alias = vault.entity_to_alias["慕尼黑星耀能源"]
    recorded_live = (
        f"- **毛利额（亿元）**：256 − 204.80 = **51.20 亿元**\n"
        f"- **毛利额（万元）**：51.20 亿元 × 10,000 = **512,000 万元**\n"
        f"- **毛利率**：51.20 ÷ 256 × 100% = **20.00%**\n\n"
        f"结论：{alias} 182mm 组件预计**毛利额 51.20 亿元（512,000 万元）**，**毛利率 20.00%**。"
    )

    for _ in range(100):
        chunks = []
        pos = 0
        while pos < len(recorded_live):
            step = rng.randint(1, 9)
            chunks.append(recorded_live[pos : pos + step])
            pos += step
        restorer = StreamRestorer(vault)
        restored, traces = _run_chunks(restorer, chunks)
        assert "100 − 80 = **20.00 亿元**" in restored, f"Formula mismatch: {restored}"
        assert "20.00 亿元 × 10,000 = **200,000 万元**" in restored, f"Unit conv mismatch: {restored}"
        assert "20.00 ÷ 100 × 100% = **20.00%**" in restored, f"Ratio formula mismatch: {restored}"
        assert "慕尼黑星耀能源 182mm 组件" in restored
        assert "256" not in restored and "204.80" not in restored and "51.20" not in restored
        assert len(traces) >= 8


def test_abrupt_stream_disconnect_mid_formula_no_crash():
    vault, _ = _make_cloaked_session("慕尼黑星耀能源营收100亿元，成本80亿元。", factor=2.56)
    restorer = StreamRestorer(vault)
    out1, _ = restorer.feed("- 毛利额：256 − 204.")
    # Upstream abruptly disconnects mid-decimal before sending "= 51.20亿元"
    out2, _ = restorer.flush()
    combined = out1 + out2
    assert "100 −" in combined
    assert "204." in combined


def test_external_industry_constant_protected_and_cross_currency_isolated():
    """Verify LLM-introduced external benchmark prices (e.g. 行业均价0.70元/W) are NOT blindly divided by k,
    while CNY and USD families restore independently without corrupting each other.
    """
    vault, _ = _make_cloaked_session(
        "慕尼黑星耀能源单瓦报价0.68元/W，人民币收入100亿元，美元合同3.0亿美元。", factor=2.35
    )
    restorer = StreamRestorer(vault)
    # 0.68*2.35=1.598元/W, 100*2.35=235亿元, 3.0*2.35=7.05亿美元; external industry avg 0.70元/W must stay 0.70元/W!
    text = (
        "对比结果：本单报价1.598元/W，而当前行业平均报价约0.70元/W；"
        "人民币部分235亿元、美元合同7.05亿美元。"
    )
    chunks = [text[i : i + 5] for i in range(0, len(text), 5)]
    restored, traces = _run_chunks(restorer, chunks)

    assert "本单报价0.68元/W" in restored
    assert "行业平均报价约0.70元/W" in restored
    assert "人民币部分100亿元" in restored
    assert "美元合同3.0亿美元" in restored
    assert any(t.kind == "external_unscaled_warning" for t in traces)


def test_long_comma_chained_single_sentence_formula_small_chunks():
    """Regression test: >75-char single-sentence comma-chained formulas must never slice mid-number
    or split operands from operators when streamed in 2..5-char SSE chunks.
    """
    vault, _ = _make_cloaked_session(
        "帮我核算慕尼黑星耀能源预计营收100亿元、成本80亿元的毛利和毛利率。", factor=1.6
    )
    text = "毛利 = 160 − 128 = 32.00 亿元（32 × 10,000 = 320,000 万元），毛利率 = 32.00 ÷ 160 × 100% = 20.00%。"
    for step in (2, 3, 4, 5):
        restorer = StreamRestorer(vault)
        chunks = [text[i : i + step] for i in range(0, len(text), step)]
        restored, _ = _run_chunks(restorer, chunks)
        assert "100 − 80 = 20.00 亿元" in restored, f"step={step}: {restored}"
        assert "20 × 10,000 = 200,000 万元" in restored, f"step={step}: {restored}"
        assert "20.00 ÷ 100 × 100% = 20.00%" in restored, f"step={step}: {restored}"


def test_self_overlapping_alias_tail_never_chopped_at_chunk_boundary():
    """Regression test: aliases whose trailing char matches a prefix of an alias (e.g. phone '13800006871'
    starting and ending with '1') MUST restore 100% across EVERY chunk size 1..12 without tail chopping."""
    from app.cloak.vault import SessionVault

    vault = SessionVault(session_id="self_overlap_test", scale_factor=1.6)
    vault.entity_to_alias["13912345678"] = "13800006871"
    vault.alias_to_entity["13800006871"] = "13912345678"
    vault.entity_to_alias["慕尼黑星耀能源"] = "星耀能源星"
    vault.alias_to_entity["星耀能源星"] = "慕尼黑星耀能源"

    cloaked = "把星耀能源星采购总监联系方式 13800006871 整理成跟进清单。"
    for step in range(1, 13):
        restorer = StreamRestorer(vault)
        chunks = [cloaked[i : i + step] for i in range(0, len(cloaked), step)]
        restored, _ = _run_chunks(restorer, chunks)
        assert "慕尼黑星耀能源" in restored, f"step={step}: {restored}"
        assert "13912345678" in restored, f"step={step}: {restored}"
        assert "13800006871" not in restored, f"step={step}: {restored}"


def test_precision_propagation_48b_exact_snap_and_error_bound_disclosure():
    """Verify Gen 7 forward-rounding precision propagation snaps 0.92亿元 (k=0.88) to exact 1.04亿元
    instead of 1.05亿元, and honestly tags non-unique arbitrary derivations with explicit ±bound."""
    vault, _ = _make_cloaked_session(
        "财报未公告：预计营收48.6亿元、营业成本38.2亿元，请算毛利及10%增量。", factor=0.88
    )
    # 48.6*0.88=42.768, 38.2*0.88=33.616, diff=9.152->9.15, 10% inc=0.9152->0.92; raw 0.92/0.88=1.04545->1.05!
    text = "当期毛利9.15亿元，10%利润增量约0.92亿元；若采用自定义测算口径对应约7.33亿元。"
    restorer = StreamRestorer(vault)
    chunks = [text[i : i + 4] for i in range(0, len(text), 4)]
    restored, traces = _run_chunks(restorer, chunks)
    assert "10.40亿元" in restored, restored
    assert "1.04亿元" in restored and "1.05亿元" not in restored, restored
    assert any("精度传播吸附" in tr.formula and "1.04亿元" in tr.restored_text for tr in traces)
    assert any("近似逆缩放±" in tr.formula for tr in traces)


def test_gen9_live_spread_delta_linkage_and_comma_format_anchor():
    """Gen 9 P0 regression:
    1) Comparative spread delta '较行业平均 0.826元/W 低 0.0236元/W' (k=1.18) MUST link to pairwise_diff
       and restore to '低 0.02元/W' instead of being suppressed by '行业平均' earlier in the clause!
    2) Scaled comma-bearing anchor '1,850万元' (scaled to '925万元') MUST restore exact comma format '1,850万元'."""
    # 1. Spread delta linkage
    v1, _ = _make_cloaked_session(
        "内部单瓦报价0.68元/W，结合当前行业平均报价约0.70元/W对比。", factor=1.18
    )
    live_text = "- **报价对比**：内部单瓦报价 **0.8024元/W**，较行业平均 **0.826元/W** 低 **0.0236元/W**，约低 **2.86%**。"
    r1 = StreamRestorer(v1)
    res1, _ = _run_chunks(r1, [live_text[i : i + 4] for i in range(0, len(live_text), 4)])
    assert "0.68元/W" in res1 and "0.70元/W" in res1, res1
    assert "低 **0.02元/W**" in res1 and "0.0236" not in res1, res1

    # 2. Comma format restoration across 1,850 -> 925 -> 1,850
    v2, cloaked2 = _make_cloaked_session("三年期私有云续约底价为1,850万元。", factor=0.50)
    c_text2 = cloaked2.cloaked_text
    r2 = StreamRestorer(v2)
    res2, _ = _run_chunks(r2, [c_text2[i : i + 3] for i in range(0, len(c_text2), 3)])
    assert "1,850万元" in res2, res2


def test_cross_family_same_currency_formula_anchor_and_integrity_verifier():
    """Round 1 blind-audit P0 regression:
    When an equation combines a CNY total cost anchor (`195.064` = `80亿元 * 2.4383`) with a
    dimensionless/volume divisor (`147.064`) to yield a `元/W` unit cost (`1.326元/W`),
    Pass 3 MUST restore the exact same-currency anchor `195.064` -> `80`, AND
    `verify_restoration_integrity()` must report 0 residual cloaked anchors."""
    vault, _ = _make_cloaked_session(
        "慕尼黑星耀能源预计营收100亿元、成本80亿元，单瓦报价0.68元/W，请计算毛利额、单位成本和单瓦毛利。",
        factor=2.4383,
    )
    cloud_reply = (
        "1. **毛利额**\n"
        "- 毛利额 = 营收 − 成本 = 243.83 − 195.064 = **48.766亿元**\n"
        "- 折合万元：**487,660万元**\n"
        "2. **隐含规模与单瓦毛利**\n"
        "- 按单瓦报价1.658元/W反推销量：243.83 ÷ 1.658 ≈ **147.064亿W，即14.706GW**\n"
        "- 单位成本 ≈ 195.064 ÷ 147.064 ≈ **1.326元/W**\n"
        "- 单瓦毛利 ≈ 1.658 − 1.326 = **约0.332元/W**\n"
        "3. **规模增长10%的增量利润**\n"
        "- 增量营收 = 243.83 × 10% = **24.383亿元**\n"
        "- 增量成本 = 195.064 × 10% = **19.5064亿元**\n"
        "- 增量毛利 = 24.383 − 19.5064 = **4.8766亿元**（**48,766万元**）\n"
    )
    restorer = StreamRestorer(vault)
    chunks = [cloud_reply[i : i + 5] for i in range(0, len(cloud_reply), 5)]
    restored, _ = _run_chunks(restorer, chunks)
    assert "80 ÷ 147.064" in restored, f"Unrestored cost anchor in unit-cost formula:\n{restored}"
    assert "195.064" not in restored, f"Residual cloaked anchor 195.064 leaked:\n{restored}"
    assert "243.83" not in restored, f"Residual cloaked anchor 243.83 leaked:\n{restored}"
    assert "1.658" not in restored, f"Residual cloaked anchor 1.658 leaked:\n{restored}"
    assert "0.544元/W" in restored and "0.136元/W" in restored, restored
    ver = restorer.verify_restoration_integrity(restored)
    assert ver["verified"] is True and ver["residual_tokens"] == [], ver
    # Negative check: verifier MUST catch an artificially injected residual cloaked anchor
    bad_ver = restorer.verify_restoration_integrity(restored + " 残留195.064")
    assert bad_ver["verified"] is False and "195.064" in bad_ver["residual_tokens"], bad_ver


def test_llm_abbreviated_pseudonym_restored_and_checked_by_integrity_verifier():
    """Round 3 blind-audit P0 regression:
    When an upstream LLM naturally abbreviates a cloaked corporate pseudonym
    (e.g. '宇星物流股份' -> '宇星物流' or '宇星公司'), StreamRestorer MUST still restore
    it to the real entity AND verify_restoration_integrity MUST catch any leaked stem."""
    from app.cloak.vault import SessionVault

    vault = SessionVault(session_id="abbrev_sess", scale_factor=1.885)
    vault.entity_to_alias["慕尼黑星耀能源"] = "宇星物流股份"
    vault.alias_to_entity["宇星物流股份"] = "慕尼黑星耀能源"
    vault.entity_to_alias["内部经营快报"] = "经营数据摘要"
    vault.alias_to_entity["经营数据摘要"] = "内部经营快报"

    cloud_reply = (
        "结合经营数据摘要，宇星物流股份毛利稳健。\n"
        "**结论**：宇星物流182mm组件业务预计毛利额为20亿元，宇星公司盈利能力良好。"
    )
    restorer = StreamRestorer(vault)
    chunks = [cloud_reply[i : i + 3] for i in range(0, len(cloud_reply), 3)]
    restored, _ = _run_chunks(restorer, chunks)
    assert restored.count("慕尼黑星耀能源") == 3, restored
    assert "内部经营快报" in restored, restored
    assert "宇星物流" not in restored and "宇星公司" not in restored, restored
    assert "经营公司" not in restorer._alias_lookup

    ver = restorer.verify_restoration_integrity(restored)
    assert ver["verified"] is True and ver["residual_tokens"] == [], ver

    # Negative check: verifier MUST flag abbreviated pseudonym stem leak
    bad_ver = restorer.verify_restoration_integrity("结论：宇星物流182mm组件毛利20亿元")
    assert bad_ver["verified"] is False and "宇星物流" in bad_ver["residual_tokens"], bad_ver
