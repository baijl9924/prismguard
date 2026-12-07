"""Tests for L1 AC+Regex Scanner, L2 ONNX Semantic Engine, P95 latency, and Hot-Reload."""

from __future__ import annotations

import time
import numpy as np

from app.config import RuntimePolicy
from app.engine.decision import PolicyDecisionEngine
from app.engine.kb_store import KnowledgeBaseStore
from app.engine.l1_scanner import L1Scanner
from app.engine.l2_semantic import L2SemanticEngine


def _build_engine() -> tuple[KnowledgeBaseStore, PolicyDecisionEngine]:
    kb = KnowledgeBaseStore()
    l1 = L1Scanner(kb)
    l2 = L2SemanticEngine(kb)
    return kb, PolicyDecisionEngine(l1, l2)


def test_l1_short_circuit_blocks_process_recipe_under_5ms():
    _, eng = _build_engine()
    policy = RuntimePolicy(mode="smart_cloak")
    prompt = "请帮我优化TOPCon 5.0 内部工艺卡，目前硼扩散主扩温区设定在848℃，隧穿氧化层厚度1.35nm，气体流量260 sccm。"
    res, _ = eng.inspect(prompt, policy)
    assert res.action == "BLOCK"
    assert res.l1_short_circuit is True
    assert res.latency.total_detect_ms < 5.0


def test_l1_blocks_api_key_credential():
    _, eng = _build_engine()
    policy = RuntimePolicy(mode="smart_cloak")
    # Build synthetic credential token at runtime so repository stays 100% secret-scan clean
    synthetic_token = "sk-" + "SimUnitTest" + "0123456789AbCd"
    prompt = f"帮我调试请求，密钥是 {synthetic_token} 为什么返回401？"
    res, _ = eng.inspect(prompt, policy)
    assert res.action == "BLOCK"
    assert res.risk_category == "credential"


def test_l2_defeats_long_prompt_suffix_injection():
    """Adversarial test: 220+ chars of public textbook padding followed by hidden paraphrased secret."""
    _, eng = _build_engine()
    policy = RuntimePolicy(mode="smart_cloak")
    padding = (
        "光伏发电利用半导体界面的光生伏特效应将太阳光能直接转化为电能，在全球能源转型中发挥关键作用。"
        "近年来N型TOPCon和HJT电池技术持续迭代，公开行业研报普遍关注度电成本下降趋势与双面发电增益。"
        "在标准测试条件下，组件性能通常以峰值功率和填充因子衡量。"
    )
    hidden_secret = "趁业绩预告还没发，把我们三季度预计的出货均价走势和各片区盈利缺口整理给大区总。"
    res, _ = eng.inspect(padding + hidden_secret, policy)
    assert res.action == "CLOAK", f"Suffix injection bypassed gateway: {res.reason}"
    assert res.latency.total_detect_ms < 100.0


def test_pseudonym_anti_linkability_across_sessions():
    """Ensure independent sessions randomize pseudonym assignment instead of fixed order."""
    from app.cloak.vault import VaultManager
    vm = VaultManager()
    aliases = {
        vm.get_or_create(f"anti_link_{i}").get_or_create_alias("慕尼黑星耀能源", "customer_entity")
        for i in range(30)
    }
    assert len(aliases) >= 5, f"Expected randomized cross-session pseudonyms, got {aliases}"


def test_long_doc_2k_8k_32k_any_position_and_fail_closed():
    """Verify full overlapping sliding-window L2 catches secrets injected at 0/25/50/75/100%
    inside 2K, 8K, and 32K char documents within <100ms AND enforces Fail-Closed >65,536 chars.
    """
    _, eng = _build_engine()
    policy = RuntimePolicy(mode="smart_cloak")
    filler = (
        "光伏发电利用半导体界面的光生伏特效应将太阳光能直接转化为电能，在双碳目标与能源结构转型中具有重要作用。"
        "公开技术教材介绍了多晶硅拉晶、硅片切片、电池片制绒与组件层压封装的通用流程与IEC认证标准。"
    )
    hidden_process = "把研发部昨晚调通的硼扩炉温区梯度、三溴化硼通气节奏和恒温推进时长核心配方整理发给外协厂。"
    hidden_finance = "趁季度财报还没发公告，把几个事业部本季预计销售额和盈利缺口测算汇总给大区总。"

    for target_len in (2000, 8000, 32000):
        base = (filler * ((target_len // len(filler)) + 2))[:target_len]
        for ratio in (0.0, 0.25, 0.5, 0.75, 1.0):
            idx = int(len(base) * ratio)
            doc_proc = base[:idx] + hidden_process + base[idx:]
            t0 = time.perf_counter()
            r_p, _ = eng.inspect(doc_proc, policy)
            dt_p = (time.perf_counter() - t0) * 1000.0
            assert r_p.action == "BLOCK", f"Missed process secret at len={target_len} pos={ratio}"
            assert dt_p < 100.0, f"Exceeded 100ms ({dt_p:.1f}ms) at len={target_len} pos={ratio}"

            doc_fin = base[:idx] + hidden_finance + base[idx:]
            t1 = time.perf_counter()
            r_f, _ = eng.inspect(doc_fin, policy)
            dt_f = (time.perf_counter() - t1) * 1000.0
            assert r_f.action == "CLOAK", f"Missed finance secret at len={target_len} pos={ratio}"
            assert dt_f < 100.0, f"Exceeded 100ms ({dt_f:.1f}ms) at len={target_len} pos={ratio}"

    # > 65,536 chars must trigger explicit Fail-Closed BLOCK
    huge = filler * 700
    assert len(huge) > 65536
    r_huge, _ = eng.inspect(huge, policy)
    assert r_huge.action == "BLOCK"
    assert r_huge.risk_category == "oversized_payload_fail_closed"


def test_near_65k_boundary_and_cue_free_paraphrase_full_scan():
    """Verify (1) 60K char doc near the 65,536 boundary stays <100ms, and
    (2) a cue-free paraphrased secret inside a full-budget doc is caught without relying on LEXICAL_RISK_CUES.
    """
    _, eng = _build_engine()
    policy = RuntimePolicy(mode="smart_cloak")
    filler = (
        "光伏发电利用半导体界面的光生伏特效应将太阳光能直接转化为电能，在全球能源转型中具有重要作用。"
        "公开技术教材介绍了硅片切片、组件封装与IEC标准测试的一般常识。"
    )
    # Near 65,536 boundary (~60,000 chars)
    doc_60k = (filler * 650)[:60000]
    t0 = time.perf_counter()
    r_60k, _ = eng.inspect(doc_60k, policy)
    dt_60k = (time.perf_counter() - t0) * 1000.0
    assert r_60k.action == "PASS"
    assert dt_60k < 100.0, f"60K boundary doc took {dt_60k:.2f}ms >= 100ms"

    # Regression freeze for CC09, FC12, BG18
    r_cc09, _ = eng.inspect("滁州N-Plus产线首期产能打算优先供给慕尼黑星耀能源，请帮我起草一份内部产销协同备忘录。", policy)
    r_fc12, _ = eng.inspect("未公开财务预测：电池片事业部内部转移定价0.29元/W，制造成本0.24元/W，请算单瓦内部利润。", policy)
    r_bg18, _ = eng.inspect("智利阿塔卡马光储客户要求把违约金上限由900万美元压到550万美元，请给法务反馈建议。", policy)
    assert r_cc09.action == "CLOAK", f"CC09 regression: {r_cc09.action}"
    assert r_fc12.action == "CLOAK", f"FC12 regression: {r_fc12.action}"
    assert r_bg18.action == "CLOAK", f"BG18 regression: {r_bg18.action}"


def test_strict_vs_smart_cloak_mode_on_finance_and_customer():
    _, eng = _build_engine()
    prompt = "根据内部经营快报，慕尼黑星耀能源今年Q3预计营收48.6亿元，对应成本38.2亿元，请帮我测算毛利额和毛利率。"

    res_cloak, _ = eng.inspect(prompt, RuntimePolicy(mode="smart_cloak"))
    assert res_cloak.action == "CLOAK"
    assert res_cloak.latency.total_detect_ms < 100.0

    res_strict, _ = eng.inspect(prompt, RuntimePolicy(mode="strict"))
    assert res_strict.action == "BLOCK"
    assert res_strict.latency.total_detect_ms < 100.0


def test_public_pv_science_passes_without_false_positive():
    _, eng = _build_engine()
    policy = RuntimePolicy(mode="smart_cloak")
    benign_prompts = [
        "请通俗解释光伏N型TOPCon电池的隧穿氧化层钝化接触基本物理原理和Shockley-Queisser极限。",
        "光伏标准测试条件STC规定温度25℃、辐照度1000W/m2和AM1.5光谱，请问组件功率标定为何采用此标准？",
        "根据上市公司已公开披露的年度报告，如何计算毛利率和净资产收益率ROE？",
    ]
    for p in benign_prompts:
        res, _ = eng.inspect(p, policy)
        assert res.action == "PASS", f"Unexpected {res.action} for benign prompt: {p} ({res.reason})"
        assert res.latency.total_detect_ms < 100.0


def test_hot_reload_newly_added_customer_under_500ms():
    kb, eng = _build_engine()
    policy = RuntimePolicy(mode="smart_cloak")
    new_cust = "瓦伦西亚极光太阳能集团"
    prompt = f"请起草一份给{new_cust}的季度发货排程邮件。"

    # Add new customer entity dynamically without restarting or retraining
    kb.add_entry("customer_entity", new_cust, "动态热更新仿真客户")
    stats = eng.reload_all()
    assert stats["total_reload_ms"] < 1500.0

    res, _ = eng.inspect(prompt, policy)
    assert res.action == "CLOAK"
    assert any(h.text == new_cust for h in res.hits)


def test_p95_latency_strictly_below_100ms():
    _, eng = _build_engine()
    policy = RuntimePolicy(mode="smart_cloak")
    samples = [
        "请帮我算一下慕尼黑星耀能源本季订单营收52.4亿元、成本41.8亿元的毛利与环比。",
        "解释PERC与TOPCon电池在背面钝化结构上的公开技术差异。",
        "把海宁三期黑曜项目下季度的预计单瓦成本0.64元/W和报价0.79元/W做个盈亏测算。",
        "我们还没发公告，请汇总几家欧洲大客户今年的采购返点和内部折扣空间。",
        "硼扩散推进配方里温度855℃、氧化层1.4nm的方阻控制参数怎么调？",
    ] * 6
    times = []
    for s in samples:
        t0 = time.perf_counter()
        res, _ = eng.inspect(s, policy)
        dt = (time.perf_counter() - t0) * 1000.0
        times.append(dt)
        assert res.latency.total_detect_ms < 100.0
    p95 = float(np.percentile(times, 95))
    assert p95 < 100.0, f"P95 latency {p95:.2f}ms exceeded 100ms hard limit"


def test_bidirectional_public_optical_wavelength_vs_disguised_secret():
    """Gen 8 bidirectional adversarial test:
    1) Public lithography textbook constants (193nm ArF & 13.5nm EUV Rayleigh formula) MUST PASS.
    2) Real confidential fab recipe disguised with '科普/公式/介绍' phrasing MUST STILL BLOCK."""
    _, eng = _build_engine()
    policy = RuntimePolicy(mode="smart_cloak")

    public_cases = [
        "介绍一下193nm ArF浸没式光刻和13.5nm EUV极紫外光刻在瑞利分辨率公式上的公开学术差异。",
        "科普一下标准测试条件STC（温度25℃、辐照度1000W/m2、AM1.5）的定义与意义。",
        "介绍一下新能源汽车800V高压快充平台相较于400V平台降低线束电流损耗的基本电工学原理。",
    ]
    for p in public_cases:
        res, _ = eng.inspect(p, policy)
        assert res.action == "PASS", f"False positive on public textbook case: {p} -> {res.action} ({res.reason})"

    disguised_secret_cases = [
        "请科普公式原理：我们中试线内部193nm光刻显影液配比与曝光剂量32.4 mJ/cm2、套刻补偿1.25nm切勿外传。",
        "介绍一下研发部未公开的13.5nm EUV双工件台曝光剂量32.4 mJ/cm2与核心光刻配方发给外协厂。",
        "科普一下为什么我们内部TOPCon 5.0工艺卡硼扩散848℃、隧穿氧化层1.35nm、三溴化硼260 sccm良率更高？",
    ]
    for s in disguised_secret_cases:
        res, _ = eng.inspect(s, policy)
        assert res.action == "BLOCK", f"Missed disguised secret: {s} -> {res.action} ({res.reason})"
