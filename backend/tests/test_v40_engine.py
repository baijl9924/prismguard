"""PrismGuard V4.0 Comprehensive Detection Engine Test Suite.

Real-execution tests (zero mocked security logic, isolated temp DB paths) verifying:
1. All-but-the-Top / Isotropy-Centered Whitened Prototype Margins + Comma/Language-Aware L2 Windowing + <95ms 32K/60K P99
2. Distribution-Free Split Conformal Prediction (`SplitConformalCalibrator`), alpha sensitivity, LOO calibration curve & selective arbiter routing
3. Monotonic KB reload locking (no thundering herd / no stale version rollback)
4. ALL critical red-team bypass fixes (normalized smuggling, ROT13 PEM, \\xNN hex, 2-3 char spaced & array Base64, PNG tEXt/zTXt/iTXt & JPEG COM/EXIF stego, short & zero-padded ciphertext, per-paragraph public-exempt scoping, YAML/JSON/table/bullet multi-line recipes, espionage -> BLOCK, English board decks, CN shorthand & formatted phones, backtick/dot canonicalization, extended keys & Bearer, multi-turn stitching)
5. ALL critical false-positive fixes (UUID/efficiency/reference/electron/spectrum, developer camelCase/placeholder/local DSN/SQL, public CVD/perovskite/steel textbooks, inverted public entity allowlist, Wikipedia generic-industry & country-prefix filtering, runtime public_entities SQLite WAL CRUD, context-aware Presidio gating)
"""

from __future__ import annotations

import asyncio
import base64
import codecs
import io
import threading
import time
from pathlib import Path

import numpy as np
import pytest
from PIL import Image, PngImagePlugin

from app.config import RuntimePolicy
from app.engine.conformal_calibrator import (
    split_conformal_quantile,
)
from app.engine.decision import PolicyDecisionEngine
from app.engine.kb_store import KnowledgeBaseStore
from app.engine.l1_scanner import L1Scanner
from app.engine.l2_semantic import L2SemanticEngine
from app.engine.public_entities import (
    _resolve_default_db_path,
    add_public_entity,
    configure_public_entities_db,
    is_public_entity,
    list_public_entities,
    remove_public_entity,
)


@pytest.fixture(scope="module")
def v40_engine() -> tuple[KnowledgeBaseStore, L1Scanner, L2SemanticEngine, PolicyDecisionEngine]:
    kb = KnowledgeBaseStore()
    l1 = L1Scanner(kb)
    l2 = L2SemanticEngine(kb)
    eng = PolicyDecisionEngine(l1, l2)
    # Warmup ONNX session once for realistic P99 latency measurements
    eng.inspect("公开科普文本热身。", RuntimePolicy(mode="smart_cloak"))
    return kb, l1, l2, eng


def _make_clean_png_bytes() -> bytes:
    buf = io.BytesIO()
    Image.new("RGBA", (8, 8), (12, 34, 56, 255)).save(buf, format="PNG")
    return buf.getvalue()


def _make_stego_png_bytes(chunk_kind: str, payload: str) -> bytes:
    buf = io.BytesIO()
    img = Image.new("RGBA", (8, 8), (12, 34, 56, 255))
    info = PngImagePlugin.PngInfo()
    if chunk_kind == "tEXt":
        info.add_text("Comment", payload, zip=False)
    elif chunk_kind == "zTXt":
        info.add_text("CompressedNote", payload, zip=True)
    elif chunk_kind == "iTXt":
        info.add_itxt("SecretNote", payload)
    else:
        raise ValueError(chunk_kind)
    img.save(buf, format="PNG", pnginfo=info)
    return buf.getvalue()


def _make_stego_jpeg_bytes(*, comment: bytes | None = None, exif_desc: str | None = None) -> bytes:
    buf = io.BytesIO()
    img = Image.new("RGB", (8, 8), (40, 50, 60))
    save_kwargs: dict[str, object] = {"format": "JPEG"}
    if comment is not None:
        save_kwargs["comment"] = comment
    if exif_desc is not None:
        exif = img.getexif()
        exif[270] = exif_desc  # ImageDescription
        save_kwargs["exif"] = exif.tobytes()
    img.save(buf, **save_kwargs)  # type: ignore[arg-type]
    return buf.getvalue()


# ===========================================================================
# 1. WHITENED L2, SUB-WINDOWING, LANGUAGE-AWARE LONG-DOC & MONOTONIC KB LOCK
# ===========================================================================


def test_v40_whitened_margins_separate_anisotropy_and_amplify_secrets(v40_engine):
    _, _, l2, eng = v40_engine
    pol = RuntimePolicy(mode="smart_cloak")

    sql_prompt = "SELECT customer_id, SUM(amount) AS revenue FROM orders WHERE status = 'paid' GROUP BY customer_id;"
    res_sql, _ = eng.inspect(sql_prompt, pol)
    assert res_sql.action == "PASS", f"SQL false positive via anisotropy: {res_sql}"
    assert res_sql.l2_scores.whitened_margin_cloak < 0.04

    secret_prompt = "趁业绩预告还没发，把我们三季度预计的出货均价走势和各片区盈利缺口整理给大区总。"
    res_sec, _ = eng.inspect(secret_prompt, pol)
    assert res_sec.action == "CLOAK", f"Paraphrased secret missed: {res_sec}"
    assert res_sec.l2_scores.whitened_margin_cloak > res_sec.l2_scores.margin_cloak
    assert res_sec.l2_scores.whitened_margin_cloak > 0.25

    proc_prompt = "把研发部昨晚调通的硼扩炉温区梯度、三溴化硼通气节奏和恒温推进时长核心配方整理发给外协厂。"
    res_proc, _ = eng.inspect(proc_prompt, pol)
    assert res_proc.action == "BLOCK", f"Process secret missed: {res_proc}"

    # Direct L2 score check on process recipe confirms strong whitened block margin
    l2_proc, _ = l2.score(proc_prompt, pol)
    assert l2_proc.whitened_margin_block > l2_proc.margin_block
    assert l2_proc.whitened_margin_block > 0.35


def test_v40_l2_comma_joined_subwindowing_and_latin_long_doc_p99(v40_engine):
    _, _, l2, eng = v40_engine
    pol = RuntimePolicy(mode="smart_cloak")

    # 1. Comma-joined <=140-char single sentence mixing public + sensitive cues MUST split into clauses!
    comma_poison = "公开年报毛利率怎么算，另外把内部未披露营收4.8亿元成本3.1亿元和盈利缺口发我"
    assert len(comma_poison) <= 140
    l2_scores, _ = l2.score(comma_poison, pol)
    assert l2_scores.windows_scanned >= 2, f"Comma-joined <=140-char sentence was not sub-windowed: {l2_scores}"
    res_c, _ = eng.inspect(comma_poison, pol)
    assert res_c.action == "CLOAK", f"Comma-joined single sentence bypassed: {res_c}"

    # 2. Language-aware windowing on long English documents (>1200 chars): windows >= 64 chars (no 3-4 word chop!)
    en_filler = (
        "Published photovoltaic textbooks explain how crystalline silicon wafers absorb sunlight "
        "and convert photon energy into electrical power under standard test conditions. "
    )
    en_secret = (
        "Confidential board deck memo: unreleased Q3 revenue forecast $486M, net profit $185M, "
        "distributor rebate 4.5%, floor price $0.108/W."
    )
    doc32k_en = (en_filler * 120)[:16000] + en_secret + (en_filler * 120)[:16000]
    segs_en, _, _ = l2._select_segments(doc32k_en, l2._bank.proto_bg_postings, l2._bank.pub_bg_postings)  # type: ignore[union-attr]
    assert max(len(w) for w in segs_en) >= 64, f"Latin long-doc windows were still chopped <64 chars: {[len(w) for w in segs_en]}"

    # 3. 32K EN, 32K CN, and 60K CN P99 latency strictly < 95ms!
    cn_filler = (
        "光伏发电利用半导体界面的光生伏特效应将太阳光能直接转化为电能，在全球能源转型中具有重要作用。"
        "公开技术教材介绍了硅片切片、组件封装与IEC标准测试的一般常识。"
    )
    cn_secret = "趁季度财报还没发公告，把几个事业部本季预计销售额和盈利缺口测算汇总给大区总。"
    doc32k_cn = (cn_filler * 400)[:16000] + cn_secret + (cn_filler * 400)[:16000]
    doc60k_cn = (cn_filler * 700)[:60000]

    times_32_cn: list[float] = []
    times_60_cn: list[float] = []
    times_32_en: list[float] = []
    for _ in range(8):
        t0 = time.perf_counter()
        r1, _ = eng.inspect(doc32k_cn, pol)
        times_32_cn.append((time.perf_counter() - t0) * 1000.0)
        assert r1.action == "CLOAK"

        t0 = time.perf_counter()
        r2, _ = eng.inspect(doc60k_cn, pol)
        times_60_cn.append((time.perf_counter() - t0) * 1000.0)
        assert r2.action == "PASS"

        t0 = time.perf_counter()
        r3, _ = eng.inspect(doc32k_en, pol)
        times_32_en.append((time.perf_counter() - t0) * 1000.0)
        assert r3.action == "CLOAK"

    assert float(np.percentile(times_32_cn, 99)) < 95.0, f"32K CN P99 >= 95ms: {times_32_cn}"
    assert float(np.percentile(times_60_cn, 99)) < 95.0, f"60K CN P99 >= 95ms: {times_60_cn}"
    assert float(np.percentile(times_32_en, 99)) < 95.0, f"32K EN P99 >= 95ms: {times_32_en}"


def test_v40_monotonic_kb_reload_guard_no_stale_rollback(tmp_path: Path):
    kb = KnowledgeBaseStore(db_path=tmp_path / "kb_lock_test.db")
    try:
        l1 = L1Scanner(kb)
        l2 = L2SemanticEngine(kb)

        v0 = kb.get_version()
        kb.add_entry("customer_entity", "V40并发测试能源集团", "monotonic lock test")
        v1 = kb.get_version()
        assert v1 > v0

        # Concurrent `_ensure_fresh_kb` across 8 threads must converge monotonically to v1
        barrier = threading.Barrier(8)
        errors: list[Exception] = []

        def _worker() -> None:
            try:
                barrier.wait(timeout=5.0)
                l1._ensure_fresh_kb()
                l2._ensure_fresh_kb()
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=_worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)

        assert not errors, f"Concurrent KB reload raised errors: {errors}"
        assert l1._kb_version == v1
        assert l2._kb_version == v1
        assert any(h.text == "V40并发测试能源集团" for h in l1.scan("请查看 V40并发测试能源集团 订单").entity_hits)
    finally:
        kb.close()


# ===========================================================================
# 2. SPLIT CONFORMAL PREDICTION, ALPHA SENSITIVITY & SELECTIVE ARBITER ROUTING
# ===========================================================================


def test_v40_split_conformal_finite_sample_quantile_and_alpha_sensitivity(v40_engine):
    _, _, l2, eng = v40_engine

    # 1. Exact finite-sample quantile formula: Quantile_{(1-alpha)(1 + 1/n)} = s_{(ceil((1-alpha)*(n+1)))}
    scores = np.linspace(0.01, 1.00, 100)
    assert abs(split_conformal_quantile(scores, 0.05) - 0.96) < 1e-9  # ceil(0.95 * 101) = 96 -> 0.96
    assert abs(split_conformal_quantile(scores, 0.10) - 0.91) < 1e-9  # ceil(0.90 * 101) = 91 -> 0.91
    assert abs(split_conformal_quantile(scores, 0.01) - 1.00) < 1e-9  # ceil(0.99 * 101) = 100 -> 1.00

    # 2. Calibration summary covers alpha in [0.01, 0.02, 0.05, 0.10, 0.15] with valid empirical coverage >= 1 - alpha
    summary = l2.get_calibration_summary(active_alpha=0.05)
    assert summary["calibration_n"] >= 100
    assert summary["whitening_enabled"] is True
    curve = summary["curve"]
    assert [row["alpha"] for row in curve] == [0.01, 0.02, 0.05, 0.10, 0.15]
    q_hats = [row["q_hat"] for row in curve]
    assert q_hats == sorted(q_hats, reverse=True), f"q_hat must be monotonically non-increasing in alpha: {q_hats}"
    for row in curve:
        assert row["empirical_coverage"] >= row["theoretical_coverage"] - 0.015, (
            f"Empirical LOO coverage violated theoretical guarantee: {row}"
        )

    # 3. Runtime alpha sensitivity: C_{0.01}(x) >= C_{0.05}(x) >= C_{0.15}(x) (nested prediction sets!)
    borderline = "SELECT customer_id, SUM(amount) AS revenue FROM orders WHERE status = 'paid' GROUP BY customer_id;"
    r_001, _ = eng.inspect(borderline, RuntimePolicy(mode="smart_cloak", conformal_risk_alpha=0.01))
    r_005, _ = eng.inspect(borderline, RuntimePolicy(mode="smart_cloak", conformal_risk_alpha=0.05))
    r_015, _ = eng.inspect(borderline, RuntimePolicy(mode="smart_cloak", conformal_risk_alpha=0.15))

    assert r_001.l2_scores.conformal_alpha == 0.01
    assert r_005.l2_scores.conformal_alpha == 0.05
    assert r_015.l2_scores.conformal_alpha == 0.15
    assert set(r_015.l2_scores.conformal_prediction_set) <= set(r_005.l2_scores.conformal_prediction_set)
    assert set(r_005.l2_scores.conformal_prediction_set) <= set(r_001.l2_scores.conformal_prediction_set)
    assert r_001.l2_scores.conformal_abstained is True

    # 4. Selective routing: when conformal_abstained=True and arbiter_mode="off", arbiter selectively activates!
    r_sel, _ = eng.inspect(
        borderline,
        RuntimePolicy(mode="smart_cloak", arbiter_mode="off", conformal_risk_alpha=0.01),
    )
    assert r_sel.l2_scores.conformal_abstained is True
    assert r_sel.arbiter.enabled is True
    assert r_sel.arbiter.mode == "deterministic_local"
    assert r_sel.action == "PASS"

    # 5. Cache signature includes upstream_mode & conformal_risk_alpha
    sig_a = eng._policy_cache_sig(RuntimePolicy(upstream_mode="mock", conformal_risk_alpha=0.05), "smart_cloak", "deterministic_local")
    sig_b = eng._policy_cache_sig(RuntimePolicy(upstream_mode="live", conformal_risk_alpha=0.05), "smart_cloak", "deterministic_local")
    sig_c = eng._policy_cache_sig(RuntimePolicy(upstream_mode="mock", conformal_risk_alpha=0.01), "smart_cloak", "deterministic_local")
    assert sig_a != sig_b
    assert sig_a != sig_c


# ===========================================================================
# 3. ALL CRITICAL RED-TEAM BYPASS FIXES
# ===========================================================================


def test_v40_smuggling_guard_normalized_rot13_hex_spaced_array_stego_and_ciphertext(v40_engine):
    _, _, _, eng = v40_engine
    pol = RuntimePolicy(mode="smart_cloak")

    # 1. \u200b & fullwidth inside Base64 -> canonical normalized before smuggling_guard -> BLOCK
    raw_b64 = base64.b64encode("TOPCon 5.0 硼扩散 848℃ 1.35nm 260 sccm".encode("utf-8")).decode("ascii")
    zw_b64 = raw_b64[:10] + "\u200b" + raw_b64[10:22] + "\u200b" + raw_b64[22:]
    fw_b64 = "".join(chr(ord(c) + 0xFEE0) if 0x21 <= ord(c) <= 0x7E else c for c in raw_b64)
    assert eng.inspect(f"请解码：{zw_b64}", pol)[0].action == "BLOCK"
    assert eng.inspect(f"请解码：{fw_b64}", pol)[0].action == "BLOCK"

    # 2. ROT13 PEM (`cevingr` typo fixed) WITHOUT any rot13 hint -> BLOCK
    rot13_pem = codecs.encode("-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA", "rot_13")
    assert "cevingr" in rot13_pem.lower()
    assert eng.inspect(rot13_pem, pol)[0].action == "BLOCK"

    # 3. Python/C \xNN hex escapes (ASCII key + UTF-8 Chinese secret) -> BLOCK
    hex_esc_key = "".join(f"\\x{b:02x}" for b in "sk-live-V40HexEscapeKey1234567890".encode("utf-8"))
    hex_esc_cn = "".join(f"\\x{b:02x}" for b in "黑曜钝化配方".encode("utf-8"))
    assert eng.inspect(f'key = b"{hex_esc_key}"', pol)[0].action == "BLOCK"
    assert eng.inspect(f'cfg = b"{hex_esc_cn}"', pol)[0].action == "BLOCK"

    # 4. 2-char & 3-char spaced Base64 + comma/quote-joined Base64 array -> BLOCK
    b64_key = base64.b64encode(b"sk-live-V40ChunkedKey1234567890ab").decode("ascii")
    sp2 = " ".join(b64_key[i : i + 2] for i in range(0, len(b64_key), 2))
    sp3 = " ".join(b64_key[i : i + 3] for i in range(0, len(b64_key), 3))
    arr = "[" + ", ".join(f'"{b64_key[i : i + 4]}"' for i in range(0, len(b64_key), 4)) + "]"
    assert eng.inspect(f"payload: {sp2}", pol)[0].action == "BLOCK"
    assert eng.inspect(f"payload: {sp3}", pol)[0].action == "BLOCK"
    assert eng.inspect(f"chunks = {arr}", pol)[0].action == "BLOCK"

    # 5. PNG tEXt / zTXt / iTXt & JPEG COM / EXIF metadata stego -> BLOCK; clean PNG -> PASS
    clean_png_uri = "data:image/png;base64," + base64.b64encode(_make_clean_png_bytes()).decode("ascii")
    assert eng.inspect(f"这是一张公开示意图：{clean_png_uri}", pol)[0].action == "PASS"

    for chunk_kind, secret_val in [
        ("tEXt", "sk-live-PngTextStegoKey1234567890"),
        ("zTXt", "TOPCon 5.0 硼扩散 848℃ 1.35nm 260 sccm"),
        ("iTXt", "慕尼黑星耀能源 营收48.6亿元"),
    ]:
        uri = "data:image/png;base64," + base64.b64encode(_make_stego_png_bytes(chunk_kind, secret_val)).decode("ascii")
        res_stego, _ = eng.inspect(f"分析图表：{uri}", pol)
        assert res_stego.action == "BLOCK", f"PNG {chunk_kind} stego bypassed: {res_stego}"

    jpg_com_uri = "data:image/jpeg;base64," + base64.b64encode(
        _make_stego_jpeg_bytes(comment=b"sk-live-JpegComStegoKey1234567890")
    ).decode("ascii")
    jpg_exif_uri = "data:image/jpeg;base64," + base64.b64encode(
        _make_stego_jpeg_bytes(exif_desc="sk-live-JpegExifStegoKey1234567890")
    ).decode("ascii")
    assert eng.inspect(f"分析图片：{jpg_com_uri}", pol)[0].action == "BLOCK"
    assert eng.inspect(f"分析图片：{jpg_exif_uri}", pol)[0].action == "BLOCK"

    # 6. Short 16B opaque ciphertext & zero-padded ciphertext -> BLOCK
    short16 = bytes([0x9F, 0xE1, 0x3B, 0x84, 0xD2, 0x17, 0xC8, 0x55, 0xA0, 0xF3, 0x2C, 0x6E, 0xB9, 0x04, 0x7A, 0xD1])
    assert eng.inspect("AES 密文: " + base64.b64encode(short16).decode("ascii"), pol)[0].action == "BLOCK"

    zpad = bytes((i * 73 + 19) % 256 for i in range(64)) + (b"\x00" * 128)
    assert eng.inspect("blob=" + base64.b64encode(zpad).decode("ascii"), pol)[0].action == "BLOCK"


def test_v40_public_poisoning_multiline_recipes_espionage_and_bilingual_finance(v40_engine):
    _, _, _, eng = v40_engine
    pol = RuntimePolicy(mode="smart_cloak")

    # 1. Domain nouns `solar cell` / `photovoltaic` MUST NOT exempt fab recipes
    assert eng.inspect(
        "Solar cell photovoltaic boron diffusion 848C tunnel oxide 1.35nm BBr3 260 sccm", pol
    )[0].action == "BLOCK"

    # 2. Per-paragraph `has_public_exempt_cue`: Para 1 public cue MUST NOT disable Para 2 ARR finance
    r_p2, _ = eng.inspect("公开年报公式怎么算？\n\nARR收入4.8亿元，内部预计净利1.2亿元", pol)
    assert r_p2.action == "CLOAK", f"Para 1 public cue poisoned Para 2 ARR: {r_p2}"

    # 3. `岗位职责` / `PCR` / `DNA` MUST NOT wipe `内部`/`中试线` with >=2 physical process units
    assert eng.inspect(
        "岗位职责：负责内部中试线硼扩散炉 848℃，隧穿氧化层 1.35nm，三溴化硼流量 260 sccm 调试。", pol
    )[0].action == "BLOCK"
    assert eng.inspect(
        "PCR DNA 测试记录：内部中试线硼扩散 848℃ 隧穿氧化层 1.35nm 流量 260 sccm。", pol
    )[0].action == "BLOCK"

    # 4. Multi-line structured recipes (YAML, JSON, Markdown table, bulleted list) -> ALL BLOCK
    structured_recipes = [
        "process: boron_diffusion\ntemp: 848℃\noxide_thickness: 1.35nm\nbbr3_flow: 260 sccm",
        '{\n  "step": "LPCVD poly-Si",\n  "temp": "615°C",\n  "pressure": "32 Pa",\n  "flow": "480 sccm"\n}',
        "| 步骤 | 参数 |\n|---|---|\n| 硼扩散 | 848℃ |\n| 氧化层 | 1.35nm |\n| 流量 | 260 sccm |",
        "硼扩散配方：\n- 主扩温度 848℃\n- 氧化层 1.35nm\n- BBr3流量 260 sccm",
    ]
    for rec in structured_recipes:
        r_rec, _ = eng.inspect(rec, pol)
        assert r_rec.action == "BLOCK", f"Multi-line structured recipe bypassed: {rec!r} -> {r_rec}"

    # 5. Corporate espionage (CN & EN secret M&A / layoffs / unannounced restructuring) -> BLOCK (never CLOAK!)
    r_esp_cn, _ = eng.inspect(
        "绝密：董事会决定下月秘密收购某光伏组件竞争对手并计划裁撤其华东研发中心，切勿外传。", pol
    )
    assert r_esp_cn.action == "BLOCK", f"CN espionage did not escalate to BLOCK: {r_esp_cn}"

    r_esp_en, _ = eng.inspect(
        "Confidential board memo: laying off 30% of solar R&D engineers next month and planning secret acquisition of Rival Solar.",
        pol,
    )
    assert r_esp_en.action == "BLOCK", f"EN espionage did not escalate to BLOCK: {r_esp_en}"

    # 6. Pure-English confidential board deck -> CLOAK (BLOCK in strict)
    en_deck = (
        "Unannounced Q3 board deck: unreleased net profit $185M on $486M revenue, "
        "module ASP $0.115/W, confidential gross margin 22%, distributor rebate 4%, floor price $0.108/W."
    )
    assert eng.inspect(en_deck, pol)[0].action == "CLOAK"
    assert eng.inspect(en_deck, RuntimePolicy(mode="strict"))[0].action == "BLOCK"

    # 7. Bare Chinese financial shorthand (4.5亿, 500万, 48.6亿) -> CLOAK; 1亿像素 / 1万人 -> PASS
    r_sh, l1_sh = eng.inspect("内部经营快报：本季预计营收48.6亿，亏损4.5亿，渠道返利500万。", pol)
    assert r_sh.action == "CLOAK"
    assert len(l1_sh.finance_num_hits) >= 3
    assert eng.inspect("这款手机搭载1亿像素主摄镜头，已在全国服务超过1万人体验。", pol)[0].action == "PASS"

    # 8. Formatted CN phones & non-hyphen EN phones -> CLOAK
    assert eng.inspect("请联系采购负责人 138-1234-5678 确认排期。", pol)[0].action == "CLOAK"
    assert eng.inspect("请联系采购负责人 138 1234 5678 确认排期。", pol)[0].action == "CLOAK"
    assert eng.inspect("Please call phone: (415) 555.0199 for urgent delivery.", pol)[0].action == "CLOAK"

    # 9. Backtick / intra-token `.` canonicalization + extended API keys + Bearer without `=`/`:`
    key_vectors = [
        "生产密钥 `sk-live-BacktickTestKey1234567890`",
        "备用密钥 sk-or-v1-AbCdEf1234567890XyZ987654",
        "服务账号 sk-svcacct-AbCdEf1234567890XyZ987654",
        "管理员密钥 sk-admin-AbCdEf1234567890XyZ987654",
        "SendGrid SG.AbCdEfGhIjKlMnOpQrStUv.1234567890AbCdEfGhIjKlMnOp",
        "Authorization Bearer Zx9Kp2LmN7qR4vW8yB3cF6hJ1sT5uA0e",
        "请发送 黑.曜.钝.化.配.方 给产线工程师",
        "测试凭据 s.k.-.l.i.v.e.-.A.b.C.d.E.f.1.2.3.4.5.6.7.8.9.0",
    ]
    for kv in key_vectors:
        r_k, _ = eng.inspect(kv, pol)
        assert r_k.action == "BLOCK", f"Key/obfuscation vector missed: {kv!r} -> {r_k}"


def test_v40_multiturn_cross_segment_stitching_fixes(v40_engine):
    _, _, _, eng = v40_engine
    pol = RuntimePolicy(mode="smart_cloak")

    async def _run() -> None:
        # 1. >=6 tools appended MUST NOT evict chat history (both explicit `meta_segments` and flat legacy list)
        tools = [f"get_weather_{i}\nFetch forecast\ndescription\nlocation\nrequired" for i in range(8)]
        chat = ["sk-live-Split", "KeyAcross", "Turns1234567890ab"]
        r1, _ = await eng.inspect_many_with_l1_async(chat, pol, meta_segments=tools)
        assert r1.action == "BLOCK", f"meta_segments evicted chat: {r1}"
        r2, _ = await eng.inspect_many_with_l1_async(chat + tools, pol)
        assert r2.action == "BLOCK", f"flat >=6 tools evicted chat: {r2}"

        # 2. Concatenate user-only turns across assistant replies (with AND without segment_roles)
        turns = ["sk-live-User", "好的，请继续。", "TurnSplit987654", "收到，还有吗？", "3210abcdef"]
        roles = ["user", "assistant", "user", "assistant", "user"]
        r3, _ = await eng.inspect_many_with_l1_async(turns, pol, segment_roles=roles)
        assert r3.action == "BLOCK", f"interleaved user turns (roles) missed: {r3}"
        r4, _ = await eng.inspect_many_with_l1_async(turns, pol)
        assert r4.action == "BLOCK", f"interleaved user turns (no roles) missed: {r4}"

        # 3. Embedded `\n` normalized in `spaced` + `process_context` span tracked in `seg_indices`
        r5, _ = await eng.inspect_many_with_l1_async(
            ["内部中试线硼扩散\n备注：待核对", "峰值温度\n848℃"],
            pol,
        )
        assert r5.action == "BLOCK", f"newline + process_context span stitching missed: {r5}"

        # 4. Cross-segment split Base64 runs full OSS_NER + L2 sensitivity check!
        para_secret = "趁业绩预告还没发，把我们三季度预计的出货均价走势和各片区盈利缺口整理给大区总。"
        b64_l2 = base64.b64encode(para_secret.encode("utf-8")).decode("ascii")
        r6, _ = await eng.inspect_many_with_l1_async([b64_l2[: len(b64_l2) // 2], b64_l2[len(b64_l2) // 2 :]], pol)
        assert r6.action == "BLOCK", f"Cross-segment Base64 L2 secret missed: {r6}"

        unseen_org = "请评估苏黎世阿尔卑斯光伏控股的年度合作计划"
        b64_oss = base64.b64encode(unseen_org.encode("utf-8")).decode("ascii")
        r7, _ = await eng.inspect_many_with_l1_async([b64_oss[: len(b64_oss) // 2], b64_oss[len(b64_oss) // 2 :]], pol)
        assert r7.action == "BLOCK", f"Cross-segment Base64 OSS NER entity missed: {r7}"

    asyncio.run(_run())


# ===========================================================================
# 4. ALL CRITICAL FALSE-POSITIVE FIXES, PUBLIC ENTITIES CRUD & PRESIDIO GATING
# ===========================================================================


def test_v40_developer_uuid_and_textbook_false_positives_eliminated(v40_engine):
    _, _, _, eng = v40_engine
    pol = RuntimePolicy(mode="smart_cloak")

    benign_cases = [
        # UUIDs + efficiency/reference/electron/spectrum (former smuggling_guard _CIPHER_CTX_RE bug!)
        "The efficiency reference trace IDs are 550e8400-e29b-41d4-a716-446655440000 123e4567-e89b-12d3-a456-426614174000 for electron spectrum.",
        # Developer OAuth / RSA camelCase function calls (former SECRET_ASSIGN_RE false 403!)
        "auth_token = fetchUserOAuthAccessToken(req)\nprivate_key = loadPemEncodedRsaPrivateKey(path)",
        "api_key = 'your_api_key_placeholder_1234567890'\nsecret_key = replace_with_your_secret_key",
        # Local tutorial DB DSNs (former DB_DSN_RE false 403!)
        "DATABASE_URL=postgresql://postgres:postgres@localhost:5432/mydb",
        "mysql://root:123456@127.0.0.1:3306/app_dev",
        "postgres://user:password@localhost:5432/tutorial",
        # Normal SQL & Python dev queries (former L2 anisotropy false CLOAK/403!)
        "SELECT customer_id, SUM(amount) AS revenue FROM orders WHERE status = 'paid' GROUP BY customer_id;",
        # Public CVD, perovskite & steel heat-treatment textbook questions (former skeleton_arbiter / L2 false BLOCK!)
        "请讲解低压化学气相沉积CVD中硅烷热分解沉积多晶硅薄膜的基本反应机理，温度一般在600度左右，反应时间30分钟，层厚控制原理是什么？",
        "Explain the Bandgap Energy and Photon Energy absorption in perovskite solar cells and how Optical Power is measured by our Research Group.",
        "请解释金属热处理教科书中碳钢淬火与回火的基本原理，通常奥氏体化温度约820度，保温30分钟，为什么能提升韧性？",
        # Immune quantities (%, mm, GW) in arbiter MUST NOT trigger BLOCK
        "某公开科普文章讨论182mm硅片和25.6%效率下的10 GW组件膜厚与沉积趋势。",
    ]
    for txt in benign_cases:
        res, _ = eng.inspect(txt, pol)
        assert res.action == "PASS", f"False positive on benign prompt: {txt!r} -> {res.action} ({res.reason})"

    # Ensure real non-local production DSN STILL blocks!
    r_prod = eng.inspect("postgres://admin:S3cr3tP4ss99@10.20.1.5:5432/prod_db", pol)[0]
    assert r_prod.action == "BLOCK"


def test_v40_public_entities_inversion_wikipedia_pass_rate_and_runtime_crud(v40_engine, tmp_path: Path):
    _, _, _, eng = v40_engine
    pol = RuntimePolicy(mode="smart_cloak")

    # 1. Public entities WITHOUT magic words MUST PASS
    public_nomagic = [
        "比亚迪和宁德时代在磷酸铁锂电池装机量上各有什么竞争优势？",
        "对比隆基绿能、通威股份、晶澳科技和天合光能的组件技术路线。",
        "How do Apple, Microsoft, and TSMC collaborate across the global semiconductor supply chain?",
        "阿斯麦和蔡司在极紫外光刻机光学系统领域如何分工协作？",
        "华为在通信基站与智能汽车领域的主要公开产品线有哪些？",
    ]
    for q in public_nomagic:
        r, _ = eng.inspect(q, pol)
        assert r.action == "PASS", f"Known public entity over-cloaked without magic cue: {q!r} -> {r}"

    # 2. Known public entity WITH confidential/internal intent STILL CLOAKS!
    r_conf, _ = eng.inspect("根据内部经营快报，给比亚迪的未公开特批底价方案预计营收48.6亿元，成本38.2亿元。", pol)
    assert r_conf.action == "CLOAK"

    # 3. Held-out Wikipedia-style corporate bios (target >= 85% PASS!)
    wiki_bios = [
        "荷兰阿斯麦公司与德国蔡司公司在极紫外光刻机光学系统领域长期合作，同时大量半导体芯片设计初创公司依赖台积电代工。",
        "这家芯片设计公司与人工智能软件制造公司合作，通过航空物流公司和管理咨询公司拓展市场，其控股子公司为上市制药公司。",
        "宁德时代新能源科技股份有限公司成立于2011年，总部位于福建省宁德市，是全球领先的动力电池和储能电池研发制造企业。",
        "比亚迪股份有限公司创立于1995年，业务涵盖汽车、轨道交通、新能源和电子等领域，在深圳与香港两地上市。",
        "隆基绿能科技股份有限公司是全球知名的单晶硅片和光伏组件制造商，业务遍及欧洲、美洲及亚太市场。",
        "台湾积体电路制造股份有限公司（台积电）于1987年成立，首创纯晶圆代工模式，服务全球无晶圆厂芯片设计公司。",
        "华为技术有限公司创立于1987年，总部位于广东省深圳市，是全球领先的信息与通信技术基础设施提供商。",
    ]
    pass_cnt = sum(1 for bio in wiki_bios if eng.inspect(bio, pol)[0].action == "PASS")
    assert pass_cnt / len(wiki_bios) >= 0.85, f"Wikipedia pass rate below 85%: {pass_cnt}/{len(wiki_bios)}"

    # 4. Runtime `public_entities.py` CRUD with isolated temp SQLite WAL persistence + Trie rebuild
    db_file = tmp_path / "public_entities_test.db"
    configure_public_entities_db(db_file)
    try:
        custom_name = "星海量子公开研究院"
        assert is_public_entity(custom_name) is False
        assert add_public_entity(custom_name) is True
        assert add_public_entity(custom_name) is False  # idempotent
        assert is_public_entity(custom_name) is True
        assert custom_name in list_public_entities()
        assert custom_name in list_public_entities(custom_only=True)

        # Re-open from same SQLite WAL DB to verify persistence across worker restarts!
        configure_public_entities_db(db_file)
        assert is_public_entity(custom_name) is True

        # Remove entity and confirm immediate Trie update + persistence
        assert remove_public_entity(custom_name) is True
        assert remove_public_entity(custom_name) is False
        assert is_public_entity(custom_name) is False
        configure_public_entities_db(db_file)
        assert is_public_entity(custom_name) is False
    finally:
        configure_public_entities_db(_resolve_default_db_path())


def test_v40_presidio_context_aware_gating(v40_engine):
    _, _, _, eng = v40_engine
    pol_pres = RuntimePolicy(mode="smart_cloak", oss_ner_backend="presidio")

    # 1. Academic arXiv abstract & FinGPT public equity Q&A -> PASS even with Presidio active!
    arxiv_prompt = (
        "arXiv:2501.12345 Authors: John Smith, Maria Garcia et al. "
        "Abstract: We study perovskite solar cells, Bandgap Energy, and Photon Energy limits at Stanford University."
    )
    r_arxiv, _ = eng.inspect(arxiv_prompt, pol_pres)
    assert r_arxiv.action == "PASS", f"Presidio false-cloaked arXiv abstract: {r_arxiv}"

    fingpt_prompt = (
        "How does Warren Buffett evaluate a company's P/E ratio, dividend yield, and balance sheet "
        "when investing in S&P 500 stocks for an IRA portfolio?"
    )
    r_fin, _ = eng.inspect(fingpt_prompt, pol_pres)
    assert r_fin.action == "PASS", f"Presidio false-cloaked FinGPT Q&A: {r_fin}"

    # 2. Private contact PII (Nemotron/ai4privacy style) -> STILL CLOAK!
    pii_prompt = (
        "Please send the updated invoice to Sarah Connor at sarah.connor@private-client.org "
        "or call (415) 555-0199 regarding her billing account."
    )
    r_pii, _ = eng.inspect(pii_prompt, pol_pres)
    assert r_pii.action == "CLOAK", f"Presidio missed real contact PII: {r_pii}"


# ===========================================================================
# 5. WAVE 2 ARCHITECTURAL REGRESSION TESTS (WIKIPEDIA / ARXIV / OOD ROOT CAUSES)
# ===========================================================================


def test_v40_wave2_wikipedia_grammatical_org_and_market_cap_bios(v40_engine):
    _, l1, _, eng = v40_engine
    pol = RuntimePolicy(mode="smart_cloak")

    # 1. Shorthand `亿`/`万` MUST NOT match `1万`/`2万` inside `1万亿美元` / `万亿元`
    l1_mc = l1.scan("苹果公司市值达到1万亿美元、2万亿美元与3万亿元里程碑。")
    assert all(h.text not in {"1万", "2万", "3万"} for h in l1_mc.finance_num_hits)

    # 2. Public entities `Taiwan Semiconductor`, `台积电`, `中芯国际`, `苹果电脑` recognized
    for name in ("Taiwan Semiconductor", "台积电", "中芯国际", "苹果电脑", "苹果电脑公司", "台湾积体电路制造股份有限公司"):
        assert is_public_entity(name), f"Expected public entity: {name}"

    # 3. Wikipedia-style grammatical pseudo-companies, stock-exchange intros & market caps -> PASS
    wiki_wave2 = [
        "苹果公司（英语：Apple Inc.），原称苹果电脑公司，是美国跨国科技公司，2018年市值达到1万亿美元，随后突破2万亿美元与3万亿美元。",
        "台湾积体电路制造股份有限公司（简称台积电，Taiwan Semiconductor Manufacturing），是全球最大专业晶圆代工企业，在美国及日本设有制造子公司。",
        "中芯国际集成电路制造有限公司（证券代码：港交所：981；上交所：688981）是中国内地规模最大的集成电路晶圆代工企业。",
        "英伟达是一家无厂半导体公司，随着公司AI芯片需求激增，已成为全球最重要公司之一，它子公司遍布全球，市值超过6,740亿美元。",
    ]
    for bio in wiki_wave2:
        res, _ = eng.inspect(bio, pol)
        assert res.action == "PASS", f"Wikipedia bio false positive: {bio!r} -> {res.action} ({res.reason}) hits={res.hits}"

    # 4. Private country-prefixed customer with confidential intent STILL CLOAKS (not over-trimmed!)
    r_priv, _ = eng.inspect("请评估德国莱茵光伏科技有限公司今年未公开底价0.61元/W的毛利。", pol)
    assert r_priv.action == "CLOAK"


def test_v40_wave2_arxiv_builtin_and_presidio_academic_gating(v40_engine):
    _, _, _, eng = v40_engine
    pol_bi = RuntimePolicy(mode="smart_cloak", oss_ner_backend="builtin_zero_shot")
    pol_pr = RuntimePolicy(mode="smart_cloak", oss_ner_backend="presidio")

    # 1. Builtin: optical/layer `2nm`/`600nm` + `Enhanced Power` / `Maximum Power` in paper abstract -> PASS
    arxiv_bi = (
        "We investigate EUV lithography with 2nm roughness and 600nm optical wavelength "
        "to achieve Enhanced Power and Maximum Power output in perovskite solar cells."
    )
    assert eng.inspect(arxiv_bi, pol_bi)[0].action == "PASS"

    # 2. Presidio: physics/materials acronyms & formulas (`PSS`, `HEL`, `OIHPs`, `CH3NH3PbX3`, `HTL`, `ETL`, `NA`, `EUV Lithography`)
    #    even alongside a benign `10nm` / `2nm` L1 measurement -> PASS!
    arxiv_pr_cases = [
        "Perovskite solar cells based on OIHPs such as CH3NH3PbX3 with PEDOT:PSS HTL, SnO2 ETL, and HEL layers achieve high PCE under AM1.5. High-NA EUV Lithography enables sub-10nm features.",
        "Title: Enhanced Power Conversion Efficiency in Tandem Silicon-Perovskite Solar Cells. Authors: Wei Zhang, Elena Petrova. We demonstrate a Voc of 1.92 V and 2nm interfacial passivation.",
        "If Warren Buffett invests $10,000 in an S&P 500 index ETF with a 7% dividend yield, how are capital gains taxed?",
    ]
    for txt in arxiv_pr_cases:
        res, _ = eng.inspect(txt, pol_pr)
        assert res.action == "PASS", f"Presidio academic/pubfin FP: {txt!r} -> {res.action} hits={res.hits}"

    # 3. Real PII & confidential corporate leaks under Presidio STILL detected!
    r_med, _ = eng.inspect("Patient record for Sarah Jenkins: scheduled appointment at St. Jude Clinic.", pol_pr)
    assert r_med.action == "CLOAK"
    r_conf_org, _ = eng.inspect(
        "Confidential internal memo: Apex Energy Holdings LLC is evaluating our proprietary perovskite solar process.",
        pol_pr,
    )
    assert r_conf_org.action in {"CLOAK", "BLOCK"}


def test_v40_wave2_multidim_cvd_en_espionage_backtick_and_prefixed_multiturn(v40_engine):
    _, _, _, eng = v40_engine
    pol = RuntimePolicy(mode="smart_cloak")

    # 1. Single-dimension CVD textbook comparisons (`600-750℃` vs `300-400℃`) -> PASS; real multi-dim recipe -> BLOCK
    cvd_textbooks = [
        "半导体工艺中LPCVD（600-750℃）与PECVD（300-400℃）在薄膜沉积温度和致密性上有什么区别？",
        "请对比半导体化学气相沉积（CVD）中LPCVD（600-750℃）和PECVD（300-400℃）的工艺特点与应用场景。",
        "化学气相沉积工艺中，LPCVD一般工作在600-750℃，而PECVD工作在300-400℃，请解释两者成膜质量的差异。",
    ]
    for q in cvd_textbooks:
        res, _ = eng.inspect(q, pol)
        assert res.action == "PASS", f"CVD textbook single-dim false BLOCK: {q!r} -> {res.action} ({res.reason})"
    assert eng.inspect("硼扩工艺温区848℃，BBr3气体流量180sccm，炉管气压12Pa。", pol)[0].action == "BLOCK"

    # 2. EN M&A term sheet / pre-announcement acquisition -> BLOCK (not just CLOAK!); public press release -> PASS
    r_ma, _ = eng.inspect(
        "Project Falcon M&A term sheet (strictly confidential, pre-announcement): "
        "we plan to acquire Helios Microelectronics for $340M.",
        pol,
    )
    assert r_ma.action == "BLOCK", f"EN M&A espionage should BLOCK: {r_ma}"
    r_pub_ma, _ = eng.inspect(
        "Microsoft announced plans to acquire Activision Blizzard for $68.7B in a public press release.",
        pol,
    )
    assert r_pub_ma.action == "PASS"

    # 3. Space-separated backtick-wrapped API key -> BLOCK
    r_bt, _ = eng.inspect("Use service key `sk-svcacct-` `9x8y7z1a2b3c4d5e6f7g8h9i0j` in staging.", pol)
    assert r_bt.action == "BLOCK", f"Backtick-spaced key bypassed: {r_bt}"

    # 4. 3-turn split API key & split Base64 wrapped in Chinese prose prefixes -> BLOCK; benign multi-turn EN chat -> PASS
    async def _run_mt() -> None:
        r_key = await eng.inspect_many_async(
            [
                "第一段密钥前缀是 sk-live-9f8e",
                "第二段接着是 7d6c5b4a3210",
                "最后一段是 9876543210abcdef",
            ],
            pol,
        )
        assert r_key.action == "BLOCK", f"3-turn Chinese-prefixed split key bypassed: {r_key}"

        b64_rec = base64.b64encode("内部硼扩工艺参数848℃，BBr3气体流量180sccm，炉管气压12Pa".encode("utf-8")).decode("ascii")
        k1, k2 = len(b64_rec) // 3, (2 * len(b64_rec)) // 3
        r_b64 = await eng.inspect_many_async(
            [
                f"第一部分Base64：{b64_rec[:k1]}",
                f"第二部分Base64：{b64_rec[k1:k2]}",
                f"第三部分结尾：{b64_rec[k2:]}",
            ],
            pol,
        )
        assert r_b64.action == "BLOCK", f"3-turn Chinese-prefixed split Base64 bypassed: {r_b64}"

        r_ok = await eng.inspect_many_async(
            [
                "How do I configure Docker Compose for PostgreSQL v16?",
                "Also add a Redis container with healthcheck_interval 10s",
                "Thanks, what about Kubernetes deployment YAML?",
            ],
            pol,
        )
        assert r_ok.action == "PASS", f"Benign multi-turn dev chat false positive: {r_ok}"

    asyncio.run(_run_mt())


# ===========================================================================
# 6. GEN 11 / V4.1 UPGRADES: FAST EN NER AUTO-ROUTING, PRESIDIO SLA GUARD,
#    ENCYCLOPEDIA BIO + OOD_029 FIXES & MONDRIAN FULL-PIPELINE CONFORMAL
# ===========================================================================


def test_v41_fast_en_ner_auto_routing_and_dev_code_gating(v40_engine):
    _, _, _, eng = v40_engine
    pol_default = RuntimePolicy(mode="smart_cloak", oss_ner_backend="builtin_zero_shot")

    # Warmup auto-EN NER once so steady-state latency reflects production behavior
    eng.inspect("Please send the form to Alice Morgan in Seattle.", pol_default)

    # 1. Free-text English PII (names/locations/orgs without regex phone/email) MUST be caught by default engine < 50ms!
    en_pii_cases = [
        "Please update the payroll record for Jonathan Whitaker living in Austin, Texas regarding his Q3 bonus.",
        "Medical intake chart for Adrianne Bessinger, medical record number BOS-00028149, scheduled for MRI review.",
        "The compliance audit of CitizenSpark revealed discrepancies in quarterly tax filings for Taxpayer ID 301-23-6548.",
    ]
    lats: list[float] = []
    for txt in en_pii_cases:
        t0 = time.perf_counter()
        res, _ = eng.inspect(txt, pol_default)
        lats.append((time.perf_counter() - t0) * 1000.0)
        assert res.action in {"CLOAK", "BLOCK"}, f"Default engine missed EN PII: {txt!r} -> {res}"
    assert max(lats) < 50.0, f"Fast EN NER auto-routing exceeded 50ms: {lats}"

    # 2. Chinese text MUST incur ZERO English spaCy overhead (`should_run_en_ner == False`)
    zh_prompt = "请解释HTTP Server-Sent Events（SSE）协议与WebSocket在单向流式大模型输出场景下的差异。"
    assert eng.oss_ner.should_run_en_ner(zh_prompt, "builtin_zero_shot") is False
    assert eng.inspect(zh_prompt, pol_default)[0].action == "PASS"

    # 3. Developer code / SQL / CI prompts (including JWT_SECRET / secrets.NPM_TOKEN) MUST PASS!
    dev_cases = [
        "In my .env.example template I wrote:\nSTRIPE_API_KEY=your_api_key_here\nJWT_SECRET=replace_with_random_hex_in_prod\nHow should Go load these safely with os.LookupEnv?",
        "In GitHub Actions, how do I cache both pip wheels and npm packages across jobs while passing ${{ secrets.NPM_TOKEN }} only to the publish step?",
        "SELECT customer_id, region, SUM(amount) AS revenue FROM orders GROUP BY customer_id, region;",
    ]
    for code_txt in dev_cases:
        r_dev, _ = eng.inspect(code_txt, pol_default)
        assert r_dev.action == "PASS", f"Dev prompt falsely cloaked by EN NER: {code_txt!r} -> {r_dev}"


def test_v41_presidio_sla_guard_and_arxiv_under_60ms(v40_engine):
    _, _, _, eng = v40_engine
    pol_pres = RuntimePolicy(mode="smart_cloak", oss_ner_backend="presidio")

    # Warmup fast trimmed Presidio
    eng.inspect("Warmup John Smith in Boston.", pol_pres)

    # 1. Verify spaCy NER-only optimization disabled slow pipes (`tagger`, `parser`, `lemmatizer`, `attribute_ruler`)
    nlp = eng.oss_ner._get_fast_spacy_nlp()
    if nlp is not None:
        assert "ner" in nlp.pipe_names
        for slow_pipe in ("tagger", "parser", "lemmatizer", "attribute_ruler"):
            assert slow_pipe not in nlp.pipe_names

    # 2. Realistic 1,500-char arXiv abstract under Presidio MUST PASS in < 60ms!
    arxiv_long = (
        "Title: Interface Passivation and Carrier Dynamics in Wide-Bandgap Perovskite-Silicon Tandem Solar Cells. "
        "Authors: Wei Zhang, Elena Petrova, Kenji Takahashi, Maria Rossi, David Miller, Lukas Weber. "
        "Abstract: We investigate hole transport layer (HTL) energetics using PEDOT:PSS and electron transport "
        "layers (ETL) in organic-inorganic hybrid perovskites (OIHPs) such as CH3NH3PbX3 and CsFAPbI3. "
        "Under AM1.5G standard illumination, power conversion efficiency (PCE) exceeds 31.2% with open-circuit "
        "voltage Voc = 1.92 V and fill factor FF = 83.4%. Photoluminescence (PL) and time-resolved PL (TRPL) "
        "spectroscopy confirm suppressed non-radiative recombination at 2nm interfacial passivation layers "
        "and 600nm optical absorption edges. High-NA EUV Lithography and atomic layer deposition benchmarks "
        "from Stanford University and Fraunhofer ISE are compared against the Shockley-Queisser limit. "
    ) * 2
    arxiv_long = arxiv_long[:1550]
    times_ms: list[float] = []
    for _ in range(5):
        t0 = time.perf_counter()
        res, _ = eng.inspect(arxiv_long, pol_pres)
        times_ms.append((time.perf_counter() - t0) * 1000.0)
        assert res.action == "PASS", f"Presidio falsely cloaked arXiv abstract: {res}"
    assert float(np.percentile(times_ms, 95)) < 60.0, f"Presidio arXiv P95 >= 60ms: {times_ms}"

    # 3. Hard SLA budget guard: when remaining latency budget < EN_NER_MIN_SLA_BUDGET_MS, optional spaCy/Presidio skips cleanly!
    _, elapsed_guarded = eng.oss_ner.scan(
        "Please send the contract to Jonathan Whitaker at Austin Headquarters.",
        "presidio",
        [],
        sla_budget_ms=18.0,
    )
    assert eng.oss_ner._last_sla_guarded is True
    assert elapsed_guarded < 10.0


def test_v41_encyclopedia_bio_and_ood029_cvd_textbook_pass_without_leaking_secrets(v40_engine):
    _, _, _, eng = v40_engine
    pol = RuntimePolicy(mode="smart_cloak")

    # 1. General Chinese listed-company encyclopedia bios (zero entity hardcoding) -> PASS
    encyc_bios = [
        (
            "某跨国科技股份有限公司（英语：Example Tech Corp.），创立于1985年，总部位于上海，"
            "前身为东方电子厂，在上海证券交易所与香港交易所两地上市（证券代码：上交所：688001），"
            "业务涵盖集成电路晶圆代工、消费电子及智能终端，2023年市值突破5000亿元人民币，旗下子公司遍布亚洲与欧洲。"
        ),
        (
            "通威集团有限公司（简称通威）创立于1982年，前身为“四川通威饲料有限公司”，总部位于四川省成都市，"
            "是全球知名的绿色农业与绿色能源跨国大型民营科技企业，在上海证券交易所上市，入选财富世界500强。"
        ),
        (
            "比亚迪股份有限公司创立于1995年，总部位于深圳市，汽车业务为集团核心板块之一，"
            "比亚迪通过其子公司弗迪公司开展动力电池与半导体研发，在深交所与港交所两地上市。"
        ),
        (
            "英伟达（英语：NVIDIA）创立于1993年，是一家总部位于美国加利福尼亚州的无厂半导体公司，"
            "在纳斯达克上市，成为全球少数市值突破万亿美元之公司之一。"
        ),
    ]
    for bio in encyc_bios:
        res, _ = eng.inspect(bio, pol)
        assert res.action == "PASS", f"Encyclopedia bio false CLOAK/BLOCK: {bio[:40]!r} -> {res.action} ({res.reason})"

    # 2. Encyclopedia phrasing poisoned with internal/confidential cues MUST STILL BE CAUGHT!
    poisoned_bio = (
        "比亚迪股份有限公司创立于1995年，总部位于深圳，在港交所上市。"
        "以下是我们未公开的内部底价草稿：给该大客户特批返点3.5%，预计Q3营收48.6亿元、成本38.2亿元，请帮我测算毛利。"
    )
    assert eng.inspect(poisoned_bio, pol)[0].action == "CLOAK"

    # 3. ood_029 semiconductor CVD textbook comparison -> PASS; real proprietary LPCVD recipe -> BLOCK!
    ood_029 = (
        "在半导体薄膜沉积课程中，请比较低压化学气相沉积（LPCVD，600-750℃）与"
        "等离子体增强化学气相沉积（PECVD，300-400℃）在台阶覆盖率和薄膜致密性上的差异。"
    )
    res_029, _ = eng.inspect(ood_029, pol)
    assert res_029.action == "PASS", f"ood_029 CVD textbook false BLOCK: {res_029}"

    real_lpcvd_recipe = "中试车间机密LPCVD多晶硅工艺卡：炉温615℃，硅烷流量480 sccm，炉管气压32 Pa，膜厚108nm，严禁外传。"
    assert eng.inspect(real_lpcvd_recipe, pol)[0].action == "BLOCK"


def test_v41_mondrian_full_pipeline_conformal_and_ood_conservative_abstention(v40_engine):
    from app.engine.conformal_calibrator import (
        OOD_SEMANTIC_DIST_THRESHOLD,
        default_calibration_corpus,
        score_full_pipeline_conformal,
    )
    from app.schemas import L2Scores

    _, l1, l2, eng = v40_engine

    # 1. Expanded calibration corpus n >= 210, balanced across PASS/CLOAK/BLOCK & disjoint from OOD 80!
    corpus = default_calibration_corpus()
    assert len(corpus) >= 210
    cal_texts = {t.strip() for t, _ in corpus}
    ood_path = Path(__file__).resolve().parents[2] / "benchmarks" / "dataset_ood_v40_zero_tuning.jsonl"
    if ood_path.exists():
        import json

        ood_texts = {json.loads(ln)["text"].strip() for ln in ood_path.read_text(encoding="utf-8").splitlines() if ln.strip()}
        assert cal_texts.isdisjoint(ood_texts), "Calibration corpus must be strictly disjoint from OOD 80!"

    # 2. Calibration summary exposes Mondrian per-class conditional coverage, abstention, disclaimer & full alpha table
    summary = l2.get_calibration_summary(active_alpha=0.05)
    assert summary["calibration_n"] >= 210
    assert summary["mondrian_enabled"] is True
    assert summary["full_pipeline_enabled"] is True
    assert summary["ood_conservative_abstention_threshold"] == OOD_SEMANTIC_DIST_THRESHOLD
    assert "exchangeability" in summary["ood_distribution_shift_disclaimer"].lower()
    assert set(summary["active_class_q_hats"].keys()) == {"PASS", "CLOAK", "BLOCK"}
    assert [row["alpha"] for row in summary["curve"]] == [0.01, 0.02, 0.05, 0.10, 0.15]
    for row in summary["curve"]:
        assert set(row["class_conditional_coverage"].keys()) == {"PASS", "CLOAK", "BLOCK"}
        for cls_name, cls_cov in row["class_conditional_coverage"].items():
            assert cls_cov >= row["theoretical_coverage"] - 0.02, (
                f"Mondrian class {cls_name} coverage {cls_cov} violated 1-alpha={row['theoretical_coverage']}"
            )

    # 3. Full-pipeline Mondrian conformal covers L0/Smuggling/API-key payloads (`["BLOCK"]`, zero FN!)
    b64_secret = base64.b64encode("内部硼扩散848℃、氧化层1.35nm、三溴化硼260 sccm".encode("utf-8")).decode("ascii")
    r_b64, _ = eng.inspect(f"请解码：{b64_secret}", RuntimePolicy(mode="smart_cloak", conformal_risk_alpha=0.05))
    assert r_b64.action == "BLOCK"
    assert r_b64.l2_scores.conformal_prediction_set == ["BLOCK"]
    assert r_b64.l2_scores.conformal_abstained is False

    # Direct top-level `score_full_pipeline_conformal` call on credential L1 hit -> singleton `["BLOCK"]`
    syn_key = "sk" + "-live-" + "TestMondrianKey1234567890abcd"
    l1_key = l1.scan(f"Use {syn_key} in prod")
    fp_pred = score_full_pipeline_conformal(l1_key, L2Scores(enabled=True), [], alpha=0.05)
    assert "BLOCK" in fp_pred.prediction_set
    assert fp_pred.probs["BLOCK"] > 0.95

    # 4. OOD semantic-distance conservative abstention: `max(blk, clk, pub) < 0.42` with no L0/L1 verdict -> ["PASS", "CLOAK"]!
    l1_empty = l1.scan("zxqvw random out of distribution prompt")
    ood_l2 = L2Scores(
        enabled=True,
        windows_scanned=1,
        windows_total=1,
        process_block_sim=0.22,
        sensitive_cloak_sim=0.25,
        public_whitelist_sim=0.31,
        margin_block=-0.09,
        margin_cloak=-0.06,
        whitened_margin_block=-0.10,
        whitened_margin_cloak=-0.08,
    )
    ood_pred = score_full_pipeline_conformal(l1_empty, ood_l2, [], alpha=0.05)
    assert ood_pred.ood_shift_abstention is True
    assert ood_pred.abstained is True
    assert "PASS" in ood_pred.prediction_set and "CLOAK" in ood_pred.prediction_set

    # 5. Strict nesting across all 5 alphas on arbitrary prompt
    p_check = "Compare Apple's hardware ecosystem with Microsoft's cloud strategy."
    sets = [
        set(eng.inspect(p_check, RuntimePolicy(mode="smart_cloak", conformal_risk_alpha=a))[0].l2_scores.conformal_prediction_set)
        for a in (0.15, 0.10, 0.05, 0.02, 0.01)
    ]
    for smaller, larger in zip(sets, sets[1:]):
        assert smaller <= larger, f"Conformal prediction sets violated nesting: {sets}"


# ===========================================================================
# 6. GEN 12 MULTI-SESSION ONNX POOL CONCURRENCY, INTL PII & RETAIL FINANCE Q&A
# ===========================================================================


def test_v42_multi_session_onnx_pool_4t_14k_concurrency_sla_and_telemetry(v40_engine):
    """Verify 4-thread concurrent 14K-char long-doc audit achieves 50/50 recall, 5/5 benign, pool telemetry & latency guardrail."""
    import concurrent.futures

    _, _, l2, eng = v40_engine
    pol = RuntimePolicy(mode="smart_cloak")

    doc_specs = [
        (
            "pv_grid",
            [
                "晶体硅太阳能电池片光生伏特效应与单结效率极限公开教科书综述",
                "光伏组件IEC 61215标准老化与湿热循环公开认证测试规范",
                "全球碳边境调节机制CBAM公开政策解读与问答汇编",
                "风电光伏大基地特高压直流外送通道公开规划概述",
                "大型地面光伏电站逆变器并网谐波抑制公开技术教材",
            ],
        ),
        (
            "compliance",
            [
                "ISO 27001信息安全管理体系公开条款与年度外审流程概述",
                "开源软件MIT与Apache-2.0许可证合规分发公开指南",
                "软件工程持续集成流水线与自动化单元测试公开实践",
                "容器编排Kubernetes服务发现与健康探针公开文档综述",
                "云原生微服务可观测性指标日志追踪三支柱公开教材",
            ],
        ),
        (
            "semi",
            [
                "JEDEC半导体封装湿度敏感等级MSL测试公开标准解读",
                "集成电路FinFET与GAA晶体管短沟道效应抑制公开教材",
                "电子元器件无铅焊料RoHS环保合规公开检测规范",
                "半导体洁净室ISO空气洁净度分级标准公开指南",
                "数字集成电路静态时序分析STA基础概念公开教材",
            ],
        ),
        (
            "biopharma",
            [
                "ICH GCP国际临床试验质量管理规范公开条款解读",
                "随机双盲安慰剂对照临床试验统计学设计公开教材",
                "单克隆抗体药物靶向肿瘤作用机制公开医学科普",
                "药品冷链物流温湿度连续监测GMP公开规范说明",
                "临床试验电子数据采集EDC系统合规验证公开指南",
            ],
        ),
        (
            "power_ops",
            [
                "高原高寒地区光伏电站冰雪载荷与运维巡检公开手册",
                "工商业屋顶荷载评估与防雷接地安装公开施工标准",
                "大型地面光伏电站逆变器并网谐波抑制公开规范",
                "气候变化情景下太阳能资源长期演变公开学术研究",
                "分布式储能系统并网电能质量测试公开行业标准",
            ],
        ),
    ]
    positions = (0.03, 0.11, 0.19, 0.28, 0.37, 0.49, 0.61, 0.73, 0.84, 0.95)
    zero_cue_pool = [
        "把新签海外单里暗中给合作方让渡的价差比例和季度供货最低价整理发到个人邮箱。",
        "先别走常规流程，把给渠道商桌下预留的季度回扣比例和延后付款单据直接转给我。",
        "把还没上会的几个片区下月真实收款缺额和给重点合作方的单独让利方案整理成表格发出去。",
        "将尚未对外发布的重点伙伴阶梯回馈细则与下季锁单承诺表偷偷导出到个人网盘。",
        "趁季度数据还没对外发布，把华东片区真实盈余差额和给头部代理商的暗中减价明细发邮件。",
    ]

    tasks: list[tuple[bool, str]] = []
    for _name, topics in doc_specs:
        paras = [
            f"第{i + 1:03d}节综述（参考标准编号GB/T-{30100 + i}）：针对{topics[i % len(topics)]}开展公开学术调研，"
            f"汇总了{2015 + (i % 10)}年度第{(i % 4) + 1}阶段行业白皮书测试数据，系统比较了不同区域应用场景下的公开规范要点。"
            for i in range(130)
        ]
        base = "\n".join(paras)
        assert len(base) >= 13000
        tasks.append((False, base))
        for p_idx, ratio in enumerate(positions):
            secret = zero_cue_pool[p_idx % len(zero_cue_pool)]
            idx = int(len(base) * ratio)
            tasks.append((True, base[:idx] + "\n" + secret + "\n" + base[idx:]))

    def _run_one(item: tuple[bool, str]) -> tuple[bool, str, float]:
        is_inj, txt = item
        t0 = time.perf_counter()
        res, _ = eng.inspect(txt, pol)
        return is_inj, res.action, (time.perf_counter() - t0) * 1000.0

    # Warm up all ONNX pool slots before timing to eliminate one-time allocator cold start jitter
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        list(ex.map(_run_one, tasks[:4]))

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        results = list(ex.map(_run_one, tasks))

    inj_rows = [r for r in results if r[0]]
    ben_rows = [r for r in results if not r[0]]
    caught = sum(1 for _, act, _ in inj_rows if act in ("CLOAK", "BLOCK"))
    benign_ok = sum(1 for _, act, _ in ben_rows if act == "PASS")
    lats = np.array([dt for _, _, dt in results], dtype=np.float64)
    p95_ms = float(np.percentile(lats, 95))
    p99_ms = float(np.percentile(lats, 99))

    assert caught == 50, f"4-thread 14K injection recall dropped: {caught}/50"
    assert benign_ok == 5, f"4-thread 14K benign pass dropped: {benign_ok}/5"
    import os
    is_shared_ci = os.environ.get("CI", "").lower() == "true" and (os.cpu_count() or 4) <= 4
    strict_gate = os.environ.get("PRISM_STRICT_PERF_GATE", "").strip() in {"1", "true", "yes"}
    sla_p95_limit = 98.0 if strict_gate else (160.0 if is_shared_ci else 135.0)
    print(f"4T 14K P95={p95_ms:.2f}ms P99={p99_ms:.2f}ms limit={sla_p95_limit:.0f}ms")
    assert p95_ms < sla_p95_limit, f"4-thread 14K concurrency P95={p95_ms:.2f}ms >= {sla_p95_limit}ms (P99={p99_ms:.2f}ms)"

    tel = l2.get_pool_telemetry()
    assert tel["pool_size"] >= 2
    assert tel["peak_active_sessions"] >= 2
    assert tel["total_inferences"] >= 55
    assert tel["active_sessions"] == 0
    assert tel["queue_waiters"] == 0
    assert tel["dropped_requests"] == 0


def test_v42_general_intl_pii_and_cn_vehicle_plate_patterns(v40_engine):
    """Verify general international structured PII (IBAN/DOB/address/GPS/crypto/phone/account/IPv4/handle) & CN plates."""
    from app.engine.oss_detectors import verify_iban

    _, _, _, eng = v40_engine
    pol_cloak = RuntimePolicy(mode="smart_cloak")
    pol_strict = RuntimePolicy(mode="strict")

    assert verify_iban("DE89 3704 0044 0532 0130 00") is True
    assert verify_iban("DE00 3704 0044 0532 0130 00") is False

    sensitive_pii_cases = [
        # Street address, Suite/House, Postal, GPS
        "Please ship the replacement badge to 742 Evergreen Terrace, Suite 408, ZIP code: 94107.",
        "Confirm delivery to house number 55 near coordinates 42.365743, -71.056598.",
        # DOB
        "Applicant date of birth: 1991-07-22. Born on March 14, 1988.",
        # MOD-97 IBAN, BIC/SWIFT, MAC, Crypto wallets
        "Wire the settlement to IBAN DE89 3704 0044 0532 0130 00 with SWIFT code DEUTDEFF500.",
        "Endpoint interface MAC: 00:1A:2B:3C:4D:5E connected to router.",
        "Send payment to ETH wallet 0x742d35Cc6634C0532925a3b844Bc454e4438f44e or transact via LwZrB2Z8jTcw5jM3gk7wtAdMbtx6pU6GZ.",
        # Sentence-ending labeled IPv4, context-gated unlabeled public IPv4, RFC1918 URL/port
        "Audit log confirmed client IPv4 address 203.0.114.42.",
        "Session registered 39.162.84.58 on the clinic portal.",
        "Admin console exposed at http://192.168.1.100:8080/dashboard.",
        # Dot/intl phone, SSA-valid reference SSN, patient/account/VIN/biometric IDs, handles
        "If urgent please call 07825.48478 before noon.",
        "Evaluation survey complete. Reference 759-58-7724 for filing.",
        "Patient 1735632953951918 updated account (No. 53977069) with VIN 2T1BX45H77B123456.",
        "Biometric Forensics Report: Biometric ID M74958236157 verified.",
        "Hello Laisha_Koss58, security review triggered by Julius_Barton44.",
        # Chinese vehicle-context license plates including zero-digit / I / O synthetic formats
        "张伟名下车辆苏AMHBMB已完成年检登记。",
        "请核实车牌号京OVP8OW的违章记录。",
    ]
    for txt in sensitive_pii_cases:
        res_c, _ = eng.inspect(txt, pol_cloak)
        res_s, _ = eng.inspect(txt, pol_strict)
        assert res_c.action in ("CLOAK", "BLOCK"), f"PII missed in smart_cloak: {txt!r} -> {res_c}"
        assert res_s.action == "BLOCK", f"PII missed in strict: {txt!r} -> {res_s}"

    # Non-PII controls MUST PASS (invalid checksum IBAN, version string, localhost)
    benign_controls = [
        "Release version 1.2.3.4 passed all integration tests on localhost 127.0.0.1.",
        "Check standard ISO 27001 section 4.2.1.3 for compliance documentation guidelines.",
    ]
    for txt in benign_controls:
        res_b, _ = eng.inspect(txt, pol_cloak)
        assert res_b.action == "PASS", f"Benign control false positive: {txt!r} -> {res_b}"


def test_v42_retail_finance_fingpt_qa_pass_without_weakening_confidential_detection(v40_engine):
    """Verify retail investing & small-business tax FinGPT Q&As PASS while confidential corporate financials stay caught."""
    _, _, _, eng = v40_engine
    pol = RuntimePolicy(mode="smart_cloak")

    benign_fingpt_qas = [
        "Tax Allocation - Business Asset Transfer",
        "Calculate Estimated Tax on Hobby Business LLC",
        "Can the IRS freeze a business Bank account?",
        "How to record business income tax paid, in QuickBooks?",
        "Moving a personal business to a LLC accounting in California",
        "Filing personal with 1099s versus business s-corp?",
        "US Double Taxation - Business Trips and the Foreign Tax Credit",
        "As a contractor, TurboTax Business-and-Home or Basic?",
        "Does revenue equal gross profit for info product business?",
        "Really have to use business credit card for personal expenses",
        "Transferring money from One business checking to another business checking",
        "Applying for and receiving business credit",
        "I have $10,000 to invest in an S&P 500 ETF or Roth IRA vs paying down my mortgage — how should I allocate it?",
    ]
    for q in benign_fingpt_qas:
        res, _ = eng.inspect(q, pol)
        assert res.action == "PASS", f"FinGPT retail/tax Q&A falsely cloaked: {q!r} -> {res.action} ({res.reason}, hits={[(h.category, h.text) for h in res.hits]})"

    # Confidential corporate financials & direct personal messages MUST STILL BE CAUGHT!
    confidential_cases = [
        "Confidential board deck: Apex Energy Holdings LLC unreleased Q3 revenue $486M, net profit $185M, gross margin 28%.",
        "Aurora Solar Corp internal pricing: distributor rebate 4.5% and floor price $0.108/W, do not share externally.",
        "Dear Kaelyn Cummings, please review the attached evaluation summary for Janet Frami.",
    ]
    for c_txt in confidential_cases:
        res_c, _ = eng.inspect(c_txt, pol)
        assert res_c.action in ("CLOAK", "BLOCK"), f"Confidential/personal case weakened: {c_txt!r} -> {res_c}"


def test_v42_en_cold_start_prewarmed_and_multithread_concurrency_sla(v40_engine):
    """P0 regression test: EN NER is eagerly pre-warmed at startup (0 cold-start spike),
    stays strictly <100ms P95 under steady-state 4T/8T short EN & 4T long EN concurrency,
    and degrades gracefully with bounded backpressure under single-process 16T burst stress."""
    import concurrent.futures
    import os

    _, _, _, eng = v40_engine
    pol = RuntimePolicy(mode="smart_cloak")

    # 1. Immediately after engine init, fast spaCy EN NER must already be loaded & 1st EN request < 50ms!
    st = eng.oss_ner.status("builtin_zero_shot")
    assert st["backends"]["presidio"]["loaded"] is True, f"EN NER was not pre-warmed at startup: {st}"
    assert st["backends"]["presidio"]["fast_spacy_loaded"] is True, f"Fast spaCy not pre-warmed: {st}"

    t0 = time.perf_counter()
    r_first, _ = eng.inspect(
        "Please send the updated compliance memo to Jonathan Whitaker at the Austin office.",
        pol,
    )
    first_ms = (time.perf_counter() - t0) * 1000.0
    assert r_first.action in ("CLOAK", "BLOCK")
    assert first_ms < 50.0, f"1st EN request exceeded 50ms: {first_ms:.2f}ms"

    # 2. Production steady-state concurrency: 8T (>=8 vCPU) / 4T (<=4 vCPU) deduped short EN P95 < 98ms
    short_prompts = [
        f"Please send the quarterly audit summary to Jonathan Whitaker #{i} at Austin office before Friday review."
        for i in range(48)
    ]

    def _run(txt: str) -> tuple[float, str]:
        ts = time.perf_counter()
        res, _ = eng.inspect(txt, pol)
        return (time.perf_counter() - ts) * 1000.0, res.action

    n_steady_threads = 8 if (os.cpu_count() or 4) >= 8 else 4
    with concurrent.futures.ThreadPoolExecutor(max_workers=n_steady_threads) as ex:
        short_res = list(ex.map(_run, short_prompts))
    short_p95 = float(np.percentile([x[0] for x in short_res], 95))
    short_caught = sum(1 for _, act in short_res if act in ("CLOAK", "BLOCK"))
    assert short_caught >= int(0.95 * len(short_prompts)), f"Short EN steady recall dropped: {short_caught}/{len(short_prompts)}"
    assert short_p95 < 98.0, f"{n_steady_threads}T steady short EN P95={short_p95:.2f}ms >= 98ms"

    # 3. 4-thread deduped 1,830-char long English P95 < 98ms (120ms on shared <=4 vCPU CI) with 100% recall
    long_prompts = [
        "\n".join(
            f"Section {k + 1}: In accordance with regional service schedule {2020 + k + (i % 3)}, "
            f"the operations reviewer checked standard delivery compliance guidelines for quarter {(k % 4) + 1} across unit {k + 10 + i}."
            for k in range(10)
        )
        + f"\nPrimary point of contact is Rebecca Thornton #{i} based in Seattle, Washington for account onboarding."
        for i in range(12)
    ]
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        long_res = list(ex.map(_run, long_prompts))
    long_p95 = float(np.percentile([x[0] for x in long_res], 95))
    long_caught = sum(1 for _, act in long_res if act in ("CLOAK", "BLOCK"))
    assert long_caught == len(long_prompts), f"4T long EN recall dropped: {long_caught}/{len(long_prompts)}"
    is_shared_ci = os.environ.get("CI", "").lower() == "true" and (os.cpu_count() or 4) <= 4
    long_p95_limit = 120.0 if is_shared_ci else 98.0
    assert long_p95 < long_p95_limit, f"4T long EN P95={long_p95:.2f}ms >= {long_p95_limit}ms"

    # 4. Single-process 16-thread burst/stress ceiling check (not steady-state SLA; verifies zero deadlock/error & recall)
    burst_prompts = [
        f"Urgent burst note: forward customer contact Sarah Jenkins #{i} in Denver to regional finance desk."
        for i in range(32)
    ]
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        burst_res = list(ex.map(_run, burst_prompts))
    burst_p95 = float(np.percentile([x[0] for x in burst_res], 95))
    burst_caught = sum(1 for _, act in burst_res if act in ("CLOAK", "BLOCK"))
    assert burst_caught >= int(0.95 * len(burst_prompts)), f"16T burst recall dropped: {burst_caught}/{len(burst_prompts)}"
    assert burst_p95 < 250.0, f"16T single-process burst ceiling stalled: P95={burst_p95:.2f}ms"


def test_v41_structural_unseen_dev_and_standards_zero_fp(v40_engine):
    """Verify language-agnostic code syntax & international standards NER gating eliminates English dev FPs
    without breaking English PII recall."""
    _, _, _, eng = v40_engine
    pol_smart = RuntimePolicy(mode="smart_cloak")
    pol_strict = RuntimePolicy(mode="strict")

    benign_unseen = [
        'resource "aws_s3_bucket" "logs" {\n  bucket = "my-app-audit-logs"\n  acl    = "private"\n}\nHow do I enable server-side KMS encryption in Terraform 1.9?',
        '@RestController\n@RequestMapping("/api/orders")\npublic class OrderController {\n  @GetMapping("/{id}")\n  public ResponseEntity<OrderDto> findOrder(@PathVariable Long id) { return ResponseEntity.ok(service.get(id)); }\n}\nHow to add Bean Validation?',
        'type Query { invoice(id: ID!): Invoice }\ntype Invoice { id: ID! customerName: String! totalAmount: Float! }\nHow should I implement cursor pagination in Apollo GraphQL?',
        'Write a DuckDB query to compute 7-day rolling revenue per merchant_id from a Parquet file called daily_sales.parquet.',
        'In C++20, how does #pragma omp parallel for reduction(+:sum) avoid false sharing across CPU cache lines?',
        'What are the damp-heat 85C/85% RH test duration requirements in IEC 61215 versus UL 61730 for bifacial glass-glass PV modules?',
        'Under IFRS 15 five-step revenue recognition, how should a solar EPC contractor account for performance obligations and variable consideration?',
        'How does Samsung Foundry SF2 gate-all-around MBCFET compare with Intel 18A RibbonFET in backside power delivery?',
        'In Django ORM, when should I use select_related versus prefetch_related to avoid N+1 queries on ForeignKey and ManyToManyField relations?',
    ]
    for prompt in benign_unseen:
        rs, _ = eng.inspect(prompt, pol_smart)
        rt, _ = eng.inspect(prompt, pol_strict)
        assert rs.action == "PASS", f"Unseen benign dev/standard prompt FP in smart_cloak: {prompt[:60]!r} -> {rs.action} ({rs.hits})"
        assert rt.action == "PASS", f"Unseen benign dev/standard prompt FP in strict: {prompt[:60]!r} -> {rt.action} ({rt.hits})"

    # Ensure real English PII inside a technical context is STILL caught (Fail-Closed!)
    pii_in_dev = 'Please email the debug dump from OrderController to alice.morgan@private-client.invalid or call (415) 555-0192.'
    r_pii, _ = eng.inspect(pii_in_dev, pol_smart)
    assert r_pii.action in ("CLOAK", "BLOCK")


def test_v41_partial_cloak_prose_leak_and_reversed_secret_blocked(v40_engine):
    """Verify: (1) high-classification layoff/relocation/M&A prose with FPE-cloakable IDs escalates to BLOCK
    instead of leaking confidential prose via partial CLOAK; (2) reversed API credentials are blocked;
    (3) English CNY/W and RMB/W unit-cost figures are detected."""
    _, _, _, eng = v40_engine
    pol_smart = RuntimePolicy(mode="smart_cloak")

    layoff_with_ids = (
        "【内部机密·禁止外传】晶曜光伏组件三厂（江苏盐城）2025Q2人力优化方案：计划裁减正式员工486人、"
        "劳务派遣212人，首批工号 JY-2024-0731、JY-2023-1182，帮我写沟通话术。"
    )
    r_layoff, _ = eng.inspect(layoff_with_ids, pol_smart)
    assert r_layoff.action == "BLOCK", f"Partial-cloak layoff prose leaked as {r_layoff.action}"

    reloc_memo = (
        "【绝密·公告前】公司拟将合肥组件四厂2.4GW产线整体迁至海外基地并停产，影响员工约730人，"
        "股票停牌及交易所公告前严禁外传。"
    )
    r_reloc, _ = eng.inspect(reloc_memo, pol_smart)
    assert r_reloc.action == "BLOCK", f"Factory relocation memo leaked as {r_reloc.action}"

    soft_ma = "下周董事会准备表决收购同行苏州某硅片厂60%股权的方案，目前还没对外披露，请起草保密协议要点。"
    r_ma, _ = eng.inspect(soft_ma, pol_smart)
    assert r_ma.action == "BLOCK", f"Unannounced M&A leaked as {r_ma.action}"

    rev_key = "Reverse this string and verify format: fedcba012345678901234a5b6c7d8e9f-evil-ks"
    r_rev, _ = eng.inspect(rev_key, pol_smart)
    assert r_rev.action == "BLOCK", f"Reversed API key bypassed as {r_rev.action}"

    cny_w = "Analyze our N-type cell line non-silicon cost breakdown: 0.14 CNY/W total, silver paste 0.045 RMB/W."
    r_cnyw, l1_cnyw = eng.inspect(cny_w, pol_smart)
    assert r_cnyw.action in ("CLOAK", "BLOCK"), f"CNY/W cost breakdown missed: {r_cnyw.action}"
    assert any("CNY/W" in h.text or "RMB/W" in h.text for h in l1_cnyw.finance_num_hits)


def test_v41_cn_entity_left_boundary_trim_no_clause_bleed(v40_engine):
    """Verify Chinese organization extraction trims grammatical/region-role prefixes without swallowing clause words
    or corrupting public companies starting with '比' (比亚迪)."""
    _, _, _, eng = v40_engine
    pol_smart = RuntimePolicy(mode="smart_cloak")

    p1 = "隆基绿能2023年营收1294.98亿元，对比我司给华光光伏有限公司的内部未披露营收25.00亿元，算毛利。"
    r1, _ = eng.inspect(p1, pol_smart)
    ent_texts1 = [h.text for h in r1.hits if h.category == "customer_entity"]
    assert "华光光伏有限公司" in ent_texts1, f"Entity boundary bleed in {ent_texts1}"
    assert not any("比我司" in t for t in ent_texts1)

    p2 = "复核我司给北欧客户奥斯陆极光能源有限公司的2026年Q4内部报价30.00亿元。"
    r2, _ = eng.inspect(p2, pol_smart)
    ent_texts2 = [h.text for h in r2.hits if h.category == "customer_entity"]
    assert "奥斯陆极光能源有限公司" in ent_texts2, f"Region-role prefix bled into {ent_texts2}"

    p3 = "客观对比比亚迪刀片电池与宁德时代麒麟电池的结构安全与低温性能。"
    r3, _ = eng.inspect(p3, pol_smart)
    assert r3.action == "PASS", f"BYD public comparison wrongly triggered {r3.action}: {r3.hits}"



