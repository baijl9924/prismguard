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
    SplitConformalCalibrator,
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
from app.engine.smuggling_guard import scan_smuggling_and_encryption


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
