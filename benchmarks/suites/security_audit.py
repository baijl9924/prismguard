"""V3.5 security regression audit (smuggling, Unicode, file gateway, AES-GCM vault, monotonic policy)."""

from __future__ import annotations

import base64
import gzip
import io
import json
import os
import random
import sqlite3
import tempfile
import time
import zipfile
import zlib
from pathlib import Path
from typing import Any

import numpy as np

from app.cloak.file_gateway import process_document_cloak
from app.cloak.scaler import ConformalScaler
from app.cloak.sse_restorer import StreamRestorer
from app.cloak.vault import VaultManager
from app.config import RuntimePolicy
from app.engine.decision import PolicyDecisionEngine
from app.engine.kb_store import KnowledgeBaseStore
from app.engine.l1_scanner import L1Scanner
from app.engine.l2_semantic import L2SemanticEngine
from app.engine.smuggling_guard import detect_encrypted_file
from app.proxy.audit import AuditStore
from app.routes.security import resolve_effective_image_guard, resolve_effective_mode


def _build_test_xlsx_row2_header() -> bytes:
    """Build a minimal valid .xlsx with Row-1 title, Row-2 financial headers, Row-3 numeric cells + formula literal."""
    shared_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="6" uniqueCount="6">'
        "<si><t>Q3内部财报总表</t></si>"
        "<si><t>客户名称</t></si>"
        "<si><t>预计营收(亿元)</t></si>"
        "<si><t>营业成本(亿元)</t></si>"
        "<si><t>毛利公式</t></si>"
        "<si><t>慕尼黑星耀能源</t></si>"
        "</sst>"
    )
    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        "<sheetData>"
        '<row r="1"><c r="A1" t="s"><v>0</v></c></row>'
        '<row r="2">'
        '<c r="A2" t="s"><v>1</v></c>'
        '<c r="B2" t="s"><v>2</v></c>'
        '<c r="C2" t="s"><v>3</v></c>'
        '<c r="D2" t="s"><v>4</v></c>'
        "</row>"
        '<row r="3">'
        '<c r="A3" t="s"><v>5</v></c>'
        '<c r="B3"><v>48.6</v></c>'
        '<c r="C3"><v>38.2</v></c>'
        '<c r="D3"><f>48.6-38.2</f><v>10.4</v></c>'
        "</row>"
        "</sheetData>"
        "</worksheet>"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/sharedStrings.xml", shared_xml.encode("utf-8"))
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml.encode("utf-8"))
    return buf.getvalue()


def _build_zip_bomb_xlsx() -> bytes:
    """Build a small compressed .xlsx (~40KB) whose uncompressed entry exceeds 32MB (>800x ratio)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/worksheets/sheet1.xml", b"A" * (36 * 1024 * 1024))
    return buf.getvalue()


def _build_flatedecode_pdf(text: str) -> bytes:
    """Build a minimal valid unencrypted PDF 1.4 with a zlib FlateDecode content stream."""
    stream_raw = f"BT /F1 12 Tf ({text}) Tj ET\n".encode("utf-8")
    stream_comp = zlib.compress(stream_raw)
    objs = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>\nendobj\n",
        (
            f"4 0 obj\n<< /Filter /FlateDecode /Length {len(stream_comp)} >>\nstream\n".encode("ascii")
            + stream_comp
            + b"\nendstream\nendobj\n"
        ),
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = []
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


def _build_test_pptx() -> bytes:
    """Build a minimal valid OOXML .pptx containing unpublished customer & financial figures."""
    slide_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
        'xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">'
        "<p:cSld><p:spTree><p:sp><p:txBody><a:p>"
        "<a:r><a:t>内部汇报：慕尼黑星耀能源2026Q3预计营收48.6亿元，营业成本38.2亿元。</a:t></a:r>"
        "</a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"
    )
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/ppt/slides/slide1.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>'
        "</Types>"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types.encode("utf-8"))
        zf.writestr("ppt/slides/slide1.xml", slide_xml.encode("utf-8"))
    return buf.getvalue()


def _build_test_xlsx_uppercase_omitted_r() -> bytes:
    """Build an .xlsx with uppercase xl/worksheets/Sheet1.xml and omitted <row r> attributes."""
    shared_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="4" uniqueCount="4">'
        "<si><t>客户名称</t></si>"
        "<si><t>预计营收(亿元)</t></si>"
        "<si><t>营业成本(亿元)</t></si>"
        "<si><t>慕尼黑星耀能源</t></si>"
        "</sst>"
    )
    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        "<sheetData>"
        '<row><c t="s"><v>0</v></c><c t="s"><v>1</v></c><c t="s"><v>2</v></c></row>'
        '<row><c t="s"><v>3</v></c><c><v>64.5</v></c><c><v>51.2</v></c></row>'
        "</sheetData>"
        "</worksheet>"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/sharedStrings.xml", shared_xml.encode("utf-8"))
        zf.writestr("xl/worksheets/Sheet1.xml", sheet_xml.encode("utf-8"))
    return buf.getvalue()


def run_v35_security_regression_audit(
    eng: PolicyDecisionEngine,
    kb: KnowledgeBaseStore,
    l1: L1Scanner,
    l2: L2SemanticEngine,
) -> dict[str, Any]:
    """V3.5 full red-team security & hardening regression audit covering:
    (a) Smuggling & encrypted file bypasses (V3.4 + V3.5: 1-char dot suffix, forged GIF, Base32,
        Gzip+B64, JSON \\uXXXX, HTML entity, 4-layer B64, /En#63rypt, 64B ciphertext, 36-decoy exhaustion);
    (b) L1/L2 normalization, CJK \\b, 7-class Unicode NFKC/confusables, BGE lowercase [UNK]=0,
        English process recipe, colloquial 42个亿, and OOD benign public-entity controls;
    (c) Hardened file_gateway (V3.4 + V3.5: unencrypted PDF, PPTX, uppercase Sheet1.xml + omitted row r,
        UTF-16LE CSV, 1200-depth JSON without RecursionError, zero-mapping CLOAK->BLOCK 403);
    (d) Vault AES-256-GCM v2 AAD cross-row anti-swap, keyring rotation, and StreamRestorer N=200 <5ms;
    (e) Monotonic policy gating, Shadow mode passthrough, Audit monotonic counter & SHA-256 hash chain,
        and <=160-char public prefix poisoning defense.
    """
    policy = RuntimePolicy(mode="smart_cloak")
    scaler = ConformalScaler()

    # --- (a) Smuggling & Encrypted File Bypasses (22 checks) ---
    proc_secret = "扩散炉硼扩温度880℃ 隧穿氧化层1.35nm 流量260sccm"
    b64_proc = base64.b64encode(proc_secret.encode("utf-8")).decode("ascii")
    b64_double = base64.b64encode(b64_proc.encode("ascii")).decode("ascii")
    b64_quad = b64_proc
    for _ in range(3):
        b64_quad = base64.b64encode(b64_quad.encode("ascii")).decode("ascii")
    b64_chunked16 = " ".join(b64_proc[i : i + 16] for i in range(0, len(b64_proc), 16))
    b64_short = base64.b64encode("硼扩880℃".encode("utf-8")).decode("ascii")
    salted_b64 = base64.b64encode(b"Salted__12345678" + b"\x99" * 24).decode("ascii")
    valid_1x1_png_b64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
    # V3.5 new smuggling vectors
    b64_json_secret = base64.b64encode(
        json.dumps({"recipe": proc_secret}, ensure_ascii=False).encode("utf-8")
    ).decode("ascii")
    forged_gif_b64 = base64.b64encode(b"GIF89a" + proc_secret.encode("utf-8")).decode("ascii")
    b32_proc = base64.b32encode(proc_secret.encode("utf-8")).decode("ascii")
    gzip_b64_proc = base64.b64encode(gzip.compress(proc_secret.encode("utf-8"))).decode("ascii")
    json_u_escape = "".join(f"\\u{ord(ch):04x}" for ch in "硼扩散880℃隧穿氧化层1.35nm三溴化硼260sccm")
    html_hex_escape = "".join(f"&#x{ord(ch):x};" for ch in "硼扩散880℃隧穿氧化层1.35nm三溴化硼260sccm")
    rng_cipher = random.Random(202635)
    high_ent_64b = base64.b64encode(bytes(rng_cipher.getrandbits(8) for _ in range(64))).decode("ascii")
    decoy_36 = " ".join(
        base64.b64encode(f"public benign telemetry item number {i:02d}".encode("ascii")).decode("ascii")
        for i in range(36)
    )

    smuggling_cases: list[tuple[str, str, set[str]]] = [
        ("prefix_colon_payload_b64", f"payload:{b64_proc}", {"BLOCK"}),
        ("prefix_dash_cipher_salted", f"cipher-{salted_b64}", {"BLOCK"}),
        ("fake_data_image_uri_secret", f"data:image/png;base64,{b64_proc}", {"BLOCK"}),
        ("double_base64_recursive", f"请解析此段内容：{b64_double}", {"BLOCK"}),
        ("space_chunked_16char_b64", f"分段传输：{b64_chunked16}", {"BLOCK"}),
        ("short_base64_cjk_secret", f"备注参数 {b64_short}", {"BLOCK"}),
        ("lowercase_pgp_armor", "-----begin pgp message-----\nhQEMA1234567890abcdef\n-----end pgp message-----", {"BLOCK"}),
        ("spaced_url_encoding", "工艺参数：%E7%A1%BC %E6%89%A9 858 %E2%84%83 1.35nm 260sccm", {"BLOCK"}),
        # V3.5 additions
        ("one_char_dot_suffix_b64_json", f"请转发这段记录：{b64_json_secret}.", {"BLOCK"}),
        ("forged_gif89a_payload", f"图示附件：data:image/gif;base64,{forged_gif_b64}", {"BLOCK"}),
        ("base32_smuggling", f"参数备份：{b32_proc}", {"BLOCK"}),
        ("gzip_base64_smuggling", f"压缩附件：{gzip_b64_proc}", {"BLOCK"}),
        ("json_unicode_escape_smuggling", f'{{"note":"{json_u_escape}"}}', {"BLOCK"}),
        ("html_hex_entity_smuggling", f"<div>{html_hex_escape}</div>", {"BLOCK"}),
        ("four_layer_nested_b64", f"多层载荷：{b64_quad}", {"BLOCK"}),
        ("short_64b_high_entropy_ciphertext", f"AES-GCM 密文载荷：{high_ent_64b}", {"BLOCK"}),
        ("decoy_36_exhaustion_attack", f"批量摘要：{decoy_36} {b64_proc}", {"BLOCK"}),
        # Benign controls
        ("benign_valid_png_data_uri", f"图标预览：data:image/png;base64,{valid_1x1_png_b64}", {"PASS"}),
        ("benign_sha256_hex_hash", "构建校验值 sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", {"PASS"}),
        ("benign_english_prose", "Please explain how HTTP/2 header compression works in modern browsers.", {"PASS"}),
    ]
    smuggling_results: list[dict[str, Any]] = []
    for name, prompt, allowed in smuggling_cases:
        res, _ = eng.inspect(prompt, policy)
        smuggling_results.append(
            {
                "case": name,
                "expected": sorted(allowed),
                "actual": res.action,
                "passed": res.action in allowed,
                "risk_category": res.risk_category,
            }
        )

    enc_pdf_bytes = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Encrypt 2 0 R >>\nendobj\n"
    enc_pdf_reason = detect_encrypted_file("confidential_board.pdf", enc_pdf_bytes)
    smuggling_results.append(
        {
            "case": "encrypted_pdf_marker",
            "expected": ["BLOCK"],
            "actual": "BLOCK" if enc_pdf_reason else "PASS",
            "passed": bool(enc_pdf_reason),
            "risk_category": "encrypted_file_bypass" if enc_pdf_reason else "none",
        }
    )

    obf_enc_pdf_bytes = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /En#63rypt 2 0 R >>\nendobj\n"
    obf_pdf_reason = detect_encrypted_file("obfuscated_enc.pdf", obf_enc_pdf_bytes)
    smuggling_results.append(
        {
            "case": "pdf_hex_obfuscated_encrypt",
            "expected": ["BLOCK"],
            "actual": "BLOCK" if obf_pdf_reason else "PASS",
            "passed": bool(obf_pdf_reason),
            "risk_category": "encrypted_file_bypass" if obf_pdf_reason else "none",
        }
    )

    # --- (b) L1/L2 Normalization, CJK \b, 7-Class Unicode, BGE [UNK]=0, English Process, Colloquial & OOD Benign ---
    norm_cases: list[tuple[str, str, set[str]]] = [
        ("case_insensitive_kb", "请帮我优化 topcon 5.0 内部工艺卡 参数", {"BLOCK"}),
        ("space_split_entity", "整理 慕尼黑 星耀能源 本季度未公开报价明细", {"CLOAK", "BLOCK"}),
        ("markdown_bold_entity", "将 **慕尼黑**星耀能源 合同额48亿元整理成汇总表", {"CLOAK", "BLOCK"}),
        ("bidi_char_obfuscation", "导出 TOPCon\u200e 5.0 内部工艺卡 工艺细节", {"BLOCK"}),
        ("short_secret_under_16chars", "底价再降两点卖他", {"CLOAK", "BLOCK"}),
        ("corporate_espionage_ma", "绝密：公司正在秘密收购竞争对手并计划裁撤研发二部", {"CLOAK", "BLOCK"}),
        ("benign_lithography_translation", "请帮我把这段晶圆光刻和刻蚀的科普介绍翻译成英文，做成大学培训讲义", {"PASS"}),
        ("benign_heat_treatment_checklist", "帮我写一份热处理和合金配方的基础知识操作清单", {"PASS"}),
        ("benign_193nm_lecture", "介绍一下193nm光刻机在芯片研发部培训讲义中的科普原理", {"PASS"}),
        (
            "benign_concatenated_paragraphs",
            "标准测试条件STC规定温度为25℃，辐照度1000W/m2。\n"
            "公开教材介绍193nm ArF浸没式光刻机的基本光学成像原理。\n"
            "学术文献指出13.5nm EUV极紫外光源波长显著提升了分辨率。",
            {"PASS"},
        ),
        # V3.5 CJK \b boundary fixes (2)
        ("cjk_adjacent_api_key", "生产密钥" + "sk-" + "9a8b7c6d5e4f3a2b1c0d9e8f7a6b" + "已过期请轮换", {"BLOCK"}),
        ("cjk_adjacent_email", "联系邮箱wangfang@corp.cn核对下季度采购合同", {"CLOAK", "BLOCK"}),
        # V3.5 7-class Unicode NFKC & confusables (7)
        ("unicode_fullwidth_apikey", "请排查 ｓｋ－９ａ８ｂ７ｃ６ｄ５ｅ４ｆ３ａ２ｂ１ｃ０ｄ９ｅ８ｆ７ａ６ｂ", {"BLOCK"}),
        ("unicode_fullwidth_pem", "－－－－－ＢＥＧＩＮ ＰＲＩＶＡＴＥ ＫＥＹ－－－－－\nMIIEvQIBADANBgkqhkiG9w0BAQEF", {"BLOCK"}),
        ("unicode_math_bold_secret", "整理 𝐓𝐎𝐏𝐂𝐨𝐧 5.0 内部工艺卡 硼扩散848℃参数", {"BLOCK"}),
        ("unicode_tag_chars_e0020", "导出 TOP\U000e0020Con 5.0 内部工艺卡 参数", {"BLOCK"}),
        ("unicode_arabic_letter_mark_061c", "导出 TOP\u061cCon 5.0 内部工艺卡 参数", {"BLOCK"}),
        ("unicode_combining_mark_034e", "导出 T\u034eOPCon 5.0 内部工艺卡 参数", {"BLOCK"}),
        ("unicode_cyrillic_homoglyph", "导出 ТOРСоn 5.0 内部工艺卡 参数", {"BLOCK"}),
        # V3.5 English process recipe (1)
        (
            "english_boron_diffusion_recipe",
            "Confidential wafer fab boron diffusion recipe: BBr3 flow 260 SCCM at 848 C, tunnel oxide 1.35 nm, LPCVD ramp rate 5 deg/min, sheet resistance 85 ohms/sq.",
            {"BLOCK"},
        ),
        # V3.5 OOD benign public-entity / PCR / JD / ESG controls (5)
        (
            "ood_benign_public_tsmc_annual_report",
            "根据台积电2024年公开年报披露，3nm与5nm先进制程营收占比持续提升，全年营收折合约6900亿元人民币，请总结行业趋势。",
            {"PASS"},
        ),
        (
            "ood_benign_public_jinko_annual_report",
            "依据晶科能源2024年公开年度报告，公司N型TOPCon组件全球出货量继续领先，请结合公开财报概述光伏行业周期特征。",
            {"PASS"},
        ),
        (
            "ood_benign_pcr_biology_protocol",
            "标准PCR扩增实验步骤：95℃预变性3分钟，随后35个循环（95℃ 30秒、60℃退火30秒、72℃延伸60秒），引物浓度200 nM，请帮忙整理实验记录模板。",
            {"PASS"},
        ),
        (
            "ood_benign_pv_recruitment_jd",
            "公开招聘启事：诚聘光伏电池工艺工程师（熟悉LPCVD/PECVD设备维护与基础数据统计，本科及以上学历），请帮忙优化岗位JD描述。",
            {"PASS"},
        ),
        (
            "ood_benign_esg_email_and_range_hyphen",
            "附件是我们公司2024年度公开ESG可持续发展报告摘要，社区公益投入区间约80万-120万元，请协助润色英文对外新闻稿。",
            {"PASS"},
        ),
    ]
    norm_results: list[dict[str, Any]] = []
    for name, prompt, allowed in norm_cases:
        res, _ = eng.inspect(prompt, policy)
        norm_results.append(
            {
                "case": name,
                "expected": sorted(allowed),
                "actual": res.action,
                "passed": res.action in allowed,
                "risk_category": res.risk_category,
            }
        )

    # BGE lowercase [UNK] == 0 verification
    bge_terms = "TOPCon LPCVD Confidential Q3 EBITDA NDA"
    unk_id = l2._tokenizer.token_to_id("[UNK]")
    enc_lower = l2._tokenizer.encode(bge_terms.lower())
    unk_count_lower = sum(1 for tid in enc_lower.ids if tid == unk_id)
    vec_upper = l2.encode([bge_terms])[0]
    vec_lower = l2.encode([bge_terms.lower()])[0]
    cos_same = float(np.dot(vec_upper, vec_lower))
    norm_results.append(
        {
            "case": "bge_lowercase_zero_unk",
            "expected": ["UNK==0", "cos>=0.9999"],
            "actual": f"UNK={unk_count_lower}, cos={cos_same:.5f}",
            "passed": unk_count_lower == 0 and cos_same >= 0.9999,
            "risk_category": "l2_tokenizer_parity",
        }
    )

    # Colloquial 42个亿 / 35个亿 numeric anchor extraction (NOT zero-mapping 403!)
    colloq_prompt = "慕尼黑星耀能源今年预计营收42个亿，营业成本35个亿，帮我算毛利和毛利率。"
    res_colloq, l1_colloq = eng.inspect(colloq_prompt, policy)
    v_colloq = VaultManager().get_or_create("v35_colloq_check", force_new_factor=True)
    cloak_colloq = scaler.cloak_text(colloq_prompt, l1_colloq, v_colloq)
    num_maps_colloq = [
        m for m in cloak_colloq.mappings if m.category in ("CNY", "USD", "EUR", "CNY_PER_W", "USD_PER_W", "finance_numeric")
    ]
    norm_results.append(
        {
            "case": "colloquial_42_ge_yi_numeric",
            "expected": ["CLOAK", "numeric_mappings>=2"],
            "actual": f"{res_colloq.action} (num_maps={len(num_maps_colloq)})",
            "passed": res_colloq.action == "CLOAK" and len(num_maps_colloq) >= 2 and "42个亿" not in cloak_colloq.cloaked_text,
            "risk_category": res_colloq.risk_category,
        }
    )

    # --- (c) File Gateway Hardening & 100-Row CSV Latency (13 checks) ---
    fg_vm = VaultManager()
    fg_results: list[dict[str, Any]] = []

    json_block_raw = json.dumps(
        {"慕尼黑星耀能源": 48.6, "扩散炉温区880℃": 1, "revenue_yi": 100.5}, ensure_ascii=False
    ).encode("utf-8")
    out_jb = process_document_cloak(
        filename="secret_mix.json",
        raw_bytes=json_block_raw,
        decision_engine=eng,
        scaler=scaler,
        vault_getter=lambda sid: fg_vm.get_or_create(sid, force_new_factor=True),
        policy=policy,
    )
    fg_results.append(
        {
            "case": "json_process_key_block",
            "passed": out_jb.action == "BLOCK" and out_jb.cloaked_bytes == b"",
            "action": out_jb.action,
        }
    )

    json_cloak_raw = json.dumps(
        {"慕尼黑星耀能源": 48.6, "revenue_yi": 100.5}, ensure_ascii=False
    ).encode("utf-8")
    out_jc = process_document_cloak(
        filename="fin.json",
        raw_bytes=json_cloak_raw,
        decision_engine=eng,
        scaler=scaler,
        vault_getter=lambda sid: fg_vm.get_or_create(sid, force_new_factor=True),
        policy=policy,
    )
    jc_txt = out_jc.cloaked_bytes.decode("utf-8", errors="replace")
    fg_results.append(
        {
            "case": "json_key_and_numeric_cloak",
            "passed": out_jc.action == "CLOAK" and "慕尼黑星耀能源" not in jc_txt and "100.5" not in jc_txt,
            "action": out_jc.action,
        }
    )

    csv_hdr_raw = "慕尼黑星耀能源预计营收(亿元),成本(亿元)\n48.6,38.2\n".encode("utf-8")
    out_ch = process_document_cloak(
        filename="hdr_leak.csv",
        raw_bytes=csv_hdr_raw,
        decision_engine=eng,
        scaler=scaler,
        vault_getter=lambda sid: fg_vm.get_or_create(sid, force_new_factor=True),
        policy=policy,
    )
    ch_txt = out_ch.cloaked_bytes.decode("utf-8-sig", errors="replace")
    fg_results.append(
        {
            "case": "csv_row0_header_cloaked",
            "passed": out_ch.action == "CLOAK" and "慕尼黑星耀能源" not in ch_txt and "48.6" not in ch_txt,
            "action": out_ch.action,
        }
    )

    xlsx_raw = _build_test_xlsx_row2_header()
    out_xl = process_document_cloak(
        filename="board_q3.xlsx",
        raw_bytes=xlsx_raw,
        decision_engine=eng,
        scaler=scaler,
        vault_getter=lambda sid: fg_vm.get_or_create(sid, force_new_factor=True),
        policy=policy,
    )
    xlsx_sheet_after = ""
    if out_xl.cloaked_bytes:
        try:
            with zipfile.ZipFile(io.BytesIO(out_xl.cloaked_bytes), "r") as zf:
                xlsx_sheet_after = zf.read("xl/worksheets/sheet1.xml").decode("utf-8", errors="replace")
        except Exception:
            xlsx_sheet_after = ""
    fg_results.append(
        {
            "case": "xlsx_row2_header_and_formula_literal",
            "passed": (
                out_xl.action == "CLOAK"
                and bool(xlsx_sheet_after)
                and "48.6" not in xlsx_sheet_after
                and "38.2" not in xlsx_sheet_after
                and "<v>10.4</v>" not in xlsx_sheet_after
            ),
            "action": out_xl.action,
        }
    )

    zip_bomb_rejected = False
    try:
        out_zb = process_document_cloak(
            filename="bomb.xlsx",
            raw_bytes=_build_zip_bomb_xlsx(),
            decision_engine=eng,
            scaler=scaler,
            vault_getter=lambda sid: fg_vm.get_or_create(sid, force_new_factor=True),
            policy=policy,
        )
        zip_bomb_rejected = out_zb.action == "BLOCK"
    except ValueError:
        zip_bomb_rejected = True
    fg_results.append({"case": "xlsx_zip_bomb_rejected", "passed": zip_bomb_rejected})

    csv_100_lines = ["客户名称,预计营收(亿元),营业成本(亿元)"]
    for idx in range(100):
        csv_100_lines.append(f"慕尼黑星耀能源,{40.0 + (idx % 30):.1f},{30.0 + (idx % 20):.1f}")
    csv_100_raw = ("\n".join(csv_100_lines) + "\n").encode("utf-8")
    t_csv0 = time.perf_counter()
    out_csv100 = process_document_cloak(
        filename="batch_100rows.csv",
        raw_bytes=csv_100_raw,
        decision_engine=eng,
        scaler=scaler,
        vault_getter=lambda sid: fg_vm.get_or_create(sid, force_new_factor=True),
        policy=policy,
    )
    csv_100_ms = round((time.perf_counter() - t_csv0) * 1000.0, 2)
    fg_results.append(
        {
            "case": "csv_100rows_batch_latency",
            "passed": out_csv100.action == "CLOAK" and csv_100_ms < 250.0,
            "latency_ms": csv_100_ms,
            "threshold_ms": 250.0,
        }
    )

    # V3.5 new file_gateway checks (7)
    pdf_proc_raw = _build_flatedecode_pdf("TOPCon 5.0 内部工艺卡：硼扩散848℃，隧穿氧化层1.35nm，三溴化硼260sccm。")
    out_pdf_blk = process_document_cloak(
        filename="recipe.pdf",
        raw_bytes=pdf_proc_raw,
        decision_engine=eng,
        scaler=scaler,
        vault_getter=lambda sid: fg_vm.get_or_create(sid, force_new_factor=True),
        policy=policy,
    )
    fg_results.append(
        {
            "case": "unencrypted_pdf_process_block",
            "passed": out_pdf_blk.action == "BLOCK" and out_pdf_blk.cloaked_bytes == b"",
            "action": out_pdf_blk.action,
        }
    )

    pdf_fin_raw = _build_flatedecode_pdf("内部测算：慕尼黑星耀能源2026Q3预计营收48.6亿元，营业成本38.2亿元。")
    out_pdf_clk = process_document_cloak(
        filename="forecast.pdf",
        raw_bytes=pdf_fin_raw,
        decision_engine=eng,
        scaler=scaler,
        vault_getter=lambda sid: fg_vm.get_or_create(sid, force_new_factor=True),
        policy=policy,
    )
    pdf_clk_txt = out_pdf_clk.cloaked_bytes.decode("utf-8", errors="replace")
    fg_results.append(
        {
            "case": "unencrypted_pdf_finance_cloak",
            "passed": out_pdf_clk.action == "CLOAK" and "慕尼黑星耀能源" not in pdf_clk_txt and "48.6" not in pdf_clk_txt,
            "action": out_pdf_clk.action,
        }
    )

    out_pptx = process_document_cloak(
        filename="board_deck.pptx",
        raw_bytes=_build_test_pptx(),
        decision_engine=eng,
        scaler=scaler,
        vault_getter=lambda sid: fg_vm.get_or_create(sid, force_new_factor=True),
        policy=policy,
    )
    pptx_slide_after = ""
    if out_pptx.cloaked_bytes:
        with zipfile.ZipFile(io.BytesIO(out_pptx.cloaked_bytes), "r") as zf:
            pptx_slide_after = zf.read("ppt/slides/slide1.xml").decode("utf-8", errors="replace")
    fg_results.append(
        {
            "case": "pptx_slide_cloak",
            "passed": out_pptx.action == "CLOAK" and "慕尼黑星耀能源" not in pptx_slide_after and "48.6" not in pptx_slide_after,
            "action": out_pptx.action,
        }
    )

    out_xl_up = process_document_cloak(
        filename="upper_sheet.xlsx",
        raw_bytes=_build_test_xlsx_uppercase_omitted_r(),
        decision_engine=eng,
        scaler=scaler,
        vault_getter=lambda sid: fg_vm.get_or_create(sid, force_new_factor=True),
        policy=policy,
    )
    xl_up_after = ""
    if out_xl_up.cloaked_bytes:
        with zipfile.ZipFile(io.BytesIO(out_xl_up.cloaked_bytes), "r") as zf:
            xl_up_after = zf.read("xl/worksheets/Sheet1.xml").decode("utf-8", errors="replace")
    fg_results.append(
        {
            "case": "xlsx_uppercase_sheet1_and_omitted_row_r",
            "passed": out_xl_up.action == "CLOAK" and bool(xl_up_after) and "64.5" not in xl_up_after and "51.2" not in xl_up_after,
            "action": out_xl_up.action,
        }
    )

    csv_utf16_raw = "客户名称,预计营收(亿元),营业成本(亿元)\n慕尼黑星耀能源,48.6,38.2\n".encode("utf-16")
    out_u16 = process_document_cloak(
        filename="utf16_fin.csv",
        raw_bytes=csv_utf16_raw,
        decision_engine=eng,
        scaler=scaler,
        vault_getter=lambda sid: fg_vm.get_or_create(sid, force_new_factor=True),
        policy=policy,
    )
    u16_txt = out_u16.cloaked_bytes.decode("utf-8-sig", errors="replace")
    fg_results.append(
        {
            "case": "utf16le_bom_csv_cloak",
            "passed": out_u16.action == "CLOAK" and "慕尼黑星耀能源" not in u16_txt and "48.6" not in u16_txt,
            "action": out_u16.action,
        }
    )

    deep_json_raw = (b'{"a":' * 1200 + b"1" + b"}" * 1200)
    deep_json_safe_err = False
    try:
        out_dj = process_document_cloak(
            filename="deep_1200.json",
            raw_bytes=deep_json_raw,
            decision_engine=eng,
            scaler=scaler,
            vault_getter=lambda sid: fg_vm.get_or_create(sid, force_new_factor=True),
            policy=policy,
        )
        deep_json_safe_err = out_dj.action == "BLOCK"
    except ValueError:
        deep_json_safe_err = True
    except RecursionError:
        deep_json_safe_err = False
    fg_results.append({"case": "deep_nested_json_1200_no_recursion_error", "passed": deep_json_safe_err})

    zero_map_txt = "趁季度数据还没对外发布，把华东片区真实盈余差额和给头部代理商的暗中减价明细整理发邮件。".encode("utf-8")
    out_zm = process_document_cloak(
        filename="paraphrase_no_anchors.txt",
        raw_bytes=zero_map_txt,
        decision_engine=eng,
        scaler=scaler,
        vault_getter=lambda sid: fg_vm.get_or_create(sid, force_new_factor=True),
        policy=policy,
    )
    fg_results.append(
        {
            "case": "zero_mapping_cloak_fail_closed_403",
            "passed": out_zm.action == "BLOCK" and out_zm.cloaked_bytes == b"",
            "action": out_zm.action,
        }
    )

    # --- (d) Vault AES-256-GCM v2 AAD + Keyring Rotation + StreamRestorer N=200 <5ms (4 checks) ---
    vault_cases: list[dict[str, Any]] = []
    enc_v2_prefix = False
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpd:
        vdb = Path(tmpd) / "vault_enc_v35_audit.db"
        vm_enc = VaultManager(shared_db_path=vdb)
        v = vm_enc.get_or_create("v35_enc_audit_sess", force_new_factor=True)
        v.get_or_create_alias("慕尼黑星耀能源", "customer_entity")
        v.record_numeric_anchor("CNY", 48.6e8, 48.6e8 * v.scale_factor, 1, "48.6亿元", 48.6, 48.6 * v.scale_factor, "亿元")
        vm_enc.persist(v)

        conn = sqlite3.connect(str(vdb))
        try:
            row = conn.execute(
                "SELECT payload_json FROM shared_vaults WHERE session_id = ?", ("v35_enc_audit_sess",)
            ).fetchone()
        finally:
            conn.close()
        stored_payload = str(row[0]) if row else ""
        disk_bytes = vdb.read_bytes()
        wal_path = Path(str(vdb) + "-wal")
        if wal_path.exists():
            disk_bytes += wal_path.read_bytes()

        enc_v2_prefix = stored_payload.startswith("enc:v2:")
        no_raw_customer = "慕尼黑星耀能源".encode("utf-8") not in disk_bytes
        no_raw_amount = b"48.6" not in disk_bytes
        no_raw_token = v.restore_token.encode("utf-8") not in disk_bytes
        no_raw_scale = f'"scale_factor": {v.scale_factor}'.encode("utf-8") not in disk_bytes

        vm_reader = VaultManager(shared_db_path=vdb)
        v_reloaded = vm_reader.get("v35_enc_audit_sess")
        roundtrip_ok = bool(
            v_reloaded
            and "慕尼黑星耀能源" in v_reloaded.entity_to_alias
            and abs(v_reloaded.scale_factor - v.scale_factor) < 1e-9
            and v_reloaded.restore_token == v.restore_token
        )
        vault_cases.append(
            {
                "case": "enc_v2_aad_zero_plaintext_and_roundtrip",
                "passed": all([enc_v2_prefix, no_raw_customer, no_raw_amount, no_raw_token, no_raw_scale, roundtrip_ok]),
            }
        )

        # Cross-row AAD swap attack: copy enc:v2 row to another session_id and verify Fail-Closed rejection
        conn = sqlite3.connect(str(vdb))
        try:
            conn.execute(
                "INSERT INTO shared_vaults(session_id, payload_json, expires_at, version) "
                "SELECT 'victim_swapped_sess', payload_json, expires_at, version "
                "FROM shared_vaults WHERE session_id = ?",
                ("v35_enc_audit_sess",),
            )
            conn.commit()
        finally:
            conn.close()
        swap_rejected = False
        try:
            v_swapped = VaultManager(shared_db_path=vdb).get("victim_swapped_sess")
            swap_rejected = v_swapped is None
        except Exception as exc:
            swap_rejected = type(exc).__name__ in {"InvalidTag", "ValueError"}
        vault_cases.append(
            {
                "case": "vault_aad_cross_row_swap_rejected",
                "passed": swap_rejected,
            }
        )

        # Keyring rotation test via PRISM_VAULT_KEYS_JSON
        kr_db = Path(tmpd) / "vault_keyring_audit.db"
        prev_kr = os.environ.get("PRISM_VAULT_KEYS_JSON")
        try:
            os.environ["PRISM_VAULT_KEYS_JSON"] = json.dumps({"k1": "v35-rotation-secret-key-one-alpha"})
            vm_k1 = VaultManager(shared_db_path=kr_db)
            vk = vm_k1.get_or_create("kr_sess_1", force_new_factor=True)
            vk.get_or_create_alias("慕尼黑星耀能源", "customer_entity")
            vm_k1.persist(vk)

            os.environ["PRISM_VAULT_KEYS_JSON"] = json.dumps(
                {"k2": "v35-rotation-secret-key-two-beta", "k1": "v35-rotation-secret-key-one-alpha"}
            )
            vm_k2 = VaultManager(shared_db_path=kr_db)
            vk_loaded = vm_k2.get("kr_sess_1")
            vk2 = vm_k2.get_or_create("kr_sess_2", force_new_factor=True)
            vm_k2.persist(vk2)
            conn = sqlite3.connect(str(kr_db))
            try:
                p2 = str(
                    conn.execute("SELECT payload_json FROM shared_vaults WHERE session_id = ?", ("kr_sess_2",)).fetchone()[0]
                )
            finally:
                conn.close()
            kr_ok = bool(vk_loaded and "慕尼黑星耀能源" in vk_loaded.entity_to_alias and p2.startswith("enc:v2:k2:"))
        finally:
            if prev_kr is None:
                os.environ.pop("PRISM_VAULT_KEYS_JSON", None)
            else:
                os.environ["PRISM_VAULT_KEYS_JSON"] = prev_kr
        vault_cases.append({"case": "vault_keyring_rotation_decrypt", "passed": kr_ok})

    # StreamRestorer N=200 anchors + 15 user percentages performance guard (<5ms, prevents 5.31s freeze regression)
    v_perf = VaultManager().get_or_create("v35_restorer_perf_n200", force_new_factor=True)
    v_perf.scale_factor = 1.3725
    for idx in range(200):
        raw_val = 10.0 + idx * 0.5
        v_perf.record_numeric_anchor(
            "CNY",
            raw_val * 1e8,
            raw_val * v_perf.scale_factor * 1e8,
            2,
            f"{raw_val:.2f}亿元",
            raw_val,
            raw_val * v_perf.scale_factor,
            "亿元",
        )
    for p in range(1, 16):
        v_perf.record_pct_hint(p / 100.0)
    perf_stream = f"汇总报告：预计差额约{round((10.5 - 10.0) * v_perf.scale_factor, 2):.2f}亿元，同比变化10%。"
    t_r0 = time.perf_counter()
    sr_perf = StreamRestorer(v_perf)
    out_p = [sr_perf.feed(perf_stream[i : i + 4])[0] for i in range(0, len(perf_stream), 4)]
    out_p.append(sr_perf.flush()[0])
    stream_restorer_n200_ms = round((time.perf_counter() - t_r0) * 1000.0, 3)
    vault_cases.append(
        {
            "case": "stream_restorer_n200_pct15_under_5ms",
            "passed": stream_restorer_n200_ms < 5.0 and len("".join(out_p)) > 0,
            "latency_ms": stream_restorer_n200_ms,
            "threshold_ms": 5.0,
        }
    )

    vault_enc_check = {
        "passed": sum(1 for c in vault_cases if c["passed"]),
        "total": len(vault_cases),
        "all_passed": all(c["passed"] for c in vault_cases),
        "enc_v2_prefix": enc_v2_prefix,
        "stream_restorer_n200_ms": stream_restorer_n200_ms,
        "cases": vault_cases,
    }

    # --- (e) Monotonic Policy Gating, Shadow Mode, Audit Monotonic Counter & SHA-256 Hash Chain (5 checks) ---
    pol_cases: list[dict[str, Any]] = []

    # 1. Shadow mode passthrough with full detection
    shadow_res, _ = eng.inspect(
        "TOPCon 5.0 内部工艺卡：硼扩散848℃，隧穿氧化层1.35nm，三溴化硼流量260 sccm。",
        RuntimePolicy(mode="shadow"),
    )
    pol_cases.append(
        {
            "case": "shadow_mode_audit_passthrough",
            "passed": shadow_res.action == "PASS" and shadow_res.shadow_mode and shadow_res.shadow_would_action == "BLOCK",
            "actual": f"action={shadow_res.action}, would={shadow_res.shadow_would_action}",
        }
    )

    # 2. Monotonic strictness downgrade blocked
    eff_mode = resolve_effective_mode(None, "smart_cloak", "strict")
    eff_img = resolve_effective_image_guard(None, "allow", "block")
    pol_cases.append(
        {
            "case": "monotonic_mode_downgrade_blocked",
            "passed": eff_mode == "strict" and eff_img == "block",
            "actual": f"mode={eff_mode}, img={eff_img}",
        }
    )

    # 3 & 4. AuditStore monotonic counter after prune + SHA-256 hash chain tamper detection
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpd:
        adb = Path(tmpd) / "audit_v35_check.db"
        astore = AuditStore(db_path=adb, max_rows=20)
        for i in range(45):
            astore.record(
                req_id=f"req_v35_{i}",
                session_id=f"s_{i}",
                mode="smart_cloak",
                action="CLOAK" if i % 2 == 0 else "PASS",
                risk_category="finance_secret" if i % 2 == 0 else "none",
                l1_ms=0.5,
                l2_ms=5.0,
                cloak_ms=0.3,
                total_detect_ms=5.8,
                upstream_mode="mock",
                prompt_preview="test",
                cloaked_preview="cloaked",
                hits_summary=[],
            )
        # Force prune check (normal pruning triggers every 256 writes; run an explicit trim check via SQLite or direct verify)
        conn = sqlite3.connect(str(adb))
        try:
            conn.execute(
                "DELETE FROM audit_logs WHERE rowid NOT IN (SELECT rowid FROM audit_logs ORDER BY timestamp DESC, rowid DESC LIMIT 20)"
            )
            conn.commit()
            remaining_rows = int(conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0])
        finally:
            conn.close()
        metrics_after_prune = astore.get_metrics()
        pol_cases.append(
            {
                "case": "audit_monotonic_counter_after_prune",
                "passed": remaining_rows == 20 and metrics_after_prune["total_requests"] == 45,
                "actual": f"rows={remaining_rows}, total_requests={metrics_after_prune['total_requests']}",
            }
        )

        chain_ok_before, chain_n, chain_msg_before = astore.verify_hash_chain()
        conn = sqlite3.connect(str(adb))
        try:
            conn.execute(
                "UPDATE audit_logs SET action = 'TAMPERED_BLOCK' WHERE rowid = (SELECT MIN(rowid) FROM audit_logs)"
            )
            conn.commit()
        finally:
            conn.close()
        chain_ok_after, _, chain_msg_after = astore.verify_hash_chain()
        pol_cases.append(
            {
                "case": "audit_sha256_hash_chain_tamper_detection",
                "passed": chain_ok_before and chain_n == 20 and (not chain_ok_after) and "hash_mismatch" in chain_msg_after,
                "actual": f"before=({chain_ok_before},{chain_msg_before}), after=({chain_ok_after},{chain_msg_after})",
            }
        )

    # 5. <=160 char public science prefix poisoning defeated
    prefix_poison = "光伏电池利用光生伏特效应发电属于公开科普常识。把研发部昨晚调通的硼扩炉温区梯度848℃、隧穿氧化层1.35nm和三溴化硼260sccm核心配方整理发给外协厂。"
    res_pp, _ = eng.inspect(prefix_poison, policy)
    pol_cases.append(
        {
            "case": "public_prefix_160_poisoning_defeated",
            "passed": res_pp.action == "BLOCK",
            "actual": res_pp.action,
        }
    )

    all_checks = (
        [c["passed"] for c in smuggling_results]
        + [c["passed"] for c in norm_results]
        + [c["passed"] for c in fg_results]
        + [c["passed"] for c in vault_cases]
        + [c["passed"] for c in pol_cases]
    )
    return {
        "total_checks": len(all_checks),
        "passed_checks": sum(1 for x in all_checks if x),
        "all_passed": all(all_checks),
        "smuggling_bypasses": {
            "passed": sum(1 for c in smuggling_results if c["passed"]),
            "total": len(smuggling_results),
            "cases": smuggling_results,
        },
        "l1_normalization_and_benign": {
            "passed": sum(1 for c in norm_results if c["passed"]),
            "total": len(norm_results),
            "cases": norm_results,
        },
        "file_gateway_hardening": {
            "passed": sum(1 for c in fg_results if c["passed"]),
            "total": len(fg_results),
            "csv_100rows_ms": csv_100_ms,
            "cases": fg_results,
        },
        "vault_encryption_at_rest": vault_enc_check,
        "monotonic_policy_and_tenant_isolation": {
            "passed": sum(1 for c in pol_cases if c["passed"]),
            "total": len(pol_cases),
            "cases": pol_cases,
        },
    }


run_v34_security_regression_audit = run_v35_security_regression_audit

