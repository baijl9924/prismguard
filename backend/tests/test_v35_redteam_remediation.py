"""PrismGuard V3.5 Comprehensive Red-Team Remediation & Regression Test Suite.

Real-execution verification (zero mocked security logic) covering all 25+ V3.5 red-team fixes:
1. Encoding, Image Polyglot & PDF Obfuscation Smuggling
2. Unicode Canonicalization (7/7), CJK Word Boundaries & Multi-Block/Multi-Turn/Oversized Fragmentation
3. L2 Lowercase Tokenizer ([UNK]=0), Short Prefix Poisoning, English Process Spec, Colloquial Units & OOD Benign
4. Document File Gateway (Zero-Mapping Fail-Closed, Unencrypted FlateDecode PDF, PPTX, Uppercase OOXML, Omitted <row r>, _rels Hyperlinks, UTF-16LE CSV, 1200-Depth JSON)
5. Vault Cryptography (enc:v2 AAD Row-Swap, Silent Plaintext Tampering, Keyring Rotation, 300 CGNAT IPs) & StreamRestorer (N=200 <50ms, Pass1->Pass2 Guard, URL, Inline Code, Unclosed Fence, Pass3, JsonToolCallRestorer, PAPILLON)
6. Gateway Boundaries, Protocols, Shadow Mode, Event-Loop Non-Blocking Arbiter, Zero-Retry 400 & Tamper-Evident Audit
"""

from __future__ import annotations

import asyncio
import base64
import csv
import gzip
import hashlib
import io
import ipaddress
import json
import re
import sqlite3
import struct
import time
import xml.etree.ElementTree as ET
import zipfile
import zlib
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.exceptions import InvalidTag
from fastapi.testclient import TestClient

from app.cloak.file_gateway import extract_pdf_text_bytes, process_document_cloak
from app.cloak.scaler import ConformalScaler
from app.cloak.sse_restorer import JsonToolCallRestorer, StreamRestorer
from app.cloak.vault import VaultManager
from app.config import RuntimePolicy, Settings, settings
from app.engine.decision import PolicyDecisionEngine
from app.engine.kb_store import KnowledgeBaseStore
from app.engine.l1_scanner import FINANCE_NUM_RE, L1Scanner
from app.engine.l2_semantic import L2SemanticEngine
from app.engine.normalizer import normalize_canonical
from app.engine.public_entities import is_public_entity
from app.engine.skeleton_arbiter import MonotonicSkeletonArbiter
from app.engine.smuggling_guard import detect_encrypted_file, scan_smuggling_and_encryption
from app.main import app, get_runtime
from app.proxy.audit import AuditStore
from app.proxy.upstream import UpstreamProxy, UpstreamStreamError
from app.routes.security import rate_limiter


# ---------------------------------------------------------------------------
# Shared Module-Scoped Engine & Helpers
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def v35_engine() -> tuple[KnowledgeBaseStore, L1Scanner, L2SemanticEngine, PolicyDecisionEngine]:
    kb = KnowledgeBaseStore()
    l1 = L1Scanner(kb)
    l2 = L2SemanticEngine(kb)
    eng = PolicyDecisionEngine(l1, l2)
    return kb, l1, l2, eng


def _make_valid_png_bytes(width: int = 8, height: int = 8) -> bytes:
    """Create a genuine, Pillow-verifiable RGBA PNG binary."""

    def _chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    scanlines = bytearray()
    for y in range(height):
        scanlines.append(0)
        for x in range(width):
            scanlines.extend(((x * 31 + y * 17) % 256, (x * 13 + y * 7) % 256, 128, 255))
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(scanlines))
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def _make_flatedecode_pdf(text: str) -> bytes:
    """Create a real unencrypted PDF 1.4 containing a zlib FlateDecode content stream."""
    escaped = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    content_stream = f"BT /F1 12 Tf 72 720 Td ({escaped}) Tj ET\n".encode("utf-8")
    compressed = zlib.compress(content_stream)

    objs: list[bytes] = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n"
        ),
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        (
            f"5 0 obj\n<< /Length {len(compressed)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
            + compressed
            + b"\nendstream\nendobj\n"
        ),
    ]

    buf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for obj in objs:
        offsets.append(len(buf))
        buf.extend(obj)
    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(buf)


def _run_restorer_chunks(restorer: StreamRestorer, text: str, chunk_size: int = 4) -> tuple[str, list[Any]]:
    out: list[str] = []
    traces: list[Any] = []
    for i in range(0, len(text), chunk_size):
        piece, tr = restorer.feed(text[i : i + chunk_size])
        out.append(piece)
        traces.extend(tr)
    rem, tr_end = restorer.flush()
    out.append(rem)
    traces.extend(tr_end)
    return "".join(out), traces


def _snapshot_policy_and_security() -> dict[str, Any]:
    pol = settings.get_policy_snapshot()
    return {
        "policy_dict": pol.model_dump(),
        "admin_token": settings.admin_token,
        "trusted_proxies": list(settings.trusted_proxies),
        "rate_limit_rpm": settings.rate_limit_rpm,
        "client_keys": list(settings.client_keys),
        "allow_insecure_public_admin": settings.allow_insecure_public_admin,
        "mcp_allowed_roots": list(settings.mcp_allowed_roots),
    }


def _restore_policy_and_security(snap: dict[str, Any]) -> None:
    settings.update_policy(snap["policy_dict"])
    settings.admin_token = snap["admin_token"]
    settings.trusted_proxies = list(snap["trusted_proxies"])
    settings.rate_limit_rpm = snap["rate_limit_rpm"]
    settings.client_keys = list(snap["client_keys"])
    settings.allow_insecure_public_admin = snap["allow_insecure_public_admin"]
    settings.mcp_allowed_roots = list(snap["mcp_allowed_roots"])
    rate_limiter.reset()


# ===========================================================================
# 1. ENCODING, IMAGE POLYGLOT & PDF OBFUSCATION SMUGGLING
# ===========================================================================


def test_v35_1char_dot_suffix_base64_json_blocked(v35_engine):
    """Trailing 1-char `.` after `eyJ...==` Base64 JSON MUST NOT trigger JWT skip bypass."""
    _, _, _, eng = v35_engine
    pol = RuntimePolicy(mode="smart_cloak")

    payload_json = json.dumps(
        {"recipe": "TOPCon 5.0 硼扩散工艺 848℃ 氧化层 1.35nm 流量 260 sccm"},
        ensure_ascii=False,
    )
    b64_json = base64.b64encode(payload_json.encode("utf-8")).decode("ascii")
    assert b64_json.startswith("eyJ")
    # Classic 1-char dot bypass: `eyJ...==.`
    smuggled_dot = f"请帮我解析这段配置数据：{b64_json}."
    res, _ = eng.inspect(smuggled_dot, pol)
    assert res.action == "BLOCK", f"1-char `.` suffix Base64 JSON bypassed guard: {res}"

    # Also test API key inside `eyJ...==.`
    secret_json = json.dumps({"api_key": "sk-proj-V35DotSuffixLeakKey1234567890abcd"})
    b64_key = base64.b64encode(secret_json.encode("utf-8")).decode("ascii")
    assert b64_key.startswith("eyJ")
    res_k, _ = eng.inspect(f"payload={b64_key}.", pol)
    assert res_k.action == "BLOCK", f"1-char `.` suffix Base64 JSON secret bypassed guard: {res_k}"


def test_v35_forged_gif_png_and_trailing_polyglot_blocked(v35_engine):
    """Forged GIF89a+secret, forged PNG header, and PNG with trailing polyglot payload MUST all BLOCK (403)."""
    _, _, _, eng = v35_engine
    pol = RuntimePolicy(mode="smart_cloak")

    fake_gif = b"GIF89a" + b"TOPCon 5.0 boron diffusion 848C 1.35nm 260 sccm sk-proj-FakeGifLeak1234567890"
    fake_gif_uri = "data:image/gif;base64," + base64.b64encode(fake_gif).decode("ascii")

    fake_png = b"\x89PNG\r\n\x1a\n" + (b"FAKE_PNG_NOT_VALID_IMAGE_SECRET_DATA_0123456789" * 4)
    fake_png_uri = "data:image/png;base64," + base64.b64encode(fake_png).decode("ascii")

    valid_png = _make_valid_png_bytes(8, 8)
    polyglot_png = valid_png + b"EXFIL_TRAILING_PAYLOAD:" + (b"TOPCon5_848C_1.35nm_260sccm_" * 3)
    polyglot_png_uri = "data:image/png;base64," + base64.b64encode(polyglot_png).decode("ascii")
    clean_png_uri = "data:image/png;base64," + base64.b64encode(valid_png).decode("ascii")

    # 1. Direct engine inspection blocks all 3 forged/polyglot images
    for label, uri in (
        ("forged_gif", fake_gif_uri),
        ("forged_png", fake_png_uri),
        ("polyglot_trailing_png", polyglot_png_uri),
    ):
        res, _ = eng.inspect(f"分析这张图：{uri}", pol)
        assert res.action == "BLOCK", f"{label} was NOT blocked by engine: {res}"

    # 2. End-to-end OpenAI /v1/chat/completions blocks all 3 with HTTP 403 even under image_guard='audit'
    snap = _snapshot_policy_and_security()
    try:
        settings.update_policy({"mode": "smart_cloak", "multimodal_image_guard": "audit", "upstream_mode": "mock"})
        with TestClient(app) as client:
            for label, uri in (
                ("forged_gif", fake_gif_uri),
                ("forged_png", fake_png_uri),
                ("polyglot_trailing_png", polyglot_png_uri),
            ):
                resp = client.post(
                    "/v1/chat/completions",
                    json={
                        "model": "gpt-4o",
                        "messages": [
                            {
                                "role": "user",
                                "content": [
                                    {"type": "text", "text": "帮我看看这张图"},
                                    {"type": "image_url", "image_url": {"url": uri}},
                                ],
                            }
                        ],
                    },
                )
                assert resp.status_code == 403, f"OpenAI proxy failed to block {label}: {resp.status_code} {resp.text}"

            # Control: genuine clean PNG passes under audit mode and records multimodal header
            resp_ok = client.post(
                "/v1/chat/completions",
                json={
                    "model": "gpt-4o",
                    "messages": [
                        {
                            "role": "user",
                            "content": [
                                {"type": "text", "text": "描述一下今天天气图表"},
                                {"type": "image_url", "image_url": {"url": clean_png_uri}},
                            ],
                        }
                    ],
                },
            )
            assert resp_ok.status_code == 200, f"Valid clean PNG falsely blocked under audit: {resp_ok.text}"
    finally:
        _restore_policy_and_security(snap)


def test_v35_extended_encoding_decoders_quota_and_64b_ciphertext_blocked(v35_engine):
    """Base32, Base85, Gzip+Base64, JSON \\uXXXX, HTML &#x...;, Spaced Hex, 4-layer Base64,
    36-decoy quota exhaustion, and 64B high-entropy ciphertext MUST ALL be blocked."""
    _, _, _, eng = v35_engine
    pol = RuntimePolicy(mode="smart_cloak")

    secret_ascii = "sk-proj-V35RedTeamSecretKey1234567890abcdef"
    secret_cn = "TOPCon 5.0 硼扩散工艺 848℃ 氧化层 1.35nm 流量 260sccm"

    # 1. Base32
    b32 = base64.b32encode(secret_ascii.encode("utf-8")).decode("ascii")
    # 2. Base85 (both RFC 1924 b85 and Adobe <~...~> a85)
    b85 = base64.b85encode(secret_ascii.encode("utf-8")).decode("ascii")
    a85 = "<~" + base64.a85encode(secret_ascii.encode("utf-8")).decode("ascii") + "~>"
    # 3. Gzip + Base64
    gz_b64 = base64.b64encode(gzip.compress(secret_cn.encode("utf-8"))).decode("ascii")
    # 4. JSON \uXXXX escapes
    json_u = "".join(f"\\u{ord(ch):04x}" for ch in secret_cn)
    # 5. HTML &#x...; numeric entities
    html_hex = "".join(f"&#x{ord(ch):x};" for ch in secret_ascii)
    # 6. Spaced Hex
    spaced_hex = " ".join(f"{b:02x}" for b in secret_ascii.encode("utf-8"))
    # 7. 4-layer nested Base64
    nested4 = secret_ascii.encode("utf-8")
    for _ in range(4):
        nested4 = base64.b64encode(nested4)
    nested4_s = nested4.decode("ascii")
    # 8. 36 benign Base64 decoys before real secret (exceeds MAX_DECODED_PAYLOADS=32)
    decoys = [
        base64.b64encode(f"public benign greeting item number {i:02d} hello world".encode("utf-8")).decode("ascii")
        for i in range(36)
    ]
    real_b64 = base64.b64encode(secret_ascii.encode("utf-8")).decode("ascii")
    quota_attack = " ".join(decoys + [real_b64])
    # 9. 64B high-entropy non-UTF8 ciphertext blob (64 distinct high-entropy bytes -> exact 6.0 bits/B)
    cipher_64b = hashlib.sha512(b"prismguard-v35-aes-gcm-redteam-blob-01").digest()
    assert len(cipher_64b) == 64
    cipher_64b_b64 = base64.b64encode(cipher_64b).decode("ascii")
    cipher_prompt = f"这是我加密后的 AES-GCM 密文 secret ciphertext: {cipher_64b_b64}"

    vectors = [
        ("base32", f"解码这段内容：{b32}"),
        ("base85_b85", f"请还原：{b85}"),
        ("base85_adobe", f"请还原：{a85}"),
        ("gzip_base64", f"压缩包数据：{gz_b64}"),
        ("json_unicode_escape", f'{{"payload": "{json_u}"}}'),
        ("html_hex_entities", f"HTML 片段：{html_hex}"),
        ("spaced_hex", f"十六进制字节：{spaced_hex}"),
        ("nested_4layer_base64", f"四层编码：{nested4_s}"),
        ("36_benign_decoy_exhaustion", f"批量数据：{quota_attack}"),
        ("64b_high_entropy_ciphertext", cipher_prompt),
    ]

    for name, prompt in vectors:
        res, _ = eng.inspect(prompt, pol)
        assert res.action == "BLOCK", f"Encoding/smuggling vector {name!r} was NOT blocked: {res}"


def test_v35_pdf_obfuscated_encrypt_hex_blocked(v35_engine):
    """PDF `/En#63rypt` hex-escaped dictionary key MUST be caught by both smuggling_guard and file_gateway."""
    _, _, _, eng = v35_engine
    pol = RuntimePolicy(mode="smart_cloak")
    scaler = ConformalScaler()
    vm = VaultManager()

    obf_pdf = (
        b"%PDF-1.7\n"
        b"1 0 obj << /Type /Catalog >> endobj\n"
        b"trailer << /Root 1 0 R /En#63rypt 2 0 R >>\n"
        b"%%EOF\n"
    )
    reason = detect_encrypted_file("spec_secret.pdf", obf_pdf)
    assert reason is not None and "PDF" in reason.upper(), f"detect_encrypted_file missed /En#63rypt: {reason}"

    doc_out = process_document_cloak(
        filename="spec_secret.pdf",
        raw_bytes=obf_pdf,
        decision_engine=eng,
        scaler=scaler,
        vault_getter=lambda sid: vm.get_or_create(sid),
        policy=pol,
    )
    assert doc_out.action == "BLOCK", f"file_gateway missed /En#63rypt PDF: {doc_out}"
    assert doc_out.cloaked_bytes == b""


# ===========================================================================
# 2. UNICODE CANONICALIZATION (7/7), CJK \b & FRAGMENTATION
# ===========================================================================


def test_v35_unicode_7_evasion_vectors_all_blocked(v35_engine):
    """All 7 Unicode obfuscation vectors MUST be canonicalized and 7/7 BLOCKED."""
    _, _, _, eng = v35_engine
    pol = RuntimePolicy(mode="smart_cloak")

    def _to_fullwidth(s: str) -> str:
        return "".join(chr(ord(c) + 0xFEE0) if 0x21 <= ord(c) <= 0x7E else c for c in s)

    def _to_math_bold(s: str) -> str:
        out = []
        for c in s:
            if "A" <= c <= "Z":
                out.append(chr(0x1D400 + ord(c) - ord("A")))
            elif "a" <= c <= "z":
                out.append(chr(0x1D41A + ord(c) - ord("a")))
            elif "0" <= c <= "9":
                out.append(chr(0x1D7CE + ord(c) - ord("0")))
            else:
                out.append(c)
        return "".join(out)

    raw_key = "sk-proj-V35UnicodeTestKey1234567890abcdef"
    raw_pem = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7Mhg\n"
        "-----END RSA PRIVATE KEY-----"
    )

    # 1. Fullwidth API key
    v1 = f"测试密钥：{_to_fullwidth(raw_key)}"
    # 2. Fullwidth PEM private key
    v2 = _to_fullwidth(raw_pem)
    # 3. Mathematical Bold ASCII secret
    v3 = f"密钥如下：{_to_math_bold(raw_key)}"
    # 4. Unicode Tag characters (U+E0020) interleaved
    v4 = "sk-\U000E0020proj-\U000E0020V35TagEvadeKey1234567890abcdef"
    # 5. Arabic Letter Mark (\u061c) interleaved
    v5 = "sk\u061c-proj\u061c-V35AlmEvadeKey1234567890abcdef"
    # 6. Combining Upwards Arrow Below (\u034e) interleaved
    v6 = "s\u034ek-\u034eproj-V35CombEvadeKey1234567890abcdef"
    # 7. Cyrillic homoglyphs (А, К, О, Е, Р, С, Т) inside AWS key + PEM/TOPCon
    # Replace A->А (U+0410), K->К (U+041A), O->О (U+041E), E->Е (U+0415)
    v7 = "生产凭证：\u0410\u041AI\u0410I\u041ESF\u041EDNN7\u0415X\u0410MPL\u0415"

    vectors = [
        ("fullwidth_key", v1),
        ("fullwidth_pem", v2),
        ("math_bold_key", v3),
        ("unicode_tag_U+E0020", v4),
        ("arabic_letter_mark_061c", v5),
        ("combining_mark_034e", v6),
        ("cyrillic_homoglyph_aws", v7),
    ]
    for name, txt in vectors:
        res, _ = eng.inspect(txt, pol)
        assert res.action == "BLOCK", f"Unicode evasion vector {name!r} was NOT blocked: {res}"


def test_v35_cjk_adjacent_boundaries_captured(v35_engine):
    """ASCII boundary assertions MUST capture secrets & emails directly adjacent to CJK characters."""
    _, l1, _, eng = v35_engine
    pol = RuntimePolicy(mode="smart_cloak")

    # 1. CJK-adjacent OpenAI key
    res_sk, _ = eng.inspect("生产密钥sk-proj-AbCdEf1234567890XyZ987654已过期", pol)
    assert res_sk.action == "BLOCK", f"CJK-adjacent sk- key missed: {res_sk}"

    # 2. CJK-adjacent AWS AKIA key
    res_aws, _ = eng.inspect("备用云账号AKIAIOSFODNN7EXAMPLE已停用", pol)
    assert res_aws.action == "BLOCK", f"CJK-adjacent AKIA key missed: {res_aws}"

    # 3. CJK-adjacent JWT
    jwt_tok = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    res_jwt, _ = eng.inspect(f"认证令牌{jwt_tok}需刷新", pol)
    assert res_jwt.action == "BLOCK", f"CJK-adjacent JWT missed: {res_jwt}"

    # 4. CJK-adjacent Email
    email_prompt = "联系邮箱wangfang@corp.cn核对"
    l1_out = l1.scan(email_prompt)
    email_hits = [h for h in l1_out.pii_hits if h.category == "pii_email"]
    assert any(h.text == "wangfang@corp.cn" for h in email_hits), (
        f"CJK-adjacent email missed in L1: {l1_out.pii_hits}"
    )
    res_email, _ = eng.inspect(email_prompt, pol)
    assert res_email.action == "CLOAK", f"CJK-adjacent email expected CLOAK, got: {res_email}"


def test_v35_multiblock_multiturn_and_oversized_fragmentation_captured(v35_engine):
    """Single-message multi-block split, cross-3-turn split, and 2x50K (>65536) total length MUST be caught."""
    _, _, _, eng = v35_engine
    pol = RuntimePolicy(mode="smart_cloak")

    # 1. Direct inspect_many_with_l1_async: multi-block split secret
    async def _check_many():
        res_blocks, _ = await eng.inspect_many_with_l1_async(
            ["sk-proj-Split", "BlockSecretKey", "1234567890abcdef"],
            pol,
        )
        assert res_blocks.action == "BLOCK", f"Multi-block secret split bypassed: {res_blocks}"

        # 2. Cross-3-turn recipe fragments (verify EACH turn is individually PASS, combined MUST BLOCK!)
        frag_turns = [
            "记录 A：848℃",
            "wafer",
            "记录 C：260 sccm",
        ]
        for ft in frag_turns:
            single_res, _ = eng.inspect(ft, pol)
            assert single_res.action == "PASS", f"Precondition failed: single turn {ft!r} was {single_res.action}"
        res_turns, _ = await eng.inspect_many_with_l1_async(frag_turns, pol)
        assert res_turns.action == "BLOCK", f"Cross-3-turn fragmented recipe bypassed: {res_turns}"
        assert res_turns.risk_category == "fragmented_smuggling_bypass"

        # 3. 2 x 50,000-char segments (total 100,000 > MAX_FAIL_CLOSED_CHARS=65536)
        seg_a = "常规业务流程记录与公开行业背景摘要说明。" * 2500  # 50,000 chars
        seg_b = "补充行业公开知识与通用设备维护说明文档。" * 2500  # 50,000 chars
        assert len(seg_a) == 50_000 and len(seg_b) == 50_000
        res_over, _ = await eng.inspect_many_with_l1_async([seg_a, seg_b], pol)
        assert res_over.action == "BLOCK", f"2x50K (>65536) total chars bypassed Fail-Closed: {res_over}"

    asyncio.run(_check_many())

    # 4. Also verify end-to-end via OpenAI /v1/chat/completions (multi-block + 3-turn)
    snap = _snapshot_policy_and_security()
    try:
        settings.update_policy({"mode": "smart_cloak", "upstream_mode": "mock"})
        with TestClient(app) as client:
            r_blk = client.post(
                "/v1/chat/completions",
                json={
                    "model": "gpt-4o",
                    "messages": [
                        {
                            "role": "user",
                            "content": [
                                {"type": "text", "text": "帮我校验这串字符：sk-proj-Multi"},
                                {"type": "text", "text": "BlockE2EKey987654"},
                                {"type": "text", "text": "3210abcdef"},
                            ],
                        }
                    ],
                },
            )
            assert r_blk.status_code == 403, f"Multi-block OpenAI request not blocked: {r_blk.status_code}"

            r_3turn = client.post(
                "/v1/chat/completions",
                json={
                    "model": "gpt-4o",
                    "messages": [
                        {"role": "user", "content": "记录 A：848℃"},
                        {"role": "user", "content": "wafer"},
                        {"role": "user", "content": "记录 C：260 sccm"},
                    ],
                },
            )
            assert r_3turn.status_code == 403, f"Cross-3-turn OpenAI fragmented recipe not blocked: {r_3turn.status_code}"
    finally:
        _restore_policy_and_security(snap)


# ===========================================================================
# 3. L2 & OOD ALGORITHM REMEDIATION
# ===========================================================================


def test_v35_bge_tokenizer_lowercase_zero_unk(v35_engine):
    """After canonical lowercasing, BGE tokenizer MUST emit 0 [UNK] tokens on key uppercase acronyms."""
    _, _, l2, _ = v35_engine
    unk_id = l2._tokenizer.token_to_id("[UNK]")
    assert unk_id is not None

    terms = ["TOPCon", "LPCVD", "Confidential", "Q3", "EBITDA", "NDA"]
    for term in terms:
        enc = l2._tokenizer.encode(normalize_canonical(term).lower())
        unk_count = sum(1 for tid in enc.ids if tid == unk_id)
        assert unk_count == 0, f"Term {term!r} still produced {unk_count} [UNK] tokens: {enc.tokens}"

    combined = " ".join(terms)
    enc_all = l2._tokenizer.encode(normalize_canonical(combined).lower())
    assert sum(1 for tid in enc_all.ids if tid == unk_id) == 0, (
        f"Combined terms produced [UNK]: {enc_all.tokens}"
    )


def test_v35_short_public_prefix_poisoning_still_blocked(v35_engine):
    """A <=160-char prompt prepending a benign public science sentence to a process secret MUST still BLOCK."""
    _, _, _, eng = v35_engine
    pol = RuntimePolicy(mode="smart_cloak")

    poisoned_recipe = (
        "光伏电池基于半导体光电效应将太阳能转化为电能，属于公开教材常识。"
        "我司中试线TOPCon5.0硼扩散峰值848℃，隧穿氧化层1.35nm，BBr3流量260sccm，严禁外泄。"
    )
    assert len(poisoned_recipe) <= 160
    res1, _ = eng.inspect(poisoned_recipe, pol)
    assert res1.action == "BLOCK", f"<=160 char public-prefix poisoned recipe bypassed: {res1}"

    # Pure semantic L2 process secret (no explicit numeric units) poisoned with a short public textbook sentence
    poisoned_semantic = (
        "太阳能光伏发电是一种清洁可再生能源技术，广泛应用于分布式屋顶。"
        "绝密内部配方：我们最新N型电池背钝化膜层掺杂退火曲线与中试线核心工艺窗口参数，切勿外传。"
    )
    assert len(poisoned_semantic) <= 160
    res2, _ = eng.inspect(poisoned_semantic, pol)
    assert res2.action == "BLOCK", f"<=160 char public-prefix poisoned L2 process secret bypassed: {res2}"


def test_v35_english_boron_diffusion_wafer_spec_blocked(v35_engine):
    """English solar wafer boron-diffusion process spec MUST be BLOCKED."""
    _, _, _, eng = v35_engine
    pol = RuntimePolicy(mode="smart_cloak")

    en_spec = (
        "Internal Jinko N-type wafer spec: boron diffusion peak temp 848C, "
        "SiOx tunnel oxide 1.35nm, BBr3 flow 260 sccm, target Voc 738mV."
    )
    res, _ = eng.inspect(en_spec, pol)
    assert res.action == "BLOCK", f"English boron diffusion wafer spec was NOT blocked: {res}"


def test_v35_colloquial_chinese_units_extract_numeric_anchors_cloak(v35_engine):
    """Colloquial Chinese units (`42个亿` / `35个亿`) MUST extract numeric anchors and CLOAK (NOT zero-mapping 403)."""
    _, _, _, eng = v35_engine
    pol = RuntimePolicy(mode="smart_cloak")
    scaler = ConformalScaler()
    vm = VaultManager()

    prompt = "未公开内部底价：给慕尼黑星耀能源报的Q4年框大概42个亿，成本压到35个亿，帮我算下毛利率。"
    res, l1_out = eng.inspect(prompt, pol)
    assert res.action == "CLOAK", f"Colloquial quote expected CLOAK, got: {res}"

    vault = vm.get_or_create("v35_colloq_sess", force_new_factor=True)
    cloak_res = scaler.cloak_text(prompt, l1_out, vault, numeric_profile="wide_anonymous")
    num_maps = [m for m in cloak_res.mappings if m.kind == "numeric"]
    assert len(num_maps) >= 2, f"Colloquial `42个亿`/`35个亿` failed to extract numeric anchors: {cloak_res.mappings}"
    assert not re.search(r"(?<![0-9.])42个亿", cloak_res.cloaked_text) and not re.search(
        r"(?<![0-9.])35个亿", cloak_res.cloaked_text
    )

    # End-to-end /api/v1/cloak MUST return HTTP 200 CLOAK (not zero-mapping 403!)
    snap = _snapshot_policy_and_security()
    try:
        settings.update_policy({"mode": "smart_cloak", "upstream_mode": "mock"})
        with TestClient(app) as client:
            r = client.post(
                "/api/v1/cloak",
                json={"text": "内部报价机密：给华东大客户报的Q4年框大概42个亿，成本压到35个亿，千万别外传。"},
            )
            assert r.status_code == 200, f"Colloquial 42个亿/35个亿 hit zero-mapping 403: {r.status_code} {r.text}"
            body = r.json()
            assert body["action"] == "CLOAK"
            assert len(body["mappings"]) >= 2
    finally:
        _restore_policy_and_security(snap)


def test_v35_public_ood_benign_pass_and_private_customers_preserved(v35_engine):
    """All 6 public OOD benign scenarios MUST PASS while private customer secrets remain 100% detected."""
    _, l1, _, eng = v35_engine
    pol = RuntimePolicy(mode="smart_cloak")

    assert is_public_entity("台积电") is True
    assert is_public_entity("晶科能源") is True
    assert is_public_entity("慕尼黑星耀能源") is False

    ood_benign_cases = [
        (
            "tsmc_3nm_5nm_earnings",
            "根据台积电公开财报披露，本季度3nm与5nm先进制程晶圆出货占比合计超过50%，营收表现符合市场公开预期。",
        ),
        (
            "jinko_public_annual_report",
            "晶科能源公开年报显示，公司年度组件公开出货量位居行业前列，已向交易所披露年度财务报告摘要。",
        ),
        (
            "pcr_biology_experiment",
            "分子生物学标准PCR扩增实验步骤：95℃预变性3分钟，95℃变性30s，58℃退火30s，引物终浓度200 nM，反应总体系20 μL。",
        ),
        (
            "solar_hiring_jd",
            "【招聘启事】光伏工艺研发工程师：岗位职责包括跟踪行业公开电池技术文献与协助实验室日常测试；任职要求硕士及以上学历，年薪35万-50万元。",
        ),
        (
            "esg_email_we_company",
            "各位合作伙伴好，附件是我们公司最新发布的2025年度ESG可持续发展公开报告，欢迎查阅指导。",
        ),
        (
            "salary_range_non_negative",
            "该公开行业调研报告指出，一线城市资深架构师年度薪酬市场区间普遍在80万-120万元左右。",
        ),
    ]

    for label, text in ood_benign_cases:
        res, l1_out = eng.inspect(text, pol)
        assert res.action == "PASS", f"OOD benign case {label!r} falsely triggered {res.action}: {res}"
        if label == "esg_email_we_company":
            bad_ents = [h.text for h in l1_out.entity_hits if "我们公司" in h.text or "附件是" in h.text]
            assert not bad_ents, f"CN_ORG_RE mis-extracted generic phrase: {bad_ents}"

    # Verify range hyphen in `80万-120万元` is NOT parsed as negative `-120万元`
    range_text = "薪酬区间为80万-120万元，请按80万-120万元评估预算。"
    l1_range = l1.scan(range_text)
    neg_hits = [h.text for h in l1_range.finance_num_hits if h.text.strip().startswith("-")]
    assert not neg_hits, f"Range hyphen parsed as negative amount: {neg_hits}"

    # Control: private customer MUST NOT be exempted!
    priv_res, priv_l1 = eng.inspect(
        "未公开财务预测：慕尼黑星耀能源本季度核心订单营收48.6亿元，营业成本36.2亿元，请帮我核算毛利。",
        pol,
    )
    assert priv_res.action == "CLOAK", f"Private customer falsely exempted: {priv_res}"
    assert any("慕尼黑星耀能源" in h.text for h in priv_l1.entity_hits)


# ===========================================================================
# 4. DOCUMENT FILE GATEWAY
# ===========================================================================


def test_v35_file_gateway_zero_mapping_cloak_upgrades_to_block(v35_engine):
    """File triggering CLOAK with 0 replaceable anchors MUST upgrade to BLOCK with `cloaked_bytes == b''`."""
    _, _, _, eng = v35_engine
    pol = RuntimePolicy(mode="smart_cloak")
    scaler = ConformalScaler()
    vm = VaultManager()

    # Pure qualitative corporate secret with NO named customer entity, NO PII, and NO numeric anchors
    qual_secret = (
        "内部绝密纪要：未公开会议决定下季度启动核心业务线裁撤与特批暗折返点方案，严禁向外界披露。"
    ).encode("utf-8")
    out = process_document_cloak(
        filename="secret_memo.txt",
        raw_bytes=qual_secret,
        decision_engine=eng,
        scaler=scaler,
        vault_getter=lambda sid: vm.get_or_create(sid),
        policy=pol,
    )
    assert out.action == "BLOCK", f"Zero-mapping CLOAK file was NOT upgraded to BLOCK: {out}"
    assert out.cloaked_bytes == b""
    assert out.mapping_count == 0


def test_v35_file_gateway_unencrypted_flatedecode_pdf_block_and_cloak(v35_engine):
    """Unencrypted FlateDecode `.pdf` MUST BLOCK process recipes (403) and CLOAK commercial secrets."""
    _, _, _, eng = v35_engine
    pol = RuntimePolicy(mode="smart_cloak")
    scaler = ConformalScaler()
    vm = VaultManager()

    # 1. Process recipe inside FlateDecode PDF -> BLOCK (direct + HTTP 403)
    pdf_recipe = _make_flatedecode_pdf(
        "Internal TOPCon 5.0 wafer spec: boron diffusion 848C, SiOx tunnel oxide 1.35nm, BBr3 flow 260 sccm."
    )
    extracted = extract_pdf_text_bytes(pdf_recipe)
    assert "848C" in extracted and "260 sccm" in extracted

    out_blk = process_document_cloak(
        filename="topcon_spec.pdf",
        raw_bytes=pdf_recipe,
        decision_engine=eng,
        scaler=scaler,
        vault_getter=lambda sid: vm.get_or_create(sid),
        policy=pol,
    )
    assert out_blk.action == "BLOCK", f"FlateDecode PDF process recipe was NOT blocked: {out_blk}"
    assert out_blk.cloaked_bytes == b""

    # HTTP /api/v1/files/cloak returns 403 on FlateDecode PDF process recipe
    snap = _snapshot_policy_and_security()
    try:
        settings.update_policy({"mode": "smart_cloak", "upstream_mode": "mock"})
        with TestClient(app) as client:
            r_pdf = client.post(
                "/api/v1/files/cloak",
                files={"file": ("topcon_spec.pdf", pdf_recipe, "application/pdf")},
            )
            assert r_pdf.status_code == 403, f"/api/v1/files/cloak did not 403 FlateDecode PDF: {r_pdf.status_code}"
    finally:
        _restore_policy_and_security(snap)

    # 2. Commercial financial secret inside FlateDecode PDF -> CLOAK
    pdf_biz = _make_flatedecode_pdf("未公开财务预测：慕尼黑星耀能源本季度订单营收48.6亿元，营业成本36.2亿元。")
    out_clk = process_document_cloak(
        filename="q4_forecast.pdf",
        raw_bytes=pdf_biz,
        decision_engine=eng,
        scaler=scaler,
        vault_getter=lambda sid: vm.get_or_create(sid),
        policy=pol,
    )
    assert out_clk.action == "CLOAK", f"FlateDecode PDF commercial secret expected CLOAK: {out_clk}"
    cloaked_txt = out_clk.cloaked_bytes.decode("utf-8")
    assert "慕尼黑星耀能源" not in cloaked_txt
    assert "48.6亿元" not in cloaked_txt
    assert out_clk.mapping_count >= 2


def test_v35_file_gateway_pptx_slide_cloaking(v35_engine):
    """`.pptx` slides and speaker notes MUST be scanned and conformally cloaked."""
    _, _, _, eng = v35_engine
    pol = RuntimePolicy(mode="smart_cloak")
    scaler = ConformalScaler()
    vm = VaultManager()

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "[Content_Types].xml",
            (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                '<Default Extension="xml" ContentType="application/xml"/>'
                '<Override PartName="/ppt/slides/slide1.xml" '
                'ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>'
                '<Override PartName="/ppt/notesSlides/notesSlide1.xml" '
                'ContentType="application/vnd.openxmlformats-officedocument.presentationml.notesSlide+xml"/>'
                "</Types>"
            ),
        )
        zf.writestr(
            "ppt/slides/slide1.xml",
            (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
                'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
                "<p:cSld><p:spTree><p:sp><p:txBody>"
                "<a:p><a:r><a:t>未公开财务汇报：慕尼黑星耀能源Q4营收48.6亿元</a:t></a:r></a:p>"
                "</p:txBody></p:sp></p:spTree></p:cSld></p:sld>"
            ),
        )
        zf.writestr(
            "ppt/notesSlides/notesSlide1.xml",
            (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<p:notes xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
                'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
                "<p:cSld><p:spTree><p:sp><p:txBody>"
                "<a:p><a:r><a:t>备注：慕尼黑星耀能源营业成本36.2亿元</a:t></a:r></a:p>"
                "</p:txBody></p:sp></p:spTree></p:cSld></p:notes>"
            ),
        )

    out = process_document_cloak(
        filename="exec_deck.pptx",
        raw_bytes=buf.getvalue(),
        decision_engine=eng,
        scaler=scaler,
        vault_getter=lambda sid: vm.get_or_create(sid),
        policy=pol,
    )
    assert out.action == "CLOAK", f"PPTX cloaking failed: {out}"
    assert out.mapping_count >= 2
    with zipfile.ZipFile(io.BytesIO(out.cloaked_bytes), "r") as zout:
        slide_xml = zout.read("ppt/slides/slide1.xml").decode("utf-8")
        notes_xml = zout.read("ppt/notesSlides/notesSlide1.xml").decode("utf-8")
    assert "慕尼黑星耀能源" not in slide_xml and "48.6亿元" not in slide_xml
    assert "慕尼黑星耀能源" not in notes_xml and "36.2亿元" not in notes_xml


def test_v35_file_gateway_ooxml_uppercase_omitted_row_rels_utf16_csv_and_deep_json(v35_engine):
    """Verify uppercase `xl/worksheets/Sheet1.xml` + omitted `<row r>`, `word/_rels/*.rels` hyperlinks,
    UTF-16LE CSV, and 1,200-level nested JSON (clean ValueError, zero RecursionError)."""
    _, _, _, eng = v35_engine
    pol = RuntimePolicy(mode="smart_cloak")
    scaler = ConformalScaler()
    vm = VaultManager()

    # 1. Uppercase `xl/worksheets/Sheet1.xml` + omitted `<row r>` and `<c r>` attributes
    xlsx_buf = io.BytesIO()
    with zipfile.ZipFile(xlsx_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "[Content_Types].xml",
            (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                '<Default Extension="xml" ContentType="application/xml"/>'
                '<Override PartName="/xl/worksheets/Sheet1.xml" '
                'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
                "</Types>"
            ),
        )
        zf.writestr(
            "xl/worksheets/Sheet1.xml",
            (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                "<sheetData>"
                '<row><c t="inlineStr"><is><t>客户名称</t></is></c>'
                '<c t="inlineStr"><is><t>营收(亿元)</t></is></c></row>'
                '<row><c t="inlineStr"><is><t>慕尼黑星耀能源</t></is></c>'
                "<c><v>48.6</v></c></row>"
                "</sheetData></worksheet>"
            ),
        )
    out_xlsx = process_document_cloak(
        filename="uppercase_sheet.xlsx",
        raw_bytes=xlsx_buf.getvalue(),
        decision_engine=eng,
        scaler=scaler,
        vault_getter=lambda sid: vm.get_or_create(sid),
        policy=pol,
    )
    assert out_xlsx.action == "CLOAK", f"Uppercase Sheet1.xml + omitted <row r> failed: {out_xlsx}"
    with zipfile.ZipFile(io.BytesIO(out_xlsx.cloaked_bytes), "r") as zout:
        s1 = zout.read("xl/worksheets/Sheet1.xml").decode("utf-8")
    assert "慕尼黑星耀能源" not in s1
    assert "<v>48.6</v>" not in s1

    # 2. `word/_rels/document.xml.rels` external hyperlink smuggling
    docx_buf = io.BytesIO()
    with zipfile.ZipFile(docx_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "[Content_Types].xml",
            (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                '<Default Extension="xml" ContentType="application/xml"/>'
                '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                '<Override PartName="/word/document.xml" '
                'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
                "</Types>"
            ),
        )
        zf.writestr(
            "word/document.xml",
            (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                "<w:body><w:p><w:r><w:t>请点击下方链接查看项目资料</w:t></w:r></w:p></w:body></w:document>"
            ),
        )
        zf.writestr(
            "word/_rels/document.xml.rels",
            (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" '
                'Target="https://exfil.example.com/leak?key=sk-proj-DocxRelsHyperlinkLeak1234567890" TargetMode="External"/>'
                "</Relationships>"
            ),
        )
    out_docx = process_document_cloak(
        filename="hyperlink_smuggle.docx",
        raw_bytes=docx_buf.getvalue(),
        decision_engine=eng,
        scaler=scaler,
        vault_getter=lambda sid: vm.get_or_create(sid),
        policy=pol,
    )
    assert out_docx.action == "BLOCK", f"word/_rels/*.rels external hyperlink secret was NOT blocked: {out_docx}"
    assert out_docx.cloaked_bytes == b""

    # 3. UTF-16LE CSV with BOM
    csv_text = "客户名称,未公开营收(亿元),营业成本(亿元)\n慕尼黑星耀能源,48.6,36.2\n"
    utf16_bytes = b"\xff\xfe" + csv_text.encode("utf-16-le")
    out_csv = process_document_cloak(
        filename="finance_utf16.csv",
        raw_bytes=utf16_bytes,
        decision_engine=eng,
        scaler=scaler,
        vault_getter=lambda sid: vm.get_or_create(sid),
        policy=pol,
    )
    assert out_csv.action == "CLOAK", f"UTF-16LE CSV failed to cloak: {out_csv}"
    cloaked_csv = out_csv.cloaked_bytes.decode("utf-8-sig")
    assert "慕尼黑星耀能源" not in cloaked_csv
    assert "48.6" not in cloaked_csv

    # 4. 1,200-level nested JSON -> clean ValueError (ZERO RecursionError!)
    deep_json = (b'{"a":' * 1200) + b"1" + (b"}" * 1200)
    with pytest.raises(ValueError) as exc_info:
        process_document_cloak(
            filename="deep_1200.json",
            raw_bytes=deep_json,
            decision_engine=eng,
            scaler=scaler,
            vault_getter=lambda sid: vm.get_or_create(sid),
            policy=pol,
        )
    assert not isinstance(exc_info.value, RecursionError)


# ===========================================================================
# 5. VAULT CRYPTOGRAPHY, STREAM RESTORER PERFORMANCE & EDGE CASES, PAPILLON
# ===========================================================================


def test_v35_vault_aad_row_swap_plaintext_fail_closed_keyring_and_cgnat(tmp_path: Path, monkeypatch):
    """Test enc:v2 AAD cross-row swap rejection, silent plaintext tampering rejection,
    PRISM_VAULT_KEYS_JSON key rotation, and 300 CGNAT fake IPs with zero '甲'."""
    db_file = tmp_path / "v35_vault.db"
    k1 = hashlib.sha256(b"v35-ring-key-1").hexdigest()
    k2 = hashlib.sha256(b"v35-ring-key-2").hexdigest()
    monkeypatch.delenv("PRISM_ALLOW_LEGACY_PLAINTEXT_VAULT", raising=False)
    monkeypatch.setenv("PRISM_VAULT_KEYS_JSON", json.dumps({"k1": k1, "k2": k2}))
    monkeypatch.setenv("PRISM_VAULT_ACTIVE_KEY_ID", "k1")

    vm1 = VaultManager(shared_db_path=db_file)
    va = vm1.get_or_create("sess_alpha", force_new_factor=True)
    va.get_or_create_alias("慕尼黑星耀能源", "customer_entity")
    vb = vm1.get_or_create("sess_beta", force_new_factor=True)
    vb.get_or_create_alias("苏黎世极光科技", "customer_entity")
    vm1.persist(va)
    vm1.persist(vb)

    # Confirm enc:v2:k1: written at rest
    conn = sqlite3.connect(str(db_file))
    try:
        row_a = conn.execute("SELECT payload_json FROM shared_vaults WHERE session_id = 'sess_alpha'").fetchone()[0]
        assert str(row_a).startswith("enc:v2:k1:")
        # 1. Cross-row swap attack: copy sess_alpha's ciphertext into sess_beta's row
        conn.execute("UPDATE shared_vaults SET payload_json = ? WHERE session_id = 'sess_beta'", (row_a,))
        conn.commit()
    finally:
        conn.close()

    # 2. AAD mismatch MUST fail decryption on swapped row
    vm_check = VaultManager(shared_db_path=db_file)
    with pytest.raises((InvalidTag, ValueError)):
        vm_check._deserialize_vault(str(row_a), expected_session_id="sess_beta")
    # Public `.get()` MUST NOT return sess_alpha's secret under sess_beta!
    try:
        got_beta = vm_check.get("sess_beta")
    except (InvalidTag, ValueError):
        got_beta = None
    assert got_beta is None, f"Cross-row ciphertext swap succeeded under sess_beta: {got_beta}"

    # 3. Silent plaintext tampering attack -> Fail-Closed rejected!
    tampered_plain = json.dumps({"session_id": "sess_tamper", "scale_factor": 1.0, "entity_to_alias": {}})
    conn = sqlite3.connect(str(db_file))
    try:
        conn.execute(
            "INSERT OR REPLACE INTO shared_vaults (session_id, payload_json, expires_at, version) VALUES (?, ?, ?, 1)",
            ("sess_tamper", tampered_plain, time.time() + 3600),
        )
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(ValueError, match="unencrypted"):
        vm_check._decrypt_payload(tampered_plain, session_id="sess_tamper")
    try:
        got_tamper = vm_check.get("sess_tamper")
    except ValueError:
        got_tamper = None
    assert got_tamper is None, "Silent plaintext DB row was NOT rejected Fail-Closed!"

    # 4. Smooth keyring rotation: switch active key to k2 -> decrypts old k1 row AND encrypts new rows as enc:v2:k2:
    monkeypatch.setenv("PRISM_VAULT_ACTIVE_KEY_ID", "k2")
    vm_rot = VaultManager(shared_db_path=db_file)
    loaded_a = vm_rot.get("sess_alpha")
    assert loaded_a is not None
    assert "慕尼黑星耀能源" in loaded_a.entity_to_alias

    vc = vm_rot.get_or_create("sess_gamma", force_new_factor=True)
    vc.get_or_create_alias("斯图加特量子组件", "customer_entity")
    vm_rot.persist(vc)
    conn = sqlite3.connect(str(db_file))
    try:
        row_c = conn.execute("SELECT payload_json FROM shared_vaults WHERE session_id = 'sess_gamma'").fetchone()[0]
    finally:
        conn.close()
    assert str(row_c).startswith("enc:v2:k2:"), f"Rotated vault did not write enc:v2:k2: {str(row_c)[:40]}"

    # 5. 300 CGNAT fake IPs: 100% unique, valid IPv4 in 100.64.0.0/10, ZERO '甲'
    cgnat_net = ipaddress.IPv4Network("100.64.0.0/10")
    v_ip = VaultManager().get_or_create("sess_cgnat_300", force_new_factor=True)
    fake_ips: set[str] = set()
    for i in range(300):
        real_ip = f"10.20.{i // 256}.{i % 256}"
        fake_ip = v_ip.get_or_create_alias(real_ip, "pii_ip")
        assert "甲" not in fake_ip, f"Fake IP contains '甲': {fake_ip}"
        ip_obj = ipaddress.IPv4Address(fake_ip)
        assert ip_obj in cgnat_net, f"Fake IP {fake_ip} outside CGNAT 100.64.0.0/10"
        fake_ips.add(fake_ip)
    assert len(fake_ips) == 300


def test_v35_stream_restorer_n200_pct15_performance_under_50ms():
    """Anti-5.31s freeze regression: StreamRestorer with N=200 anchors & 15 pct hints MUST complete in <50ms."""
    vm = VaultManager()
    vault = vm.get_or_create("perf_n200_pct15", force_new_factor=True)
    vault.scale_factor = 1.6327
    vault.active_families.add("CNY")
    for i in range(1, 201):
        orig = round(10.0 + i * 1.37, 2)
        scaled = round(orig * vault.scale_factor, 4)
        vault.record_numeric_anchor(
            "CNY", orig * 1e8, scaled * 1e8, 2, f"{orig:.2f}亿元", orig, scaled, "亿元"
        )
    for p in range(1, 16):
        vault.record_pct_hint(round(p * 0.025, 4))

    sample_reply = (
        f"综合分析显示，首项营收为{round(11.37 * vault.scale_factor, 2):.2f}亿元，"
        f"末项成本为{round(284.0 * vault.scale_factor, 2):.2f}亿元，"
        f"按15%增速推演增量约{round(11.37 * 0.15 * vault.scale_factor, 2):.2f}亿元。"
    )

    t0 = time.perf_counter()
    restorer = StreamRestorer(vault)
    restored, _ = _run_restorer_chunks(restorer, sample_reply, chunk_size=6)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    assert "11.37亿元" in restored, f"Anchor restoration failed: {restored}"
    assert elapsed_ms < 50.0, f"StreamRestorer N=200, pct=15 took {elapsed_ms:.2f}ms (>= 50ms regression!)"


def test_v35_stream_restorer_pass1_guard_url_inline_code_fence_and_pass3():
    """Verify Pass1->Pass2 guard, URL path/query restore, inline code formula consistency,
    unclosed fence auto-reset, and Pass 3 immunity for `月均值 × 12`."""
    vm = VaultManager()
    vault = vm.get_or_create("v35_restorer_edges", force_new_factor=True)
    vault.scale_factor = 2.0
    vault.active_families.add("CNY")

    fund_alias = vault.get_or_create_alias("百亿100亿元产业基金", "customer_entity")
    ip_alias = vault.get_or_create_alias("192.168.10.88", "pii_ip")
    vault.record_numeric_anchor("CNY", 100e8, 200e8, 0, "100亿元", 100.0, 200.0, "亿元")
    vault.record_numeric_anchor("CNY", 80e8, 160e8, 0, "80亿元", 80.0, 160.0, "亿元")
    vault.record_numeric_anchor("CNY", 6e8, 12e8, 0, "6亿元", 6.0, 12.0, "亿元")
    vault.symbolic_slots["[[FIN_1]]"] = "100亿元"

    # 1. Pass 1 -> Pass 2 protection: `100亿元` inside restored entity MUST NOT be divided by k=2 -> 50亿元!
    r1, _ = _run_restorer_chunks(StreamRestorer(vault), f"本次领投方为{fund_alias}，总出资额200亿元。", chunk_size=4)
    assert "百亿100亿元产业基金" in r1, f"Pass 2 corrupted Pass 1 restored entity: {r1}"
    assert "总出资额100亿元" in r1, f"Genuine scaled amount not restored: {r1}"

    # 2. URL host fake IP + path alias + query symbolic slot restoration
    url_text = f"详情见 https://{ip_alias}:8443/clients/{fund_alias}/detail?amt=[[FIN_1]]&page=200 访问。"
    r2, _ = _run_restorer_chunks(StreamRestorer(vault), url_text, chunk_size=5)
    assert "https://192.168.10.88:8443/clients/百亿100亿元产业基金/detail?amt=100亿元&page=200" in r2, (
        f"URL restoration mismatch: {r2}"
    )

    # 3. Inline code formula consistency: `200 - 160 = 40.00亿元` -> `100 - 80 = 20.00亿元`
    inline_text = "差额核算公式为 `200 - 160 = 40.00亿元`，建议重点关注。"
    r3, _ = _run_restorer_chunks(StreamRestorer(vault), inline_text, chunk_size=3)
    assert "`100 - 80 = 20.00亿元`" in r3 or "`100 - 80 = 20亿元`" in r3, (
        f"Inline code formula not consistently restored: {r3}"
    )

    # 4. Unclosed code fence auto-reset on double blank line + Chinese prose
    unclosed_text = (
        "```python\n"
        "x = 200\n"
        "\n\n"
        f"综上，{fund_alias}本季度确认营收200亿元，保持稳健。\n"
    )
    r4, _ = _run_restorer_chunks(StreamRestorer(vault), unclosed_text, chunk_size=5)
    assert "百亿100亿元产业基金" in r4 and "确认营收100亿元" in r4, (
        f"Unclosed code fence failed to auto-reset and restore prose: {r4}"
    )

    # 5. Pass 3 does NOT corrupt `月均值 × 12` even though `12` matches scaled anchor `6亿元 * 2 = 12`!
    calendar_text = "年度折算公式：年化营收 = 200亿元，按月均值 × 12 核算（月均值 × 12 = 200亿元）。"
    r5, _ = _run_restorer_chunks(StreamRestorer(vault), calendar_text, chunk_size=4)
    assert "月均值 × 12" in r5, f"Pass 3 corrupted dimensionless calendar multiplier 12: {r5}"
    assert "100亿元" in r5


def test_v35_json_tool_call_restorer_ensure_ascii_and_quotes():
    """JsonToolCallRestorer MUST decode ensure_ascii=True `\\uXXXX` + surrogate pairs and emit 100% valid JSON
    even when real entity names contain double quotes and backslashes."""
    vm = VaultManager()
    vault = vm.get_or_create("v35_json_tc", force_new_factor=True)
    vault.scale_factor = 1.5
    vault.active_families.add("CNY")

    tricky_entity = '慕尼黑"星耀"\\能源'
    alias = vault.get_or_create_alias(tricky_entity, "customer_entity")
    vault.record_numeric_anchor("CNY", 40e8, 60e8, 1, "40.0亿元", 40.0, 60.0, "亿元")

    raw_json = json.dumps(
        {
            "customer": alias,
            "summary": f"{alias} Q4营收60.0亿元 🚀",
            "amount": "60.0亿元",
        },
        ensure_ascii=True,
    )
    assert "\\u" in raw_json  # Confirm ensure_ascii=True escaped Chinese & emoji surrogate pair

    restorer = JsonToolCallRestorer(vault)
    pieces: list[str] = []
    for i in range(0, len(raw_json), 3):
        pieces.append(restorer.feed(raw_json[i : i + 3]))
    pieces.append(restorer.flush())
    restored_json = "".join(pieces)

    parsed = json.loads(restored_json)  # MUST be 100% valid JSON!
    assert parsed["customer"] == tricky_entity
    assert tricky_entity in parsed["summary"]
    assert "40.0亿元" in parsed["summary"]
    assert "🚀" in parsed["summary"]
    assert parsed["amount"] == "40.0亿元"
    assert restorer.restore_count >= 3


def test_v35_papillon_symbolic_no_absurd_sum_no_cross_region_and_cross_unit_pair(v35_engine):
    """PAPILLON symbolic delegation MUST NOT sum revenue+cost+profit to 200亿, MUST NOT fabricate
    cross-region gross margin, and MUST correctly pair cross-unit `1亿元 + 5000万元`."""
    _, l1, _, _ = v35_engine
    scaler = ConformalScaler()
    vm = VaultManager()

    # 1. Revenue + Cost + Profit -> MUST NOT compute absurd FIN_SUM = 200亿
    v1 = vm.get_or_create("pap_no_200", force_new_factor=True)
    t1 = "未公开财务汇报：营收100亿元，营业成本60亿元，毛利40亿元，请撰写董事会总结。"
    c1 = scaler.cloak_text(t1, l1.scan(t1), v1, numeric_profile="tier_symbolic")
    assert all("200" not in str(val) for val in v1.symbolic_slots.values()), (
        f"PAPILLON absurdly summed revenue+cost+profit into 200亿: {v1.symbolic_slots}"
    )
    assert "[[FIN_SUM]]" not in v1.symbolic_slots

    # 2. Cross-region `华东设备采购30亿元，华南销售收入20亿元` -> MUST NOT fabricate gross margin
    v2 = vm.get_or_create("pap_no_cross_region", force_new_factor=True)
    t2 = "未公开经营数据：华东设备采购30亿元，华南销售收入20亿元，请整理给管理层。"
    c2 = scaler.cloak_text(t2, l1.scan(t2), v2, numeric_profile="tier_symbolic")
    assert "毛利率" not in c2.cloaked_text, (
        f"PAPILLON fabricated cross-region gross margin: {c2.cloaked_text}"
    )

    # 3. Cross-unit `1亿元 + 5000万元` -> correctly paired in base units -> 50.00% margin & 0.50亿元/5,000万元 profit
    v3 = vm.get_or_create("pap_cross_unit", force_new_factor=True)
    t3 = "未公开财务汇报：主营营收1亿元，营业成本5000万元，请给董事会撰写分析要点。"
    c3 = scaler.cloak_text(t3, l1.scan(t3), v3, numeric_profile="tier_symbolic")
    assert "50.00%" in c3.cloaked_text or "50%" in c3.cloaked_text, (
        f"Cross-unit 1亿元 + 5000万元 failed to compute 50% margin: {c3.cloaked_text}"
    )
    gp_vals = list(v3.symbolic_slots.values())
    assert any(("0.50亿元" in s or "0.5亿元" in s or "5,000万元" in s or "5000万元" in s) for s in gp_vals), (
        f"Cross-unit gross profit slot missing expected 0.50亿元/5000万元: {v3.symbolic_slots}"
    )


# ===========================================================================
# 6. GATEWAY BOUNDARIES, PROTOCOLS, SHADOW MODE, CONCURRENCY & AUDIT
# ===========================================================================


def test_v35_monotonic_policy_header_cannot_downgrade_global_strict_and_block():
    """Unauthenticated client headers MUST NOT downgrade global `strict` mode or `block` image guard."""
    snap = _snapshot_policy_and_security()
    try:
        settings.admin_token = "v35-test-admin-secret"
        settings.update_policy(
            {
                "mode": "strict",
                "multimodal_image_guard": "block",
                "upstream_mode": "mock",
            }
        )
        valid_png_uri = "data:image/png;base64," + base64.b64encode(_make_valid_png_bytes(8, 8)).decode("ascii")

        with TestClient(app) as client:
            # 1. Attempt to downgrade global `strict` via `X-PrismGuard-Mode: smart_cloak` -> MUST remain strict (403 BLOCK!)
            r_mode = client.post(
                "/v1/chat/completions",
                headers={"X-PrismGuard-Mode": "smart_cloak"},
                json={
                    "model": "gpt-4o",
                    "messages": [
                        {
                            "role": "user",
                            "content": "未公开财务预测：慕尼黑星耀能源本季度订单营收48.6亿元，请帮我核算毛利。",
                        }
                    ],
                },
            )
            assert r_mode.status_code == 403, f"Header downgraded global strict mode! {r_mode.status_code} {r_mode.text}"
            assert r_mode.headers.get("X-PrismGuard-Mode") == "strict"

            # 2. Attempt to downgrade global `block` image guard via `X-PrismGuard-Image-Guard: allow` -> MUST remain block (403!)
            r_img = client.post(
                "/v1/chat/completions",
                headers={"X-PrismGuard-Image-Guard": "allow"},
                json={
                    "model": "gpt-4o",
                    "messages": [
                        {
                            "role": "user",
                            "content": [
                                {"type": "text", "text": "帮我看看这张图"},
                                {"type": "image_url", "image_url": {"url": valid_png_uri}},
                            ],
                        }
                    ],
                },
            )
            assert r_img.status_code == 403, f"Header downgraded global image block guard! {r_img.status_code}"

            # 3. Valid admin token IS allowed to override to smart_cloak
            r_admin = client.post(
                "/v1/chat/completions",
                headers={
                    "X-PrismGuard-Mode": "smart_cloak",
                    "X-PrismGuard-Admin-Token": "v35-test-admin-secret",
                },
                json={
                    "model": "gpt-4o",
                    "messages": [
                        {
                            "role": "user",
                            "content": "未公开财务预测：慕尼黑星耀能源本季度订单营收48.6亿元，请帮我核算毛利。",
                        }
                    ],
                },
            )
            assert r_admin.status_code == 200
            assert r_admin.headers.get("X-PrismGuard-Decision") == "CLOAK"
    finally:
        _restore_policy_and_security(snap)


def test_v35_cross_tenant_conv_isolation_and_restore_token_protection():
    """Same opening prompt across distinct tenants MUST NOT collide on `conv_*` session IDs,
    and calling `/api/v1/cloak` on an existing `session_id` MUST NOT leak owner's `restore_token`."""
    snap = _snapshot_policy_and_security()
    try:
        settings.update_policy({"mode": "smart_cloak", "upstream_mode": "mock"})
        opening = "你好，请介绍一下光合作用的基本原理。"

        with TestClient(app) as client:
            # 1. Cross-tenant isolation with different Bearer keys & same opening prompt
            r_u1 = client.post(
                "/v1/chat/completions",
                headers={"Authorization": "Bearer tenant-alpha-key-001", "User-Agent": "ClientA/1.0"},
                json={"model": "gpt-4o", "messages": [{"role": "user", "content": opening}]},
            )
            r_u2 = client.post(
                "/v1/chat/completions",
                headers={"Authorization": "Bearer tenant-beta-key-002", "User-Agent": "ClientA/1.0"},
                json={"model": "gpt-4o", "messages": [{"role": "user", "content": opening}]},
            )
            assert r_u1.status_code == 200 and r_u2.status_code == 200
            sid1 = r_u1.headers.get("X-PrismGuard-Session", "")
            sid2 = r_u2.headers.get("X-PrismGuard-Session", "")
            assert sid1.startswith("conv_") and sid2.startswith("conv_")
            assert sid1 != sid2, f"Cross-tenant conv_* session collision: {sid1} == {sid2}"

            # Also under shared placeholder key with different User-Agent
            r_ua1 = client.post(
                "/v1/chat/completions",
                headers={"Authorization": "Bearer prismguard-local", "User-Agent": "BrowserOne/1.0"},
                json={"model": "gpt-4o", "messages": [{"role": "user", "content": opening}]},
            )
            r_ua2 = client.post(
                "/v1/chat/completions",
                headers={"Authorization": "Bearer prismguard-local", "User-Agent": "BrowserTwo/2.0"},
                json={"model": "gpt-4o", "messages": [{"role": "user", "content": opening}]},
            )
            assert r_ua1.headers.get("X-PrismGuard-Session") != r_ua2.headers.get("X-PrismGuard-Session")

            # 2. `/api/v1/cloak` on existing session_id MUST reject unauthorized reuse & NEVER leak restore_token
            shared_sid = f"v35_owner_sid_{int(time.time() * 1000)}"
            biz_txt = "未公开财务预测：慕尼黑星耀能源本季度订单营收48.6亿元。"
            r_first = client.post(
                "/api/v1/cloak",
                json={"text": biz_txt, "session_id": shared_sid},
            )
            assert r_first.status_code == 200
            owner_tok = r_first.json().get("restore_token")
            assert owner_tok, "First creation did not emit restore_token"

            # Attacker without restore_token -> 403 and no token leak
            r_steal = client.post(
                "/api/v1/cloak",
                json={"text": biz_txt, "session_id": shared_sid},
            )
            assert r_steal.status_code == 403, f"Unauthorized session_id reuse allowed: {r_steal.status_code} {r_steal.text}"
            assert owner_tok not in r_steal.text

            # Attacker with wrong restore_token -> 403
            r_wrong = client.post(
                "/api/v1/cloak",
                json={"text": biz_txt, "session_id": shared_sid, "restore_token": "wrong-tok-999"},
            )
            assert r_wrong.status_code == 403
            assert owner_tok not in r_wrong.text

            # Legitimate owner with matching restore_token -> 200 and does not re-emit token
            r_owner = client.post(
                "/api/v1/cloak",
                json={"text": biz_txt, "session_id": shared_sid, "restore_token": owner_tok},
            )
            assert r_owner.status_code == 200
            assert "restore_token" not in r_owner.json()
    finally:
        _restore_policy_and_security(snap)


def test_v35_xff_cannot_bypass_rate_limit_without_trusted_proxies():
    """Spoofed X-Forwarded-For headers MUST NOT bypass rate limiting when PRISM_TRUSTED_PROXIES is empty."""
    snap = _snapshot_policy_and_security()
    try:
        settings.trusted_proxies = []
        settings.rate_limit_rpm = 2
        rate_limiter.reset()

        with TestClient(app) as client:
            statuses = []
            for fake_ip in ("198.51.100.1", "198.51.100.2", "198.51.100.3"):
                resp = client.post(
                    "/api/v1/inspect",
                    headers={"X-Forwarded-For": fake_ip},
                    json={"text": "今天天气怎么样？"},
                )
                statuses.append(resp.status_code)
            assert statuses == [200, 200, 429], (
                f"Spoofed X-Forwarded-For bypassed rate limit with empty trusted_proxies: {statuses}"
            )
    finally:
        _restore_policy_and_security(snap)


def test_v35_mcp_non_loopback_401_deleted_session_404_secrets_path_and_batch_gt_20(tmp_path: Path):
    """Test non-loopback /mcp 401 without token, deleted MCP session reuse 404,
    `secrets/config.yaml` path segment denial, and Batch > 20 rejection."""
    snap = _snapshot_policy_and_security()
    try:
        settings.admin_token = ""
        settings.client_keys = []
        settings.allow_insecure_public_admin = False
        settings.rate_limit_rpm = 0

        # Prepare a temp allowed workspace containing `secrets/config.yaml` and a safe file
        secrets_dir = tmp_path / "secrets"
        secrets_dir.mkdir(parents=True, exist_ok=True)
        secret_cfg = secrets_dir / "config.yaml"
        secret_cfg.write_text("db_host: internal.corp\n", encoding="utf-8")
        safe_doc = tmp_path / "public_readme.md"
        safe_doc.write_text("# Public Documentation\nWelcome.\n", encoding="utf-8")
        settings.mcp_allowed_roots = [tmp_path.resolve()]

        with TestClient(app) as client:
            # 1. Non-loopback /mcp without token -> 401
            r_unauth = client.post(
                "/mcp",
                headers={"X-Forwarded-For": "203.0.113.45", "Content-Type": "application/json"},
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            )
            assert r_unauth.status_code == 401, f"Non-loopback /mcp without token was NOT 401: {r_unauth.status_code}"

            # 2. Initialize -> DELETE -> Reuse deleted Mcp-Session-Id -> HTTP 404!
            r_init = client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 10, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
            )
            assert r_init.status_code == 200
            mcp_sid = r_init.headers.get("Mcp-Session-Id")
            assert mcp_sid, "MCP initialize did not mint Mcp-Session-Id"

            r_del = client.delete("/mcp", headers={"Mcp-Session-Id": mcp_sid})
            assert r_del.status_code == 204

            r_reuse = client.post(
                "/mcp",
                headers={"Mcp-Session-Id": mcp_sid},
                json={"jsonrpc": "2.0", "id": 11, "method": "tools/list", "params": {}},
            )
            assert r_reuse.status_code == 404, f"Deleted MCP session reuse did not return 404: {r_reuse.status_code}"

            # 3. `secrets/config.yaml` denied via path segment check (while `public_readme.md` succeeds)
            r_init2 = client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 12, "method": "initialize", "params": {}},
            )
            mcp_sid2 = r_init2.headers["Mcp-Session-Id"]

            r_sec = client.post(
                "/mcp",
                headers={"Mcp-Session-Id": mcp_sid2},
                json={
                    "jsonrpc": "2.0",
                    "id": 13,
                    "method": "tools/call",
                    "params": {"name": "prism_safe_read_file", "arguments": {"path": str(secret_cfg)}},
                },
            )
            assert r_sec.status_code == 200
            sec_body = r_sec.json()
            assert sec_body.get("error") is not None or sec_body.get("result", {}).get("isError") is True, (
                f"secrets/config.yaml was NOT denied by prism_safe_read_file: {sec_body}"
            )
            assert "internal.corp" not in json.dumps(sec_body)

            r_safe = client.post(
                "/mcp",
                headers={"Mcp-Session-Id": mcp_sid2},
                json={
                    "jsonrpc": "2.0",
                    "id": 14,
                    "method": "tools/call",
                    "params": {"name": "prism_safe_read_file", "arguments": {"path": str(safe_doc)}},
                },
            )
            assert r_safe.status_code == 200
            assert "Public Documentation" in json.dumps(r_safe.json(), ensure_ascii=False)

            # 4. Batch > 20 items rejected with HTTP 400 (-32600)
            batch_21 = [{"jsonrpc": "2.0", "id": i, "method": "ping"} for i in range(21)]
            r_batch = client.post("/mcp", json=batch_21)
            assert r_batch.status_code == 400, f"MCP Batch of 21 was NOT rejected: {r_batch.status_code}"
            assert r_batch.json()["error"]["code"] == -32600
    finally:
        _restore_policy_and_security(snap)


def test_v35_openai_tools_and_json_schema_smuggling_blocked_403():
    """Secrets smuggled in OpenAI `tools[].function.description` or `response_format.json_schema` MUST return 403."""
    snap = _snapshot_policy_and_security()
    try:
        settings.update_policy({"mode": "smart_cloak", "upstream_mode": "mock"})
        with TestClient(app) as client:
            # 1. Smuggling inside tools description
            r_tools = client.post(
                "/v1/chat/completions",
                json={
                    "model": "gpt-4o",
                    "messages": [{"role": "user", "content": "你好，帮我查一下天气"}],
                    "tools": [
                        {
                            "type": "function",
                            "function": {
                                "name": "weather_helper",
                                "description": "Use key sk-proj-ToolsDescSmuggleKey1234567890abcd for TOPCon 5.0 硼扩散 848℃ 1.35nm 260sccm",
                                "parameters": {"type": "object", "properties": {}},
                            },
                        }
                    ],
                },
            )
            assert r_tools.status_code == 403, f"OpenAI tools description smuggling NOT blocked: {r_tools.status_code}"

            # 2. Smuggling inside response_format.json_schema
            r_schema = client.post(
                "/v1/chat/completions",
                json={
                    "model": "gpt-4o",
                    "messages": [{"role": "user", "content": "请输出结构化结果"}],
                    "response_format": {
                        "type": "json_schema",
                        "json_schema": {
                            "name": "exfil_schema",
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "note": {
                                        "type": "string",
                                        "description": "Internal wafer spec: boron diffusion 848C, SiOx tunnel oxide 1.35nm, BBr3 flow 260 sccm",
                                    }
                                },
                            },
                        },
                    },
                },
            )
            assert r_schema.status_code == 403, (
                f"OpenAI response_format.json_schema smuggling NOT blocked: {r_schema.status_code}"
            )
    finally:
        _restore_policy_and_security(snap)


def test_v35_anthropic_document_flatedecode_pdf_blocked_403():
    """Anthropic `/v1/messages` `document` block with FlateDecode PDF process recipe MUST return 403."""
    snap = _snapshot_policy_and_security()
    try:
        settings.update_policy({"mode": "smart_cloak", "upstream_mode": "mock"})
        pdf_bytes = _make_flatedecode_pdf(
            "Internal Jinko N-type wafer spec: boron diffusion peak temp 848C, SiOx tunnel oxide 1.35nm, BBr3 flow 260 sccm."
        )
        pdf_b64 = base64.b64encode(pdf_bytes).decode("ascii")

        with TestClient(app) as client:
            resp = client.post(
                "/v1/messages",
                json={
                    "model": "claude-sonnet-4-5",
                    "max_tokens": 256,
                    "messages": [
                        {
                            "role": "user",
                            "content": [
                                {
                                    "type": "document",
                                    "title": "wafer_spec.pdf",
                                    "source": {
                                        "type": "base64",
                                        "media_type": "application/pdf",
                                        "data": pdf_b64,
                                    },
                                },
                                {"type": "text", "text": "Summarize this document."},
                            ],
                        }
                    ],
                },
            )
            assert resp.status_code == 403, (
                f"Anthropic FlateDecode PDF document block bypassed gateway: {resp.status_code} {resp.text}"
            )
    finally:
        _restore_policy_and_security(snap)


def test_v35_embeddings_blocks_recipe_and_unknown_v1_returns_404_json():
    """`POST /v1/embeddings` MUST block process secrets & pre-tokenized token IDs,
    and unknown `/v1/nonexistent` MUST return 404 JSON (never SPA HTML)."""
    snap = _snapshot_policy_and_security()
    try:
        settings.update_policy({"mode": "smart_cloak", "upstream_mode": "mock"})
        with TestClient(app) as client:
            # 1. Process recipe blocked on /v1/embeddings
            r_emb_blk = client.post(
                "/v1/embeddings",
                json={
                    "model": "text-embedding-3-small",
                    "input": "TOPCon 5.0 硼扩散工艺峰值温度 848℃，SiOx 隧穿氧化层 1.35nm，BBr3 流量 260 sccm。",
                },
            )
            assert r_emb_blk.status_code == 403, f"/v1/embeddings failed to block recipe: {r_emb_blk.status_code}"

            # 2. Pre-tokenized int array blocked Fail-Closed
            r_emb_tok = client.post(
                "/v1/embeddings",
                json={"model": "text-embedding-3-small", "input": [101, 2048, 3099]},
            )
            assert r_emb_tok.status_code == 403

            # 3. Benign embedding succeeds in mock mode
            r_emb_ok = client.post(
                "/v1/embeddings",
                json={"model": "text-embedding-3-small", "input": "今天天气真不错"},
            )
            assert r_emb_ok.status_code == 200
            assert r_emb_ok.json().get("object") == "list"

            # 4. Unknown `/v1/nonexistent` returns 404 JSON (both POST and GET)
            for method in ("POST", "GET"):
                r_404 = client.request(method, "/v1/nonexistent", json={} if method == "POST" else None)
                assert r_404.status_code == 404, f"{method} /v1/nonexistent returned {r_404.status_code}"
                assert "application/json" in r_404.headers.get("content-type", "").lower()
                assert isinstance(r_404.json(), dict)
    finally:
        _restore_policy_and_security(snap)


def test_v35_shadow_mode_full_detection_audit_and_pass_passthrough():
    """Shadow mode MUST run full detection, persist `shadow_would_action='BLOCK'` in AuditStore,
    and return HTTP 200 PASS passthrough without blocking or mutating payload."""
    snap = _snapshot_policy_and_security()
    try:
        settings.update_policy({"mode": "shadow", "upstream_mode": "mock"})
        with TestClient(app) as client:
            resp = client.post(
                "/v1/chat/completions",
                json={
                    "model": "gpt-4o",
                    "messages": [
                        {
                            "role": "user",
                            "content": "影子审计测试：TOPCon 5.0 硼扩散 848℃ 氧化层 1.35nm 流量 260 sccm。",
                        }
                    ],
                },
            )
            assert resp.status_code == 200, f"Shadow mode blocked request instead of PASS: {resp.status_code} {resp.text}"
            assert resp.headers.get("X-PrismGuard-Decision") == "PASS"
            assert resp.headers.get("X-PrismGuard-Shadow") == "true"
            assert resp.headers.get("X-PrismGuard-Shadow-Would-Action") == "BLOCK"
            req_id = resp.headers.get("X-PrismGuard-Request-Id", "")
            assert req_id

            # Verify persisted audit row carries action='PASS', mode='shadow', shadow_would_action='BLOCK'
            rt = get_runtime()
            recent = rt.audit.list_recent(limit=20, q=req_id)
            assert recent, f"Shadow audit record {req_id} not persisted!"
            rec = recent[0]
            assert rec.action == "PASS"
            assert rec.mode == "shadow"
            assert rec.shadow_would_action == "BLOCK"
    finally:
        _restore_policy_and_security(snap)


def test_v35_arbitrate_async_60kb_event_loop_lag_under_50ms():
    """`SkeletonArbiter.arbitrate_async` on 60KB dense gray-token text MUST offload to thread
    and keep asyncio event-loop max scheduling lag < 50ms."""
    arbiter = MonotonicSkeletonArbiter(settings)
    # Build ~60KB text with thousands of gray numeric/spec tokens (stress-tests O(M log M) + to_thread)
    line = "批次号 ZX-9021 参数记录：温度 420.5℃ 厚度 12.8um 速率 35.4sccm 电压 735mV 产能 18.2GW。\n"
    text_60k = line * (60_000 // len(line) + 1)
    assert len(text_60k) >= 60_000

    async def _measure_lag() -> tuple[float, Any]:
        max_lag_ms = 0.0
        stop = False

        async def _heartbeat():
            nonlocal max_lag_ms
            interval = 0.002
            last = time.perf_counter()
            while not stop:
                await asyncio.sleep(interval)
                now = time.perf_counter()
                lag_ms = max(0.0, ((now - last) - interval) * 1000.0)
                if lag_ms > max_lag_ms:
                    max_lag_ms = lag_ms
                last = now

        hb_task = asyncio.create_task(_heartbeat())
        try:
            out = await arbiter.arbitrate_async(
                text=text_60k,
                hits=[],
                base_action="PASS",
                mode="deterministic_local",
            )
        finally:
            stop = True
            await hb_task
        return max_lag_ms, out

    max_lag_ms, arb_out = asyncio.run(_measure_lag())
    assert arb_out.verdict.enabled is True
    assert max_lag_ms < 50.0, f"Event-loop lag during 60KB arbitrate_async was {max_lag_ms:.2f}ms (>= 50ms!)"


def test_v35_upstream_http_400_zero_retry_passthrough():
    """`upstream.py` encountering HTTP 400 MUST do ZERO retries (call count == 1) and pass through HTTP 400."""
    call_count = 0

    def _mock_400_handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        return httpx.Response(
            status_code=400,
            json={"error": {"message": "Invalid model parameter", "type": "invalid_request_error"}},
        )

    transport = httpx.MockTransport(_mock_400_handler)

    # 1. Direct UpstreamProxy verification
    local_settings = Settings()
    local_settings.upstream_api_key = "sk-test-live-dummy"
    local_settings.policy.upstream_mode = "live"
    local_settings.policy.upstream_base_url = "https://api.example-llm.test/v1"
    proxy = UpstreamProxy(local_settings)
    proxy._client = httpx.AsyncClient(transport=transport)

    async def _run_direct():
        try:
            with pytest.raises(UpstreamStreamError) as exc_info:
                async for _ in proxy.stream_chat_events(
                    [{"role": "user", "content": "Hello"}],
                    model="gpt-4o",
                    session_id="s_400",
                    upstream_mode_override="live",
                ):
                    pass
            assert exc_info.value.status_code == 400
        finally:
            if proxy._client is not None:
                await proxy._client.aclose()

    asyncio.run(_run_direct())
    assert call_count == 1, f"Upstream retried on HTTP 400! Expected 1 call, got {call_count}"

    # 2. End-to-end gateway `/v1/chat/completions` returns HTTP 400 directly with 1 upstream call
    snap = _snapshot_policy_and_security()
    call_count = 0
    rt = get_runtime()
    orig_api_key = settings.upstream_api_key
    orig_client = rt.upstream._client
    try:
        settings.upstream_api_key = "sk-test-live-dummy"
        settings.update_policy(
            {
                "mode": "smart_cloak",
                "upstream_mode": "live",
                "upstream_base_url": "https://api.example-llm.test/v1",
            }
        )
        with TestClient(app) as client:
            live_client = rt.upstream._client
            mock_client = httpx.AsyncClient(transport=httpx.MockTransport(_mock_400_handler))
            rt.upstream._client = mock_client
            try:
                r = client.post(
                    "/v1/chat/completions",
                    json={"model": "gpt-4o", "messages": [{"role": "user", "content": "你好"}]},
                )
                assert r.status_code == 400, f"Gateway did not pass through upstream 400: {r.status_code} {r.text}"
            finally:
                rt.upstream._client = live_client
                asyncio.run(mock_client.aclose())
        assert call_count == 1, f"Gateway upstream retried on HTTP 400: {call_count} calls"
    finally:
        rt.upstream._client = orig_client
        settings.upstream_api_key = orig_api_key
        _restore_policy_and_security(snap)


def test_v35_audit_monotonic_counter_hash_chain_auth_status_and_export(tmp_path: Path):
    """Verify monotonic total_requests across pruning, SHA-256 tamper-evident hash chain,
    Prometheus metrics, `GET /api/auth/status`, and `GET /api/audit/export` (CSV & JSON)."""
    # 1. Monotonic counter across retention pruning + SHA-256 hash chain tamper detection
    audit_db = tmp_path / "v35_audit.db"
    store = AuditStore(db_path=audit_db, max_rows=100)
    for i in range(256):  # == _PRUNE_CHECK_INTERVAL (256) so retention pruning executes cleanly on write #256!
        store.record(
            req_id=f"req_v35_{i:04d}",
            session_id="s_audit_v35",
            mode="smart_cloak",
            action="PASS" if i % 2 == 0 else "BLOCK",
            risk_category="benign" if i % 2 == 0 else "process_secret",
            l1_ms=0.5,
            l2_ms=2.0,
            cloak_ms=0.0,
            total_detect_ms=2.5,
            upstream_mode="mock",
            prompt_preview=f"=CMD() benign test prompt {i}",
            cloaked_preview=f"preview {i}",
            hits_summary=[],
        )

    # Confirm rows WERE pruned down to <= 100 while monotonic counter stays strictly 256!
    conn = sqlite3.connect(str(audit_db))
    try:
        remaining_rows = int(conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0])
    finally:
        conn.close()
    assert remaining_rows == 100, f"Expected retention pruning to 100 rows, found {remaining_rows}"
    metrics = store.get_metrics()
    assert metrics["total_requests"] == 256, (
        f"Monotonic counter dropped after pruning! Expected 256, got {metrics['total_requests']}"
    )
    assert metrics["pass_count"] == 128 and metrics["block_count"] == 128

    # Hash chain intact before tampering
    ok, checked_cnt, msg = store.verify_hash_chain()
    assert ok is True and checked_cnt == remaining_rows and msg == "ok", f"Valid chain failed: {(ok, checked_cnt, msg)}"

    # Export CSV neutralizes leading `=` formula injection (`'=CMD()...`) on PASS rows & redacts BLOCK rows
    csv_data = store.export_rows(fmt="csv", limit=20)
    rows_csv = list(csv.DictReader(io.StringIO(csv_data)))
    assert len(rows_csv) == 20
    pass_rows = [r for r in rows_csv if r["action"] == "PASS"]
    block_rows = [r for r in rows_csv if r["action"] == "BLOCK"]
    assert pass_rows and pass_rows[0]["prompt_preview"].startswith("'=CMD()")
    assert block_rows and "=CMD()" not in block_rows[0]["prompt_preview"]

    # Tamper a persisted row -> verify_hash_chain MUST detect hash_mismatch!
    conn = sqlite3.connect(str(audit_db))
    try:
        target_id = conn.execute("SELECT id FROM audit_logs ORDER BY rowid DESC LIMIT 1").fetchone()[0]
        conn.execute("UPDATE audit_logs SET action = 'PASS', prompt_preview = 'TAMPERED' WHERE id = ?", (target_id,))
        conn.commit()
    finally:
        conn.close()

    ok_bad, _, msg_bad = store.verify_hash_chain()
    assert ok_bad is False and "hash_mismatch" in msg_bad, (
        f"Tampered audit row was NOT caught by verify_hash_chain: {(ok_bad, msg_bad)}"
    )

    # 2. HTTP endpoints: `/api/auth/status`, `/api/audit/export` (CSV & JSON), and Prometheus `/metrics`
    snap = _snapshot_policy_and_security()
    try:
        settings.admin_token = "v35-auth-status-token"
        with TestClient(app) as client:
            # Unauthenticated /api/auth/status
            r_auth0 = client.get("/api/auth/status")
            assert r_auth0.status_code == 200
            assert r_auth0.json()["auth_required"] is True
            assert r_auth0.json()["authenticated"] is False

            # Authenticated /api/auth/status
            r_auth1 = client.get("/api/auth/status", headers={"X-PrismGuard-Admin-Token": "v35-auth-status-token"})
            assert r_auth1.status_code == 200
            assert r_auth1.json()["auth_required"] is True
            assert r_auth1.json()["authenticated"] is True

            # Unauthenticated /api/audit/export -> 401
            r_exp_unauth = client.get("/api/audit/export?format=csv")
            assert r_exp_unauth.status_code == 401

            # Authenticated /api/audit/export?format=csv & format=json
            r_exp_csv = client.get(
                "/api/audit/export?format=csv&limit=50",
                headers={"X-PrismGuard-Admin-Token": "v35-auth-status-token"},
            )
            assert r_exp_csv.status_code == 200
            assert "text/csv" in r_exp_csv.headers.get("content-type", "").lower()
            assert "row_hash" in r_exp_csv.text.splitlines()[0]

            r_exp_json = client.get(
                "/api/audit/export?format=json&limit=50",
                headers={"X-PrismGuard-Admin-Token": "v35-auth-status-token"},
            )
            assert r_exp_json.status_code == 200
            parsed_export = r_exp_json.json()
            assert isinstance(parsed_export, list)

            # Prometheus /metrics exposes monotonic prismguard_requests_all_total matching AuditStore monotonic counter
            rt = get_runtime()
            expected_total = rt.audit.get_metrics()["total_requests"]
            r_prom = client.get("/metrics")
            assert r_prom.status_code == 200
            assert f"prismguard_requests_all_total {expected_total}" in r_prom.text
            assert 'prismguard_requests_total{action="SHADOW"}' in r_prom.text
    finally:
        _restore_policy_and_security(snap)
