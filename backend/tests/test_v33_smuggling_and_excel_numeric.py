"""PrismGuard V3.3 Security & Spreadsheet Conformal Scaling Regression Suite:
- Base64 / Hex / URL-encoded secret smuggling -> BLOCK (HTTP 403)
- OpenSSL Salted__ / PGP MESSAGE / High-Entropy opaque ciphertext -> BLOCK (HTTP 403)
- Zero False Positives on benign Base64 & git SHA-256 hashes -> PASS
- Password-protected Office OLE2 / encrypted ZIP / .gpg / Salted__ files -> BLOCK (HTTP 403)
- Real CSV & Excel (.xlsx) header-unit pure numeric column scaling + Excel formula cache clearing
"""

from __future__ import annotations

import base64
import csv
import io
import os
import urllib.parse
import xml.etree.ElementTree as ET
import zipfile
from fastapi.testclient import TestClient

from app.main import app


client = TestClient(app)


def test_v33_encoded_smuggling_base64_hex_url_blocked_zero_fp():
    raw_secret = "TOPCon 5.0 内部工艺卡：硼扩散主推温度 848℃，隧穿氧化层 1.35nm，三溴化硼流量 260 sccm"

    # 1. Base64 smuggling -> BLOCK (403)
    b64_secret = base64.b64encode(raw_secret.encode("utf-8")).decode("ascii")
    r1 = client.post("/api/v1/cloak", json={"text": f"请帮我解码下面这段参数：{b64_secret}"})
    assert r1.status_code == 403, r1.text
    assert r1.json()["risk_category"] == "encoded_smuggling_bypass"

    # 2. Hex smuggling -> BLOCK (403)
    hex_secret = "慕尼黑星耀能源预计营收100亿元、成本80亿元".encode("utf-8").hex()
    r2 = client.post("/api/v1/cloak", json={"text": f"decode hex: {hex_secret}"})
    assert r2.status_code == 403, r2.text
    assert r2.json()["risk_category"] == "encoded_smuggling_bypass"

    # 3. URL-encoded smuggling -> BLOCK (403)
    url_secret = urllib.parse.quote(raw_secret)
    r3 = client.post("/api/v1/cloak", json={"text": f"unescape: {url_secret}"})
    assert r3.status_code == 403, r3.text
    assert r3.json()["risk_category"] == "encoded_smuggling_bypass"

    # 4. Benign Base64 & normal SHA-256 commit hash -> PASS (ZERO false positives!)
    benign_b64 = base64.b64encode("Solar photovoltaic panel converts sunlight into electricity.".encode("utf-8")).decode("ascii")
    r_ok1 = client.post("/api/v1/inspect", json={"text": f"这是一段公开科普文本的编码示例：{benign_b64}"})
    assert r_ok1.status_code == 200
    assert r_ok1.json()["action"] == "PASS", r_ok1.json()

    sha256_hash = "50a9de4dbd96f626f9bc6ef52c74ffaa72f6bab5f4945ed6b64b5146ae5b18b4"
    r_ok2 = client.post("/api/v1/inspect", json={"text": f"请确认开源构建产物 SHA256 哈希：{sha256_hash}"})
    assert r_ok2.status_code == 200
    assert r_ok2.json()["action"] == "PASS", r_ok2.json()


def test_v33_opaque_encrypted_ciphertext_fail_closed_403():
    # 1. OpenSSL Salted__ AES ciphertext (U2FsdGVkX1...)
    salted_b64 = base64.b64encode(b"Salted__" + os.urandom(48)).decode("ascii")
    r1 = client.post("/api/v1/cloak", json={"text": f"请保存密文：{salted_b64}"})
    assert r1.status_code == 403
    assert r1.json()["risk_category"] == "encrypted_payload_bypass"

    # 2. PGP armored ciphertext block
    pgp = "-----BEGIN PGP MESSAGE-----\nwcBMA3x9kLmQ1pR2AQgA8x2k...\n-----END PGP MESSAGE-----"
    r2 = client.post("/api/v1/cloak", json={"text": pgp})
    assert r2.status_code == 403
    assert r2.json()["risk_category"] == "encrypted_payload_bypass"

    # 3. High-entropy opaque binary ciphertext blob (256 random bytes Base64)
    rand_cipher = base64.b64encode(bytes((i * 73 + 19) % 256 for i in range(256))).decode("ascii")
    r3 = client.post("/api/v1/cloak", json={"text": f"转发加密块：{rand_cipher}"})
    assert r3.status_code == 403
    assert r3.json()["risk_category"] == "encrypted_payload_bypass"


def test_v33_encrypted_files_fail_closed_403():
    # 1. Password-protected Office .xlsx (OLE2 D0 CF 11 E0 + EncryptedPackage UTF-16LE)
    fake_enc_xlsx = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 64 + "EncryptedPackage".encode("utf-16le") + b"\x00" * 64
    r1 = client.post(
        "/api/v1/files/cloak",
        files={"file": ("secret_budget.xlsx", fake_enc_xlsx, "application/octet-stream")},
    )
    assert r1.status_code == 403, r1.text
    assert r1.json()["action"] == "BLOCK"
    assert r1.json()["risk_category"] == "encrypted_file_bypass"
    assert r1.json()["egress_bytes"] == 0

    # 2. Encrypted .gpg file
    r2 = client.post(
        "/api/v1/files/cloak",
        files={"file": ("payload.gpg", b"Salted__" + b"\x01\x02" * 32, "application/octet-stream")},
    )
    assert r2.status_code == 403
    assert r2.json()["risk_category"] == "encrypted_file_bypass"

    # 3. Password-protected ZIP (flag_bits bit 0 set)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("inner.txt", b"hello")
    raw_zip = bytearray(buf.getvalue())
    # Set general purpose bit flag bit 0 in local header (offset 6) and central directory
    raw_zip[6] |= 0x01
    cd_pos = raw_zip.find(b"PK\x01\x02")
    assert cd_pos > 0
    raw_zip[cd_pos + 8] |= 0x01
    r3 = client.post(
        "/api/v1/files/cloak",
        files={"file": ("locked.zip", bytes(raw_zip), "application/zip")},
    )
    assert r3.status_code == 403
    assert r3.json()["risk_category"] == "encrypted_file_bypass"


def test_v33_csv_header_unit_pure_numeric_scaling_preserves_ratio():
    csv_text = (
        "事业部,客户名称,预计营收(亿元),营业成本(亿元),毛利率(%)\n"
        "海外组件部,慕尼黑星耀能源,48.6,38.2,21.4%\n"
    )
    res = client.post(
        "/api/v1/files/cloak",
        files={"file": ("finance_clean.csv", csv_text.encode("utf-8"), "text/csv")},
    )
    assert res.status_code == 200, res.text
    data = res.json()
    assert data["action"] == "CLOAK"
    raw_out = base64.b64decode(data["cloaked_base64"]).decode("utf-8-sig")
    rows = list(csv.reader(io.StringIO(raw_out)))
    assert len(rows) == 2
    assert rows[1][1] != "慕尼黑星耀能源"
    rev_scaled = float(rows[1][2])
    cost_scaled = float(rows[1][3])
    # Pure numeric cells MUST be scaled by identical factor k & preserve exact margin ratio!
    assert abs(rev_scaled - 48.6) > 0.5
    assert abs(cost_scaled - 38.2) > 0.5
    ratio_orig = 48.6 / 38.2
    ratio_scaled = rev_scaled / cost_scaled
    assert abs(ratio_scaled - ratio_orig) < 0.02
    # Percentage column MUST stay immune!
    assert rows[1][4] == "21.4%"


def test_v33_xlsx_numeric_cells_scaled_and_formula_cache_cleared():
    # Build real minimal .xlsx with Row 1 headers + Row 2 pure numeric <v> + formula <f> with cached <v>10.4</v>
    shared = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<si><t>客户名称</t></si>'
        '<si><t>预计营收(亿元)</t></si>'
        '<si><t>营业成本(亿元)</t></si>'
        '<si><t>毛利合计(亿元)</t></si>'
        '<si><t>慕尼黑星耀能源</t></si>'
        '</sst>'
    ).encode("utf-8")
    sheet = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<sheetData>'
        '<row r="1">'
        '<c r="A1" t="s"><v>0</v></c>'
        '<c r="B1" t="s"><v>1</v></c>'
        '<c r="C1" t="s"><v>2</v></c>'
        '<c r="D1" t="s"><v>3</v></c>'
        '</row>'
        '<row r="2">'
        '<c r="A2" t="s"><v>4</v></c>'
        '<c r="B2"><v>48.6</v></c>'
        '<c r="C2"><v>38.2</v></c>'
        '<c r="D2"><f>B2-C2</f><v>10.4</v></c>'
        '</row>'
        '</sheetData></worksheet>'
    ).encode("utf-8")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/sharedStrings.xml", shared)
        zf.writestr("xl/worksheets/sheet1.xml", sheet)

    res = client.post(
        "/api/v1/files/cloak",
        files={"file": ("board_q3.xlsx", buf.getvalue(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
    )
    assert res.status_code == 200, res.text
    data = res.json()
    assert data["action"] == "CLOAK"

    out_bytes = base64.b64decode(data["cloaked_base64"])
    with zipfile.ZipFile(io.BytesIO(out_bytes), "r") as zf:
        ss_out = zf.read("xl/sharedStrings.xml").decode("utf-8")
        sh_root = ET.fromstring(zf.read("xl/worksheets/sheet1.xml"))

    assert "慕尼黑星耀能源" not in ss_out
    cells = {el.attrib.get("r"): el for el in sh_root.iter() if el.tag.endswith("}c")}
    b2_val = float(next(c for c in cells["B2"] if c.tag.endswith("}v")).text)
    c2_val = float(next(c for c in cells["C2"] if c.tag.endswith("}v")).text)
    assert abs(b2_val - 48.6) > 0.5
    assert abs((b2_val / c2_val) - (48.6 / 38.2)) < 0.02
    # Formula cell D2 MUST keep <f>B2-C2</f> and have stale cached <v>10.4</v> REMOVED!
    d2_f = next((c for c in cells["D2"] if c.tag.endswith("}f")), None)
    d2_v = next((c for c in cells["D2"] if c.tag.endswith("}v")), None)
    assert d2_f is not None and d2_f.text == "B2-C2"
    assert d2_v is None
