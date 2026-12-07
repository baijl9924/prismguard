"""PrismGuard V3.2 Regression Suite:
- Health aliases (/health, /api/health, /api/v1/health) + Demo MP4 Range streaming
- Multi-format Document Gateway (.csv, .docx, .xlsx, .txt Fail-Closed 403 + local restore)
- Multimodal Image Fail-Closed Guard (OpenAI image_url + Anthropic image base64)
"""

from __future__ import annotations

import base64
import io
import zipfile
from fastapi.testclient import TestClient

from app.main import app


client = TestClient(app)


def _make_minimal_docx(paragraphs: list[str]) -> bytes:
    body = "".join(f"<w:p><w:r><w:t>{p}</w:t></w:r></w:p>" for p in paragraphs)
    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body>{body}</w:body></w:document>"
    ).encode("utf-8")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml", doc_xml)
    return buf.getvalue()


def _make_minimal_xlsx(strings: list[str]) -> bytes:
    si_xml = "".join(f"<si><t>{s}</t></si>" for s in strings)
    shared = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f"{si_xml}</sst>"
    ).encode("utf-8")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/sharedStrings.xml", shared)
        zf.writestr(
            "xl/worksheets/sheet1.xml",
            b'<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData/></worksheet>',
        )
    return buf.getvalue()


def test_v32_health_aliases_and_demo_video_stream():
    for ep in ("/health", "/api/health", "/api/v1/health"):
        res = client.get(ep)
        assert res.status_code == 200, f"{ep} failed: {res.text}"
        data = res.json()
        assert data["status"] == "ok"
        assert data["version"] == "3.4.0"
        assert data["file_gateway"] is True
        assert data["smuggling_encryption_guard"] is True
        assert data["multimodal_image_guard"] in {"audit", "block", "allow"}
        assert "demo_video_available" in data

    # Range streaming on bundled 80s demo video
    r_video = client.get("/demo/prismguard-v31-demo.mp4", headers={"Range": "bytes=0-1023"})
    assert r_video.status_code in (200, 206)
    assert "video/mp4" in r_video.headers.get("content-type", "")
    assert len(r_video.content) > 0


def test_v32_document_gateway_csv_cloak_and_local_restore():
    csv_text = (
        "事业部,客户名称,预计营收,营业成本,备注\n"
        "海外组件部,慕尼黑星耀能源,48.6亿元,38.2亿元,Q3管理层内部汇报草稿\n"
    )
    res = client.post(
        "/api/v1/files/cloak",
        files={"file": ("q3_finance.csv", csv_text.encode("utf-8"), "text/csv")},
    )
    assert res.status_code == 200, res.text
    data = res.json()
    assert data["action"] == "CLOAK"
    assert data["file_format"] == "csv"
    assert data["mapping_count"] >= 2
    assert "慕尼黑星耀能源" not in data["preview_cloaked"]
    assert "48.6亿元" not in data["preview_cloaked"]
    raw_out = base64.b64decode(data["cloaked_base64"]).decode("utf-8-sig")
    assert "慕尼黑星耀能源" not in raw_out

    # Local trusted restore with issued restore_token recovers exact raw customer & amounts!
    r_rest = client.post(
        "/api/v1/restore",
        json={
            "session_id": data["session_id"],
            "restore_token": data["restore_token"],
            "text": data["preview_cloaked"],
        },
    )
    assert r_rest.status_code == 200, r_rest.text
    restored = r_rest.json()["restored_text"]
    assert "慕尼黑星耀能源" in restored
    assert "48.6亿元" in restored


def test_v32_document_gateway_docx_and_xlsx_roundtrip():
    docx_bytes = _make_minimal_docx([
        "内部财务测算：慕尼黑星耀能源本季预计营收100亿元，营业成本80亿元，请测算毛利。",
    ])
    r_doc = client.post(
        "/api/v1/files/cloak",
        files={"file": ("board_brief.docx", docx_bytes, "application/vnd.openxmlformats-officedocument.wordprocessingml.document")},
    )
    assert r_doc.status_code == 200, r_doc.text
    d_doc = r_doc.json()
    assert d_doc["action"] == "CLOAK"
    out_zip = base64.b64decode(d_doc["cloaked_base64"])
    with zipfile.ZipFile(io.BytesIO(out_zip), "r") as zf:
        xml_text = zf.read("word/document.xml").decode("utf-8")
    assert "慕尼黑星耀能源" not in xml_text
    assert "100亿元" not in xml_text

    xlsx_bytes = _make_minimal_xlsx([
        "慕尼黑星耀能源2026Q3预计营收100亿元、成本80亿元",
    ])
    r_xls = client.post(
        "/api/v1/files/cloak",
        files={"file": ("forecast.xlsx", xlsx_bytes, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
    )
    assert r_xls.status_code == 200, r_xls.text
    d_xls = r_xls.json()
    assert d_xls["action"] == "CLOAK"
    out_xls = base64.b64decode(d_xls["cloaked_base64"])
    with zipfile.ZipFile(io.BytesIO(out_xls), "r") as zf:
        ss_text = zf.read("xl/sharedStrings.xml").decode("utf-8")
    assert "慕尼黑星耀能源" not in ss_text


def test_v32_document_gateway_fail_closed_403_on_process_secret():
    secret_txt = (
        "TOPCon 5.0 内部工艺卡：硼扩散主推温度 848℃，隧穿氧化层厚度 1.35nm，三溴化硼流量 260 sccm。"
    )
    res = client.post(
        "/api/v1/files/cloak-inline",
        json={"filename": "topcon_recipe.txt", "content_text": secret_txt},
    )
    assert res.status_code == 403
    data = res.json()
    assert data["action"] == "BLOCK"
    assert data["egress_bytes"] == 0
    assert "848" not in data["preview_cloaked"]


def test_v32_multimodal_image_fail_closed_guard_openai_and_anthropic():
    fake_png_uri = "data:image/png;base64," + ("A" * 128)
    raw_b64 = "A" * 128

    # 1. OpenAI image_url with X-PrismGuard-Image-Guard: block -> HTTP 403 zero egress
    r_oai = client.post(
        "/v1/chat/completions",
        headers={"X-PrismGuard-Image-Guard": "block"},
        json={
            "model": "prismguard-auto",
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "请读取图中文字"},
                        {"type": "image_url", "image_url": {"url": fake_png_uri}},
                    ],
                }
            ],
        },
    )
    assert r_oai.status_code == 403
    assert r_oai.headers.get("X-PrismGuard-Decision") == "BLOCK"
    assert r_oai.headers.get("X-PrismGuard-Multimodal-Images") == "1"
    assert r_oai.json()["error"]["risk_category"] == "multimodal_image_bypass"

    # 2. Anthropic image base64 with X-PrismGuard-Image-Guard: block -> HTTP 403 zero egress
    r_anth = client.post(
        "/v1/messages",
        headers={"X-PrismGuard-Image-Guard": "block"},
        json={
            "model": "claude-sonnet-4-5",
            "max_tokens": 128,
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "请总结截图"},
                        {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": raw_b64}},
                    ],
                }
            ],
        },
    )
    assert r_anth.status_code == 403
    assert r_anth.headers.get("X-PrismGuard-Decision") == "BLOCK"
    assert r_anth.headers.get("X-PrismGuard-Multimodal-Images") == "1"

    # 3. Default audit mode still allows benign base64 image while stamping X-PrismGuard-Multimodal-Images header
    r_audit = client.post(
        "/v1/chat/completions",
        headers={"X-PrismGuard-Image-Guard": "audit", "X-PrismGuard-Upstream": "mock"},
        json={
            "model": "prismguard-auto",
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "什么是公开光伏发电基本原理？"},
                        {"type": "image_url", "image_url": {"url": fake_png_uri}},
                    ],
                }
            ],
        },
    )
    assert r_audit.status_code == 200
    assert r_audit.headers.get("X-PrismGuard-Multimodal-Images") == "1"
