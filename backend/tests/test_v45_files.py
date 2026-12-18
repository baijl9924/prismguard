"""Re-render actual uploads after a second connection wins the original alias."""

import base64
import io
import json
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.cloak.vault import SessionVault, VaultManager
from app.cloak.vault.manager import VaultConflict
from app.main import app
from app.runtime import get_runtime


def fixture(ext: str, email: str) -> bytes:
    if ext == "json":
        return json.dumps({"contact": email}).encode()
    if ext == "csv":
        return ("contact,name\n" + email + ",sample\n").encode()
    if ext == "txt":
        return ("Email: " + email).encode()
    buf = io.BytesIO()
    ns = "http://schemas.openxmlformats.org"
    with zipfile.ZipFile(buf, "w") as z:
        if ext == "docx":
            z.writestr(
                "word/document.xml",
                f'<w:document xmlns:w="{ns}/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>{email}</w:t></w:r></w:p></w:body></w:document>',
            )
        elif ext == "xlsx":
            z.writestr(
                "xl/sharedStrings.xml", f'<sst xmlns="{ns}/spreadsheetml/2006/main"><si><t>{email}</t></si></sst>'
            )
            z.writestr(
                "xl/worksheets/sheet1.xml",
                f'<worksheet xmlns="{ns}/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row></sheetData></worksheet>',
            )
        else:
            z.writestr(
                "ppt/slides/slide1.xml",
                f'<p:sld xmlns:p="{ns}/presentationml/2006/main" xmlns:a="{ns}/drawingml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>{email}</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>',
            )
    return buf.getvalue()


@pytest.mark.parametrize("ext", ["inline", "txt", "json", "csv", "docx", "pptx", "xlsx"])
def test_file_commit_remaps_all_surfaces(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ext: str) -> None:
    email = "bob@example.com"
    path = tmp_path / "file.db"
    worker, other = VaultManager(shared_db_path=path), VaultManager(shared_db_path=path)
    original = worker.persist
    collisions: list[str] = []

    def race(v: SessionVault) -> dict[str, str]:
        if not collisions:
            alias = v.entity_to_alias[email]
            committed = other.get_or_create(v.session_id, channel="file")
            committed.entity_to_alias["alice@example.com"] = alias
            committed.alias_to_entity[alias] = "alice@example.com"
            other.persist(committed)
            collisions.append(alias)
        return original(v)

    monkeypatch.setattr(worker, "persist", race)
    with TestClient(app) as c:
        monkeypatch.setattr(get_runtime(), "vaults", worker)
        if ext == "inline":
            r = c.post("/api/v1/files/cloak-inline", json={"filename": "test.txt", "content_text": "Email: " + email})
        else:
            r = c.post("/api/v1/files/cloak", files={"file": ("test." + ext, fixture(ext, email))})
        assert r.status_code == 200, r.text[:400]
        data = r.json()
        assert data["action"] == "CLOAK"
        committed = VaultManager(shared_db_path=path).get(data["session_id"])
        assert committed
        final = committed.entity_to_alias[email]
        assert final != collisions[0]
        raw = base64.b64decode(data["cloaked_base64"])
        if ext in ("docx", "pptx", "xlsx"):
            with zipfile.ZipFile(io.BytesIO(raw)) as z:
                raw = b"".join(z.read(name) for name in z.namelist())
        assert final.encode() in raw and collisions[0].encode() not in raw
        assert final in data["preview_cloaked"] and final in str(data["mappings"])


def test_failed_commit_never_delivers_bytes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    worker = VaultManager(shared_db_path=tmp_path / "errors.db")

    def reject(v: SessionVault) -> dict[str, str]:
        raise VaultConflict("fixture")

    monkeypatch.setattr(worker, "persist", reject)
    with TestClient(app) as c:
        monkeypatch.setattr(get_runtime(), "vaults", worker)
        for path, payload in [
            ("files/cloak-inline", {"filename": "test.txt", "content_text": "Email: bob@example.com"}),
            ("cloak", {"text": "Email: bob@example.com"}),
        ]:
            r = c.post("/api/v1/" + path, json=payload)
            assert r.status_code == 503 and "cloaked_base64" not in r.text
