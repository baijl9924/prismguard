"""Exact surface recovery after crossing a storage and streaming boundary."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.cloak.vault import VaultManager
from app.cloak.scaler import ConformalScaler
from app.cloak.sse_restorer import StreamRestorer
from app.engine.l1_scanner import L1Scanner
from app.engine.kb_store import KnowledgeBaseStore


@pytest.mark.parametrize(
    "text",
    [
        "本季度营收１２３．４５万元。",
        "本季度营收12.30亿元，去年同期营收12.300亿元。",
        "本季度营收为1.20亿元，毛利为12000.00万元。",
        "本季度营收1.00亿元，预算上限为10000.00万元。",
        "Revenue increased from USD 2.50 million to USD 3.75 million.",
    ],
)
def test_exact_echo_across_sessions(tmp_path: Path, text: str) -> None:
    path = tmp_path / "amount.db"
    worker = VaultManager(shared_db_path=path)
    v = worker.get_or_create("sid")
    masked = (
        ConformalScaler()
        .cloak_text(
            text,
            L1Scanner(KnowledgeBaseStore()).scan(text),
            v,
            numeric_profile="same_magnitude",
            append_delegation_brief=False,
        )
        .cloaked_text
    )
    assert masked != text
    worker.persist(v)
    other = VaultManager(shared_db_path=path).get("sid")
    assert other is not None
    for cut in range(len(masked) + 1):
        stream = StreamRestorer(other)
        assert stream.feed(masked[:cut])[0] + stream.feed(masked[cut:])[0] + stream.flush()[0] == text


def test_english_currency_code_has_replacement_anchors() -> None:
    text = "Revenue increased from USD 2.50 million to USD 3.75 million."
    with TestClient(app) as c:
        r = c.post("/api/v1/cloak", json={"text": text, "mode": "smart_cloak"})
        assert r.status_code == 200 and r.json()["action"] == "CLOAK"
        assert len(r.json()["mappings"]) >= 2
