"""Cross-worker ownership and pre-egress retries on independent SQLite connections."""

from pathlib import Path

import pytest

from app.cloak.vault import SessionVault, VaultManager
from app.cloak.vault.manager import MAX_RENDER_ATTEMPTS, VaultConflict
from app.cloak.scaler import ConformalScaler
from app.cloak.sse_restorer import StreamRestorer
from app.engine.kb_store import KnowledgeBaseStore
from app.engine.l1_scanner import L1Scanner


def manager(path: Path) -> VaultManager:
    return VaultManager(shared_db_path=path, enable_privacy_budget=False)


def test_concurrent_first_scale_and_aliases(tmp_path: Path) -> None:
    path = tmp_path / "vault.db"
    a, b = manager(path), manager(path)
    first, second = a.get_or_create("joint"), b.get_or_create("joint")
    scan = L1Scanner(KnowledgeBaseStore())
    cases = [
        (first, "Email: a@example.com。本季度营收24.00亿元。"),
        (second, "Email: b@example.com。本季度营收36.00亿元。"),
    ]
    rendered = [
        ConformalScaler()
        .cloak_text(text, scan.scan(text), v, numeric_profile="same_magnitude", append_delegation_brief=False)
        .cloaked_text
        for v, text in cases
    ]
    assert first.factor_locked and second.factor_locked and first.scale_factor == second.scale_factor
    b.persist(second)
    a.persist(first)
    saved = manager(path).get("joint")
    assert saved and len(saved.numeric_anchors) == 2
    for (_, text), masked in zip(cases, rendered, strict=True):
        restorer = StreamRestorer(saved)
        assert masked != text and restorer.feed(masked)[0] + restorer.flush()[0] == text


@pytest.mark.asyncio
async def test_conflicts_reload_and_are_bounded(tmp_path: Path) -> None:
    path = tmp_path / "vault.db"
    a = manager(path)
    v = a.get_or_create("x")
    v.claim_factor(1.25, "same_magnitude")
    a.persist(v)
    v.scale_factor = 2.0
    with pytest.raises(VaultConflict):
        a.persist(v)
    calls = []

    async def render(current: SessionVault) -> float:
        calls.append(current.scale_factor)
        a.persist(current)
        return current.scale_factor

    fresh, k = await a.render_with_retry(v, render)
    assert calls == [2.0, 1.25] and k == 1.25
    calls.clear()

    async def fail(current: SessionVault) -> None:
        calls.append(current.scale_factor)
        current._fpe_master_key = b"changed"
        a.persist(current)

    with pytest.raises(VaultConflict):
        await a.render_with_retry(fresh, fail)
    assert len(calls) == MAX_RENDER_ATTEMPTS
    saved = manager(path).get("x")
    assert saved and saved.scale_factor == 1.25
