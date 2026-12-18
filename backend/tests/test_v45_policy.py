"""Disk integrity, recovery and publication order on the policy control plane."""

import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from app.config import PolicyUnavailableError, Settings, _compute_policy_digest


@pytest.fixture(autouse=True)
def _clear_ambient_policy_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep policy DB migration tests deterministic even when a developer `.env` is present."""
    for key in (
        "PRISM_DEFAULT_MODE",
        "PRISM_MULTIMODAL_IMAGE_GUARD",
        "PRISM_UPSTREAM_MODE",
        "PRISM_NUMERIC_PROFILE",
        "PRISM_PAPILLON_RATIO_MODE",
        "PRISM_OSS_NER_BACKEND",
        "PRISM_ARBITER_MODE",
        "PRISM_CONFORMAL_ALPHA",
        "PRISM_CROSS_SESSION_BUDGET_LIMIT",
        "PRISM_FPE_ENABLED",
        "UPSTREAM_BASE_URL",
        "UPSTREAM_MODEL",
        "UPSTREAM_API_KEY",
    ):
        monkeypatch.delenv(key, raising=False)


@pytest.mark.parametrize("fault", ["missing", "zero", "digest", "invalid", "write"])
def test_cold_and_hot_integrity(tmp_path: Path, fault: str) -> None:
    db = tmp_path / "policy.db"
    hot = Settings(policy_db_path=db)
    hot.update_policy({"mode": "strict", "multimodal_image_guard": "block"})
    expected = hot.ensure_policy_usable()
    with closing(sqlite3.connect(db, isolation_level=None)) as c:
        row = c.execute("SELECT * FROM policy_meta").fetchone()
        c.execute(
            {
                "missing": "DELETE FROM policy_meta",
                "zero": "UPDATE policy_meta SET version=0",
                "digest": "UPDATE policy_meta SET policy_digest='stale'",
                "invalid": "UPDATE policy_meta SET policy_json='bad'",
                "write": "CREATE TRIGGER fail BEFORE UPDATE ON policy_meta BEGIN SELECT RAISE(ABORT,'fault'); END",
            }[fault]
        )
        cold = Settings(policy_db_path=db)
        for source in (cold, hot):
            assert not source.probe_policy_ready()[0]
            source.sync_policy_from_db(force=True)
            with pytest.raises(PolicyUnavailableError):
                source.ensure_policy_usable()
        if fault == "missing":
            assert c.execute("SELECT count(*) FROM policy_meta").fetchone()[0] == 0
        c.execute("DROP TRIGGER IF EXISTS fail")
        c.execute("INSERT OR REPLACE INTO policy_meta VALUES(?,?,?,?,?,?)", row)
        for source in (cold, hot):
            assert source.ensure_policy_usable() == expected
            assert source.probe_policy_ready()[0]


def test_legacy_empty_digest_migrates_once(tmp_path: Path) -> None:
    db = tmp_path / "old.db"
    with closing(sqlite3.connect(db, isolation_level=None)) as c:
        c.execute("CREATE TABLE _readyz_probe(id INTEGER PRIMARY KEY, ts REAL)")
        assert not Settings(policy_db_path=db).probe_policy_ready()[0]
        c.execute("CREATE TABLE policy_meta(id INTEGER PRIMARY KEY,version INTEGER,policy_json TEXT,updated_at REAL)")
        c.execute("""INSERT INTO policy_meta VALUES(1,7,'{"mode":"strict"}',0)""")
        assert Settings(policy_db_path=db).ensure_policy_usable().version == 7
        assert c.execute("SELECT policy_digest FROM policy_meta").fetchone()[0]
        with pytest.raises(sqlite3.IntegrityError):
            c.execute("DELETE FROM policy_initialized")
        c.execute("UPDATE policy_meta SET policy_digest=''")
        assert not Settings(policy_db_path=db).probe_policy_ready()[0]


def test_delayed_publication_and_equivocation(tmp_path: Path) -> None:
    db = tmp_path / "ordered.db"
    s = Settings(policy_db_path=db)
    s.update_policy({"mode": "smart_cloak"})
    old = s.ensure_policy_usable()
    s.update_policy({"mode": "strict"})
    current = s.ensure_policy_usable()
    s._activate_loaded_policy(old.policy, old.version, old.digest, old.digest)
    assert s.ensure_policy_usable() == current
    raw = old.policy.model_dump_json()
    with closing(sqlite3.connect(db, isolation_level=None)) as c:
        c.execute("UPDATE policy_meta SET policy_json=?,policy_digest=?", (raw, _compute_policy_digest(raw)))
    assert not s.probe_policy_ready()[0]
    with pytest.raises(PolicyUnavailableError):
        s.ensure_policy_usable()
