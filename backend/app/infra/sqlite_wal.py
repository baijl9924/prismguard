"""Unified multi-worker SQLite WAL storage engine (retry/backoff, BEGIN IMMEDIATE, 0o600 hardening, TTL+LRU pruning)."""

from __future__ import annotations

import os
import secrets
import sqlite3
import threading
import time
from collections.abc import Callable, Sequence
from contextlib import closing
from pathlib import Path
from typing import Literal, TypeVar

T = TypeVar("T")


def is_sqlite_lock_error(exc: sqlite3.OperationalError) -> bool:
    """Return True when a sqlite3 OperationalError indicates transient lock/busy contention."""
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg


def chmod_owner_only(db_path: Path) -> None:
    """Restrict SQLite database and WAL/SHM sidecar files to owner read/write (0o600) on POSIX."""
    for suffix in ("", "-wal", "-shm"):
        p = Path(str(db_path) + suffix)
        if p.exists():
            try:
                os.chmod(p, 0o600)
            except OSError:
                pass


def prune_expiring_rows(
    conn: sqlite3.Connection,
    *,
    table: str,
    key_col: str,
    exp_col: str,
    now: float,
    max_rows: int,
) -> None:
    """Delete expired rows and enforce an LRU cap by `exp_col` inside an active write transaction."""
    conn.execute(f"DELETE FROM {table} WHERE {exp_col} <= ?", (now,))
    cnt_row = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()
    if cnt_row is not None and int(cnt_row[0]) >= max_rows:
        keep = max(1, max_rows - 1)
        conn.execute(
            f"""
            DELETE FROM {table}
            WHERE {key_col} NOT IN (
                SELECT {key_col} FROM {table}
                ORDER BY {exp_col} DESC
                LIMIT ?
            )
            """,
            (keep,),
        )


class SqliteWalStore:
    """Deep reusable SQLite WAL store handling concurrent multi-worker initialization and atomic transactions."""

    def __init__(
        self,
        db_path: Path,
        *,
        timeout_sec: float = 5.0,
        max_retries: int = 6,
        synchronous: Literal["NORMAL", "FULL"] = "NORMAL",
    ) -> None:
        self.db_path = Path(db_path)
        self._timeout_sec = max(1.0, float(timeout_sec))
        self._busy_timeout_ms = int(self._timeout_sec * 1000)
        self._max_retries = max(1, int(max_retries))
        self._synchronous: Literal["NORMAL", "FULL"] = "FULL" if synchronous == "FULL" else "NORMAL"
        self._lock = threading.RLock()

    def connect(self, *, isolation_level: str | None = "") -> sqlite3.Connection:
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=self._timeout_sec,
            isolation_level=isolation_level,  # type: ignore[arg-type]
        )
        conn.execute(f"PRAGMA busy_timeout={self._busy_timeout_ms};")
        conn.execute(f"PRAGMA synchronous={self._synchronous};")
        return conn

    def _backoff_seconds(self, attempt: int) -> float:
        return min(0.3, 0.02 * (1.6 ** attempt)) + (secrets.randbelow(15) / 1000.0)

    def init_schema(
        self,
        ddl_statements: Sequence[str],
        *,
        secure_perms: bool = True,
    ) -> None:
        """Create parent directory, enable WAL mode, execute DDL statements with retry backoff, and harden file mode."""
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        for attempt in range(self._max_retries):
            backoff: float | None = None
            with self._lock:
                try:
                    with closing(self.connect()) as conn:
                        cur_jm = conn.execute("PRAGMA journal_mode;").fetchone()
                        if not cur_jm or str(cur_jm[0]).lower() != "wal":
                            conn.execute("PRAGMA journal_mode=WAL;")
                        conn.execute(f"PRAGMA synchronous={self._synchronous};")
                        for stmt in ddl_statements:
                            conn.execute(stmt)
                        conn.commit()
                    break
                except sqlite3.OperationalError as exc:
                    if is_sqlite_lock_error(exc) and attempt < self._max_retries - 1:
                        backoff = self._backoff_seconds(attempt)
                    else:
                        raise
            if backoff is not None:
                time.sleep(backoff)
        if secure_perms:
            chmod_owner_only(self.db_path)

    def read(self, fn: Callable[[sqlite3.Connection], T]) -> T:
        """Execute a read-only callback against a short-lived WAL connection with lock retry."""
        for attempt in range(self._max_retries):
            backoff: float | None = None
            with self._lock:
                try:
                    with closing(self.connect()) as conn:
                        return fn(conn)
                except sqlite3.OperationalError as exc:
                    if is_sqlite_lock_error(exc) and attempt < self._max_retries - 1:
                        backoff = self._backoff_seconds(attempt)
                    else:
                        raise
            if backoff is not None:
                time.sleep(backoff)
        raise sqlite3.OperationalError(f"SQLite read retries exhausted for {self.db_path}")

    def write_tx(self, fn: Callable[[sqlite3.Connection], T]) -> T:
        """Execute an atomic `BEGIN IMMEDIATE` write transaction with automatic ROLLBACK and lock retry."""
        for attempt in range(self._max_retries):
            backoff: float | None = None
            with self._lock:
                try:
                    with closing(self.connect(isolation_level=None)) as conn:
                        conn.execute("BEGIN IMMEDIATE")
                        try:
                            result = fn(conn)
                            conn.execute("COMMIT")
                            return result
                        except Exception:
                            if conn.in_transaction:
                                conn.execute("ROLLBACK")
                            raise
                except sqlite3.OperationalError as exc:
                    if is_sqlite_lock_error(exc) and attempt < self._max_retries - 1:
                        backoff = self._backoff_seconds(attempt)
                    else:
                        raise
            if backoff is not None:
                time.sleep(backoff)
        raise sqlite3.OperationalError(f"SQLite write retries exhausted for {self.db_path}")
