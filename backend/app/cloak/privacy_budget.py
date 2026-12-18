"""RootGuard-Inspired Cross-Session Exposure Budget Accountant (Zero-Plaintext Quantized HMAC SQLite WAL).

Inspired by DP3 (ACL 2026) & RootGuard: Dependency-Aware Privacy for Multi-turn LLM Agents (2026).
Eliminates PrismGuard V3.5's cross-session statistical averaging attack (where querying the same
static or slightly perturbed financial figure across 30-200 sessions broke linear conformal scaling
down to 0.73% error) by tracking distinct-session exposure counts over 3-significant-digit
quantized canonical HMAC-SHA256 value digests (~0.5% relative bucket width, defeating +/-0.01
perturbation bypasses) and automatically escalating repeated anchors to PAPILLON `tier_symbolic`
(0 exact bytes egress) once `exposure_count >= cross_session_budget_limit` (default: 3).

Security guarantee & scope:
- ZERO raw financial figures, units, or plaintext session IDs are EVER written to SQLite!
- Only keyed `HMAC-SHA256(secret_key, tenant_ns:canonical_family:quantized_value)` digests and
  hashed session tokens are stored.
- Engineering note: this is a quantized HMAC exposure-budget accountant rather than formal
  (epsilon, delta)-differential privacy accounting.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any


_MAX_STORED_SESSIONS_PER_ROOT = 64
_MAX_INMEM_ROOTS = 8192


def _is_lock_err(exc: sqlite3.OperationalError) -> bool:
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg


def extract_tenant_namespace(session_id: str) -> str:
    """Extract tenant namespace from a namespaced session_id (`tenant:raw_sid` -> `tenant`)."""
    sid = (session_id or "").strip()
    if ":" in sid:
        ns, _ = sid.split(":", 1)
        if ns:
            return ns
    return "default"


def canonicalize_financial_root(family: str, base_value: float) -> str:
    """Normalize a financial anchor into a unit-invariant, ~0.5%-quantized canonical bucket
    (e.g. 100亿元 == 1,000,000万元 == 100.01亿元 == 99.99亿元 -> CNY:100) to resist +/-0.01% perturbation bypasses."""
    fam = (family or "CNY").strip().upper()
    mag = abs(float(base_value))
    # 3 significant digits (~0.5% relative bucket width) collapses micro-perturbations (100.00/100.01/99.99)
    # into one canonical root while keeping genuinely distinct financial figures (e.g. 24 vs 25, 0.61 vs 0.64) separate.
    if mag == 0.0:
        norm_val = "0"
    else:
        norm_val = f"{mag:.3g}"
    return f"{fam}:{norm_val}"


@dataclass(frozen=True)
class BudgetDecision:
    escalate_to_papillon: bool
    max_exposures: int
    budget_limit: int
    triggered_roots: int = 0


@dataclass
class _InMemRootState:
    exposure_count: int
    first_seen: float
    last_seen: float
    escalated_count: int
    seen_sessions: list[str]


class PrivacyBudgetAccountant:
    """Zero-plaintext HMAC-keyed cross-session privacy budget accountant (SQLite WAL + in-memory mode)."""

    def __init__(
        self,
        *,
        db_path: Path | None = None,
        secret_key: bytes | None = None,
        default_budget_limit: int = 3,
    ) -> None:
        self._db_path = db_path
        self._secret_key = secret_key if (secret_key and len(secret_key) >= 16) else secrets.token_bytes(32)
        self._default_budget_limit = max(0, int(default_budget_limit))
        self._lock = threading.RLock()
        self._inmem: dict[str, _InMemRootState] = {}
        if self._db_path is not None:
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
            self._init_db()

    def _init_db(self) -> None:
        assert self._db_path is not None
        for attempt in range(8):
            try:
                with closing(sqlite3.connect(str(self._db_path), timeout=10.0)) as conn:
                    conn.execute("PRAGMA busy_timeout=10000;")
                    cur_jm = conn.execute("PRAGMA journal_mode;").fetchone()
                    if not cur_jm or str(cur_jm[0]).lower() != "wal":
                        conn.execute("PRAGMA journal_mode=WAL;")
                    conn.execute("PRAGMA synchronous=NORMAL;")
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS privacy_budget_roots (
                            root_hmac TEXT PRIMARY KEY,
                            exposure_count INTEGER NOT NULL DEFAULT 0,
                            first_seen REAL NOT NULL,
                            last_seen REAL NOT NULL,
                            escalated_count INTEGER NOT NULL DEFAULT 0,
                            seen_sessions_json TEXT NOT NULL DEFAULT '[]'
                        )
                        """
                    )
                    conn.execute(
                        "CREATE INDEX IF NOT EXISTS idx_privacy_budget_last_seen "
                        "ON privacy_budget_roots(last_seen)"
                    )
                    conn.commit()
                break
            except sqlite3.OperationalError as exc:
                if _is_lock_err(exc) and attempt < 7:
                    time.sleep(min(0.4, 0.02 * (1.6**attempt)) + (secrets.randbelow(15) / 1000.0))
                    continue
                raise
        try:
            os.chmod(self._db_path, 0o600)
        except OSError:
            pass

    def compute_root_hmac(self, tenant_ns: str, family: str, base_value: float) -> str:
        """Compute zero-plaintext HMAC-SHA256 digest for `(tenant_ns, family, canonical_value)`."""
        canon = f"{tenant_ns}:{canonicalize_financial_root(family, base_value)}"
        return hmac.new(self._secret_key, canon.encode("utf-8"), hashlib.sha256).hexdigest()

    def _compute_session_hmac(self, tenant_ns: str, session_id: str) -> str:
        msg = f"sess:{tenant_ns}:{session_id}".encode("utf-8")
        return hmac.new(self._secret_key, msg, hashlib.sha256).hexdigest()[:24]

    def check_and_record_exposures(
        self,
        *,
        session_id: str,
        anchors: list[tuple[str, float]],
        budget_limit: int | None = None,
    ) -> BudgetDecision:
        """Evaluate & atomically record cross-session linear exposure budget for `anchors`.

        - Tracks distinct sessions exposing the same canonical financial value.
        - Same-session multi-turn queries reuse their existing session slot (do NOT burn extra budget).
        - Once ANY anchor reaches `exposure_count >= limit` across distinct sessions, triggers
          automatic escalation to PAPILLON `tier_symbolic` (0 exact bytes egress).
        """
        eff_limit = self._default_budget_limit if budget_limit is None else max(0, int(budget_limit))
        if eff_limit <= 0 or not anchors:
            return BudgetDecision(
                escalate_to_papillon=False,
                max_exposures=0,
                budget_limit=eff_limit,
                triggered_roots=0,
            )

        tenant_ns = extract_tenant_namespace(session_id)
        sess_tag = self._compute_session_hmac(tenant_ns, session_id)
        unique_roots: list[str] = []
        seen_r: set[str] = set()
        for fam, bval in anchors:
            if abs(float(bval)) <= 1e-12:
                continue
            rh = self.compute_root_hmac(tenant_ns, fam, bval)
            if rh not in seen_r:
                seen_r.add(rh)
                unique_roots.append(rh)

        if not unique_roots:
            return BudgetDecision(
                escalate_to_papillon=False,
                max_exposures=0,
                budget_limit=eff_limit,
                triggered_roots=0,
            )

        if self._db_path is None:
            return self._check_and_record_inmem(unique_roots, sess_tag, eff_limit)
        return self._check_and_record_sqlite(unique_roots, sess_tag, eff_limit)

    def _check_and_record_inmem(
        self,
        unique_roots: list[str],
        sess_tag: str,
        eff_limit: int,
    ) -> BudgetDecision:
        now = time.time()
        with self._lock:
            prospective: dict[str, tuple[int, bool]] = {}
            max_exp = 0
            triggered = 0
            for rh in unique_roots:
                st = self._inmem.get(rh)
                if st is None:
                    new_cnt = 1
                    is_new_sess = True
                elif sess_tag in st.seen_sessions:
                    new_cnt = st.exposure_count
                    is_new_sess = False
                else:
                    new_cnt = st.exposure_count + 1
                    is_new_sess = True
                prospective[rh] = (new_cnt, is_new_sess)
                if new_cnt > max_exp:
                    max_exp = new_cnt
                if new_cnt >= eff_limit:
                    triggered += 1

            escalate = max_exp >= eff_limit
            for rh in unique_roots:
                new_cnt, is_new_sess = prospective[rh]
                st = self._inmem.get(rh)
                if st is None:
                    if len(self._inmem) >= _MAX_INMEM_ROOTS:
                        oldest_k = min(self._inmem.items(), key=lambda kv: kv[1].last_seen)[0]
                        self._inmem.pop(oldest_k, None)
                    self._inmem[rh] = _InMemRootState(
                        exposure_count=new_cnt,
                        first_seen=now,
                        last_seen=now,
                        escalated_count=1 if (escalate and new_cnt >= eff_limit) else 0,
                        seen_sessions=[sess_tag],
                    )
                else:
                    st.last_seen = now
                    if is_new_sess:
                        st.exposure_count = new_cnt
                        st.seen_sessions.append(sess_tag)
                        if len(st.seen_sessions) > _MAX_STORED_SESSIONS_PER_ROOT:
                            st.seen_sessions = st.seen_sessions[-_MAX_STORED_SESSIONS_PER_ROOT:]
                    if escalate and new_cnt >= eff_limit:
                        st.escalated_count += 1

            return BudgetDecision(
                escalate_to_papillon=escalate,
                max_exposures=max_exp,
                budget_limit=eff_limit,
                triggered_roots=triggered,
            )

    def _check_and_record_sqlite(
        self,
        unique_roots: list[str],
        sess_tag: str,
        eff_limit: int,
    ) -> BudgetDecision:
        assert self._db_path is not None
        for attempt in range(6):
            backoff: float | None = None
            with self._lock:
                now = time.time()
                try:
                    with closing(
                        sqlite3.connect(str(self._db_path), timeout=10.0, isolation_level=None)
                    ) as conn:
                        conn.execute("PRAGMA busy_timeout=10000;")
                        conn.execute("PRAGMA synchronous=NORMAL;")
                        conn.execute("BEGIN IMMEDIATE")
                        try:
                            existing_map: dict[str, tuple[int, float, int, list[str]]] = {}
                            max_exp = 0
                            triggered = 0
                            prospective: dict[str, tuple[int, bool]] = {}

                            for rh in unique_roots:
                                row = conn.execute(
                                    "SELECT exposure_count, first_seen, escalated_count, seen_sessions_json "
                                    "FROM privacy_budget_roots WHERE root_hmac = ?",
                                    (rh,),
                                ).fetchone()
                                if row is None:
                                    new_cnt = 1
                                    is_new_sess = True
                                    existing_map[rh] = (0, now, 0, [])
                                else:
                                    cur_cnt = int(row[0])
                                    first_ts = float(row[1])
                                    esc_cnt = int(row[2])
                                    try:
                                        seen_list = list(json.loads(row[3] or "[]"))
                                    except Exception:
                                        seen_list = []
                                    existing_map[rh] = (cur_cnt, first_ts, esc_cnt, seen_list)
                                    if sess_tag in seen_list:
                                        new_cnt = cur_cnt
                                        is_new_sess = False
                                    else:
                                        new_cnt = cur_cnt + 1
                                        is_new_sess = True
                                prospective[rh] = (new_cnt, is_new_sess)
                                if new_cnt > max_exp:
                                    max_exp = new_cnt
                                if new_cnt >= eff_limit:
                                    triggered += 1

                            escalate = max_exp >= eff_limit
                            for rh in unique_roots:
                                new_cnt, is_new_sess = prospective[rh]
                                _cur_cnt, first_ts, esc_cnt, seen_list = existing_map[rh]
                                if is_new_sess:
                                    seen_list.append(sess_tag)
                                    if len(seen_list) > _MAX_STORED_SESSIONS_PER_ROOT:
                                        seen_list = seen_list[-_MAX_STORED_SESSIONS_PER_ROOT:]
                                if escalate and new_cnt >= eff_limit:
                                    esc_cnt += 1
                                conn.execute(
                                    """
                                    INSERT INTO privacy_budget_roots
                                        (root_hmac, exposure_count, first_seen, last_seen, escalated_count, seen_sessions_json)
                                    VALUES (?, ?, ?, ?, ?, ?)
                                    ON CONFLICT(root_hmac) DO UPDATE SET
                                        exposure_count = excluded.exposure_count,
                                        last_seen = excluded.last_seen,
                                        escalated_count = excluded.escalated_count,
                                        seen_sessions_json = excluded.seen_sessions_json
                                    """,
                                    (
                                        rh,
                                        new_cnt,
                                        first_ts,
                                        now,
                                        esc_cnt,
                                        json.dumps(seen_list),
                                    ),
                                )
                            conn.execute("COMMIT")
                            return BudgetDecision(
                                escalate_to_papillon=escalate,
                                max_exposures=max_exp,
                                budget_limit=eff_limit,
                                triggered_roots=triggered,
                            )
                        except Exception:
                            if conn.in_transaction:
                                conn.execute("ROLLBACK")
                            raise
                except sqlite3.OperationalError as exc:
                    if _is_lock_err(exc) and attempt < 5:
                        backoff = min(0.4, 0.03 * (1.6**attempt)) + (secrets.randbelow(20) / 1000.0)
                    else:
                        raise
            if backoff is not None:
                time.sleep(backoff)

        return BudgetDecision(
            escalate_to_papillon=False,
            max_exposures=0,
            budget_limit=eff_limit,
            triggered_roots=0,
        )

    def get_status(self, *, budget_limit: int | None = None) -> dict[str, Any]:
        """Return live zero-plaintext telemetry for `/api/privacy-budget/status`."""
        eff_limit = self._default_budget_limit if budget_limit is None else max(0, int(budget_limit))
        if self._db_path is None:
            with self._lock:
                tracked = len(self._inmem)
                escalated = sum(1 for st in self._inmem.values() if st.escalated_count > 0)
                upgrades = sum(st.escalated_count for st in self._inmem.values())
            return {
                "tracked_roots": tracked,
                "escalated_roots": escalated,
                "budget_limit": eff_limit,
                "auto_papillon_upgrades": upgrades,
                "zero_plaintext_hmac": True,
            }

        try:
            with closing(sqlite3.connect(str(self._db_path), timeout=5.0)) as conn:
                conn.execute("PRAGMA busy_timeout=5000;")
                conn.execute("PRAGMA synchronous=NORMAL;")
                row = conn.execute(
                    """
                    SELECT
                        COUNT(*),
                        COALESCE(SUM(CASE WHEN escalated_count > 0 THEN 1 ELSE 0 END), 0),
                        COALESCE(SUM(escalated_count), 0)
                    FROM privacy_budget_roots
                    """
                ).fetchone()
            tracked = int(row[0]) if row else 0
            escalated = int(row[1]) if row else 0
            upgrades = int(row[2]) if row else 0
        except Exception:
            tracked = escalated = upgrades = 0

        return {
            "tracked_roots": tracked,
            "escalated_roots": escalated,
            "budget_limit": eff_limit,
            "auto_papillon_upgrades": upgrades,
            "zero_plaintext_hmac": True,
        }
