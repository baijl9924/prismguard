"""SQLite WAL Audit Store for real-time telemetry, latency percentiles, and redacted compliance logs."""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
import threading
import time
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np

from app.config import DATA_DIR
from app.schemas import AuditRecord


DEFAULT_AUDIT_MAX_ROWS = 50_000
_PRUNE_CHECK_INTERVAL = 256


def _is_sqlite_lock_error(exc: sqlite3.OperationalError) -> bool:
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg


def _mask_secret_value(val: str, category: str) -> str:
    cat = category.lower()
    if any(k in cat for k in ("credential", "secret", "private_key", "dsn", "jwt", "api_key")):
        if len(val) <= 8:
            return "[REDACTED_SECRET]"
        return f"{val[:4]}***{val[-2:]} ({len(val)} chars)"
    if cat.startswith("pii_"):
        if len(val) <= 6:
            return "[REDACTED_PII]"
        return f"{val[:2]}***{val[-2:]}"
    if "process" in cat:
        return "[REDACTED_PROCESS_ASSET]"
    if cat.startswith(("skeleton_arbiter", "l2_")):
        return "[REDACTED_SEMANTIC_HIT]"
    if cat == "customer_entity" or "entity" in cat or cat in {"organization", "company", "person"}:
        return "[REDACTED_ENTITY]"
    if cat == "project_code" or "project" in cat:
        return "[REDACTED_PROJECT]"
    if cat == "finance_numeric":
        return "[REDACTED_AMOUNT]"
    if cat == "finance_trigger":
        return "[REDACTED_FINANCE_TRIGGER]"
    if "encoded_smuggling" in cat or "smuggling" in cat:
        return "[REDACTED_SMUGGLED_PAYLOAD]"
    if "encrypted_" in cat:
        return "[REDACTED_ENCRYPTED_PAYLOAD]"
    if "multimodal" in cat:
        return "[REDACTED_MULTIMODAL]"
    return "[REDACTED_SENSITIVE_HIT]" if val else ""


def _sanitize_hits_summary(hits_summary: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Never persist raw API keys, DB passwords, private keys, PII, or recipes to audit DB."""
    sanitized: list[dict[str, Any]] = []
    for h in hits_summary:
        item = dict(h)
        cat = str(item.get("category", ""))
        raw_txt = str(item.get("text", ""))
        item["text"] = _mask_secret_value(raw_txt, cat)
        sanitized.append(item)
    return sanitized


class AuditStore:
    def __init__(self, db_path: Path | None = None, *, max_rows: int = DEFAULT_AUDIT_MAX_ROWS) -> None:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        self.db_path = db_path or (DATA_DIR / "prismguard_audit.db")
        self._max_rows = max(100, int(max_rows))
        self._writes_since_prune = 0
        self._lock = threading.RLock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.execute("PRAGMA busy_timeout=10000;")
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        max_attempts = 8
        with self._lock:
            for attempt in range(max_attempts):
                try:
                    with closing(self._connect()) as conn:
                        cur_jm = conn.execute("PRAGMA journal_mode;").fetchone()
                        if not cur_jm or str(cur_jm[0]).lower() != "wal":
                            conn.execute("PRAGMA journal_mode=WAL;")
                        conn.execute("PRAGMA synchronous=NORMAL;")
                        conn.execute(
                            """
                            CREATE TABLE IF NOT EXISTS audit_logs (
                                id TEXT PRIMARY KEY,
                                timestamp TEXT NOT NULL,
                                session_id TEXT NOT NULL,
                                mode TEXT NOT NULL,
                                action TEXT NOT NULL,
                                risk_category TEXT NOT NULL,
                                l1_ms REAL NOT NULL,
                                l2_ms REAL NOT NULL,
                                cloak_ms REAL NOT NULL,
                                total_detect_ms REAL NOT NULL,
                                upstream_mode TEXT NOT NULL,
                                prompt_preview TEXT NOT NULL,
                                cloaked_preview TEXT NOT NULL,
                                hit_count INTEGER NOT NULL,
                                restore_count INTEGER NOT NULL,
                                hits_summary_json TEXT NOT NULL
                            )
                            """
                        )
                        conn.execute(
                            "CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs (timestamp DESC)"
                        )
                        conn.commit()
                    break
                except sqlite3.OperationalError as exc:
                    if _is_sqlite_lock_error(exc) and attempt < max_attempts - 1:
                        backoff = min(0.5, 0.03 * (1.6 ** attempt)) + (secrets.randbelow(20) / 1000.0)
                        time.sleep(backoff)
                        continue
                    raise
        for suffix in ("", "-wal", "-shm"):
            p = Path(str(self.db_path) + suffix)
            if p.exists():
                try:
                    os.chmod(p, 0o600)
                except OSError:
                    pass

    def record(
        self,
        *,
        req_id: str,
        session_id: str,
        mode: str,
        action: str,
        risk_category: str,
        l1_ms: float,
        l2_ms: float,
        cloak_ms: float,
        total_detect_ms: float,
        upstream_mode: str,
        prompt_preview: str,
        cloaked_preview: str,
        hits_summary: list[dict[str, Any]],
        restore_count: int = 0,
    ) -> AuditRecord:
        ts = datetime.now(timezone.utc).isoformat()
        safe_hits = _sanitize_hits_summary(hits_summary)

        safe_prompt = prompt_preview[:140] + ("..." if len(prompt_preview) > 140 else "")
        safe_cloaked = cloaked_preview[:140] + ("..." if len(cloaked_preview) > 140 else "")
        has_cred_hit = any("credential" in str(h.get("category", "")).lower() for h in hits_summary)
        if risk_category == "credential" or has_cred_hit:
            safe_prompt = "[高危凭据已入口拦截，审计脱敏不落盘]"
            safe_cloaked = "[BLOCKED - 0 bytes egress]"
        elif risk_category == "process_recipe" or action == "BLOCK":
            safe_prompt = f"[高危商密/工艺已入口拦截，{len(safe_hits)} 处特征审计脱敏不落盘]"
            safe_cloaked = "[BLOCKED - 0 bytes egress]"
        elif action == "CLOAK":
            # V3.4 Zero-Secret-Leak: NEVER store raw prompt_preview for ANY CLOAK request (PII or commercial secrets!)
            safe_prompt = (
                f"[已保形脱敏] {safe_cloaked}"
                if safe_cloaked
                else "[已保形脱敏，原文不落盘]"
            )

        rec = AuditRecord(
            id=req_id,
            timestamp=ts,
            session_id=session_id,
            mode=mode,
            action=action,
            risk_category=risk_category,
            l1_ms=round(l1_ms, 3),
            l2_ms=round(l2_ms, 3),
            cloak_ms=round(cloak_ms, 3),
            total_detect_ms=round(total_detect_ms, 3),
            upstream_mode=upstream_mode,
            prompt_preview=safe_prompt,
            cloaked_preview=safe_cloaked,
            hit_count=len(safe_hits),
            restore_count=restore_count,
            hits_summary=safe_hits,
        )
        max_attempts = 6
        with self._lock:
            for attempt in range(max_attempts):
                try:
                    with closing(self._connect()) as conn:
                        conn.execute(
                            """
                            INSERT OR REPLACE INTO audit_logs (
                                id, timestamp, session_id, mode, action, risk_category,
                                l1_ms, l2_ms, cloak_ms, total_detect_ms, upstream_mode,
                                prompt_preview, cloaked_preview, hit_count, restore_count, hits_summary_json
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                rec.id,
                                rec.timestamp,
                                rec.session_id,
                                rec.mode,
                                rec.action,
                                rec.risk_category,
                                rec.l1_ms,
                                rec.l2_ms,
                                rec.cloak_ms,
                                rec.total_detect_ms,
                                rec.upstream_mode,
                                rec.prompt_preview,
                                rec.cloaked_preview,
                                rec.hit_count,
                                rec.restore_count,
                                json.dumps(rec.hits_summary, ensure_ascii=False),
                            ),
                        )
                        self._writes_since_prune += 1
                        if self._writes_since_prune >= _PRUNE_CHECK_INTERVAL:
                            self._writes_since_prune = 0
                            cnt_row = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()
                            if cnt_row is not None and int(cnt_row[0]) > self._max_rows:
                                conn.execute(
                                    """
                                    DELETE FROM audit_logs
                                    WHERE rowid NOT IN (
                                        SELECT rowid FROM audit_logs
                                        ORDER BY timestamp DESC, rowid DESC
                                        LIMIT ?
                                    )
                                    """,
                                    (self._max_rows,),
                                )
                        conn.commit()
                    break
                except sqlite3.OperationalError as exc:
                    if _is_sqlite_lock_error(exc) and attempt < max_attempts - 1:
                        backoff = min(0.4, 0.03 * (1.6 ** attempt)) + (secrets.randbelow(20) / 1000.0)
                        time.sleep(backoff)
                        continue
                    raise
        return rec

    def update_restore_count(self, req_id: str, restore_count: int) -> None:
        max_attempts = 6
        with self._lock:
            for attempt in range(max_attempts):
                try:
                    with closing(self._connect()) as conn:
                        conn.execute(
                            "UPDATE audit_logs SET restore_count = ? WHERE id = ?",
                            (restore_count, req_id),
                        )
                        conn.commit()
                    return
                except sqlite3.OperationalError as exc:
                    if _is_sqlite_lock_error(exc) and attempt < max_attempts - 1:
                        backoff = min(0.4, 0.03 * (1.6 ** attempt)) + (secrets.randbelow(20) / 1000.0)
                        time.sleep(backoff)
                        continue
                    raise

    def list_logs(self, limit: int = 50, action: str | None = None) -> list[AuditRecord]:
        with self._lock, closing(self._connect()) as conn:
            if action and action in {"PASS", "CLOAK", "BLOCK"}:
                rows = conn.execute(
                    "SELECT * FROM audit_logs WHERE action = ? ORDER BY timestamp DESC LIMIT ?",
                    (action, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        out: list[AuditRecord] = []
        for r in rows:
            out.append(
                AuditRecord(
                    id=r["id"],
                    timestamp=r["timestamp"],
                    session_id=r["session_id"],
                    mode=r["mode"],
                    action=r["action"],
                    risk_category=r["risk_category"],
                    l1_ms=r["l1_ms"],
                    l2_ms=r["l2_ms"],
                    cloak_ms=r["cloak_ms"],
                    total_detect_ms=r["total_detect_ms"],
                    upstream_mode=r["upstream_mode"],
                    prompt_preview=r["prompt_preview"],
                    cloaked_preview=r["cloaked_preview"],
                    hit_count=r["hit_count"],
                    restore_count=r["restore_count"],
                    hits_summary=json.loads(r["hits_summary_json"]),
                )
            )
        return out

    def get_metrics(self) -> dict[str, Any]:
        with self._lock, closing(self._connect()) as conn:
            agg = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_requests,
                    COALESCE(SUM(CASE WHEN action = 'PASS' THEN 1 ELSE 0 END), 0) AS pass_count,
                    COALESCE(SUM(CASE WHEN action = 'CLOAK' THEN 1 ELSE 0 END), 0) AS cloak_count,
                    COALESCE(SUM(CASE WHEN action = 'BLOCK' THEN 1 ELSE 0 END), 0) AS block_count,
                    COALESCE(SUM(restore_count), 0) AS total_restorations
                FROM audit_logs
                """
            ).fetchone()
            recent_rows = conn.execute(
                "SELECT total_detect_ms, l1_ms, l2_ms FROM audit_logs ORDER BY timestamp DESC, rowid DESC LIMIT 1000"
            ).fetchall()

        total = int(agg["total_requests"]) if agg is not None else 0
        if total == 0 or not recent_rows:
            return {
                "total_requests": 0,
                "pass_count": 0,
                "cloak_count": 0,
                "block_count": 0,
                "total_restorations": 0,
                "p50_detect_ms": 0.0,
                "p95_detect_ms": 0.0,
                "avg_l1_ms": 0.0,
                "avg_l2_ms": 0.0,
            }
        lat = np.array([r["total_detect_ms"] for r in recent_rows], dtype=np.float64)
        l1s = np.array([r["l1_ms"] for r in recent_rows], dtype=np.float64)
        l2s = np.array([r["l2_ms"] for r in recent_rows], dtype=np.float64)
        return {
            "total_requests": total,
            "pass_count": int(agg["pass_count"]),
            "cloak_count": int(agg["cloak_count"]),
            "block_count": int(agg["block_count"]),
            "total_restorations": int(agg["total_restorations"]),
            "p50_detect_ms": round(float(np.percentile(lat, 50)), 2),
            "p95_detect_ms": round(float(np.percentile(lat, 95)), 2),
            "avg_l1_ms": round(float(np.mean(l1s)), 2),
            "avg_l2_ms": round(float(np.mean(l2s)), 2),
        }
