"""SQLite WAL Audit Store (V4.0 Hardened: Monotonic Counters + SHA-256 Chain w/ Upstream Binding + Shadow Summary)."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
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
_GENESIS_HASH = "0" * 64
_CAT_SANITIZE_RE = re.compile(r"[^A-Z0-9]+")
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_EDGE_CPU_COST_USD_PER_HOUR = 0.08
_LLM_GUARD_COST_USD_PER_REQ = 0.0000652
_LLM_GUARD_COST_USD_PER_1K = 0.0652
_SENSITIVE_PREVIEW_SECRET_RE = re.compile(
    r"(?:sk-(?:proj-|live-|svcacct-|admin-|or-v1-)?[A-Za-z0-9_-]{16,}|"
    r"AKIA[0-9A-Z]{16}|"
    r"-----BEGIN\s+[A-Z0-9 ]*PRIVATE\s+KEY-----|"
    r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@]+:[^\s/@]+@)"
)
_SENSITIVE_CORPUS_PII_RE = re.compile(
    r"(?:(?<!\d)1[3-9]\d{9}(?!\d)|"
    r"(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)|"
    r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})"
)
_SENSITIVE_ROUTE_PREFIXES = ("file:", "file-inline:", "embeddings:", "mcp:prism_safe_read_file")


def compute_request_cost_metrics(total_detect_ms: float) -> dict[str, float]:
    """Compute per-request and per-1K compute cost vs pure cloud LLM guard."""
    ms = max(0.0, float(total_detect_ms or 0.0))
    raw_gw_req = ms * _EDGE_CPU_COST_USD_PER_HOUR / 3_600_000.0
    gw_req = round(raw_gw_req, 8)
    gw_1k = round(raw_gw_req * 1000.0, 6)
    savings_pct = round(max(0.0, (1.0 - (raw_gw_req / _LLM_GUARD_COST_USD_PER_REQ)) * 100.0), 2)
    return {
        "gateway_cost_usd": gw_req,
        "llm_guard_cost_usd": _LLM_GUARD_COST_USD_PER_REQ,
        "gateway_cost_per_1k_usd": gw_1k,
        "llm_guard_cost_per_1k_usd": _LLM_GUARD_COST_USD_PER_1K,
        "cost_savings_pct": savings_pct,
    }


def _scrub_corpus_preview(text: str) -> str:
    cleaned = _SENSITIVE_PREVIEW_SECRET_RE.sub("[REDACTED_SECRET]", text or "")
    cleaned = _SENSITIVE_CORPUS_PII_RE.sub("[REDACTED_PII]", cleaned)
    return cleaned


def _build_sanitized_corpus_preview(
    *,
    action: str,
    risk_category: str,
    mode: str,
    shadow_would_action: str,
    prompt_preview: str,
    cloaked_preview: str,
    hit_count: int,
) -> str:
    """Produce a strictly zero-raw-plaintext preview for exported labeling corpora."""
    act = (action or "").strip().upper()
    shadow_act = (shadow_would_action or "").strip().upper()
    rc = (risk_category or "benign").strip()
    p_prev = str(prompt_preview or "").strip()
    c_prev = str(cloaked_preview or "").strip()

    if act == "BLOCK" or rc in {"credential", "process_recipe"}:
        if p_prev.startswith("["):
            return _scrub_corpus_preview(p_prev)
        return f"[高危风险已入口拦截，原文不导出 ({rc}, hits={hit_count})]"
    if mode == "shadow" and shadow_act in {"BLOCK", "CLOAK"}:
        if p_prev.startswith("["):
            return _scrub_corpus_preview(p_prev)
        return f"[影子审计·模拟 {shadow_act}，原文不导出 (hits={hit_count})]"
    if act == "CLOAK":
        if p_prev.startswith("["):
            return _scrub_corpus_preview(p_prev)
        if c_prev:
            return f"[已保形脱敏] {_scrub_corpus_preview(c_prev)}"
        return "[已保形脱敏，原文不导出]"
    if p_prev.startswith("["):
        return _scrub_corpus_preview(p_prev)
    return f"[公开知识放行 · 原文匿名化不导出 (risk={rc}, hits={hit_count}, chars={len(p_prev)})]"


def _is_sqlite_lock_error(exc: sqlite3.OperationalError) -> bool:
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg


def _category_token(category: str, default: str) -> str:
    tok = _CAT_SANITIZE_RE.sub("_", (category or "").upper()).strip("_")
    return tok[:40] if tok else default


def _mask_secret_value(val: str, category: str) -> str:
    """Zero-fragment redaction: NEVER expose prefix/suffix characters or length of secrets/PII."""
    cat = (category or "").lower()
    if any(k in cat for k in ("credential", "secret", "private_key", "dsn", "jwt", "api_key", "password", "token")):
        return f"[REDACTED_{_category_token(category, 'SECRET')}]"
    if cat.startswith("pii_"):
        return f"[REDACTED_{_category_token(category, 'PII')}]"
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
    return f"[REDACTED_{_category_token(category, 'SENSITIVE_HIT')}]" if val else ""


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


def _compute_row_hash_legacy(
    *,
    prev_hash: str,
    req_id: str,
    timestamp: str,
    session_id: str,
    mode: str,
    action: str,
    shadow_would_action: str,
    risk_category: str,
    hit_count: int,
    prompt_preview: str,
    cloaked_preview: str,
    hits_summary_json: str,
) -> str:
    canonical = json.dumps(
        [
            prev_hash,
            req_id,
            timestamp,
            session_id,
            mode,
            action,
            shadow_would_action,
            risk_category,
            hit_count,
            prompt_preview,
            cloaked_preview,
            hits_summary_json,
        ],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _compute_row_hash(
    *,
    prev_hash: str,
    req_id: str,
    timestamp: str,
    session_id: str,
    mode: str,
    action: str,
    shadow_would_action: str,
    risk_category: str,
    hit_count: int,
    prompt_preview: str,
    cloaked_preview: str,
    hits_summary_json: str,
    upstream_mode: str = "",
) -> str:
    canonical = json.dumps(
        [
            prev_hash,
            req_id,
            timestamp,
            session_id,
            mode,
            action,
            shadow_would_action,
            risk_category,
            hit_count,
            upstream_mode,
            prompt_preview,
            cloaked_preview,
            hits_summary_json,
        ],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _safe_csv_cell(val: Any) -> str:
    s = "" if val is None else str(val)
    if s and s[0] in _CSV_FORMULA_PREFIXES:
        return "'" + s
    return s


def _escape_like(q: str) -> str:
    return q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class AuditStore:
    def __init__(self, db_path: Path | None = None, *, max_rows: int = DEFAULT_AUDIT_MAX_ROWS) -> None:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        self.db_path = db_path or (DATA_DIR / "prismguard_audit.db")
        self._max_rows = max(100, int(max_rows))
        self._writes_since_prune = 0
        self._lock = threading.RLock()
        self._init_db()

    def _connect(self, *, isolation_level: str | None = "") -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0, isolation_level=isolation_level)  # type: ignore[arg-type]
        conn.execute("PRAGMA busy_timeout=10000;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        max_attempts = 8
        for attempt in range(max_attempts):
            backoff: float | None = None
            with self._lock:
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
                                hits_summary_json TEXT NOT NULL,
                                shadow_would_action TEXT NOT NULL DEFAULT '',
                                prev_hash TEXT NOT NULL DEFAULT '',
                                row_hash TEXT NOT NULL DEFAULT ''
                            )
                            """
                        )

                        # Backward-compatible ALTER TABLE schema migration for existing V3.4 databases
                        cols = {row[1] for row in conn.execute("PRAGMA table_info(audit_logs)").fetchall()}
                        for col_name in ("shadow_would_action", "prev_hash", "row_hash"):
                            if col_name not in cols:
                                try:
                                    conn.execute(
                                        f"ALTER TABLE audit_logs ADD COLUMN {col_name} TEXT NOT NULL DEFAULT ''"
                                    )
                                except sqlite3.OperationalError as alter_exc:
                                    if "duplicate column" not in str(alter_exc).lower():
                                        raise

                        # Persistent monotonic counters table (immune to 50,000-row retention pruning!)
                        conn.execute(
                            """
                            CREATE TABLE IF NOT EXISTS audit_counters (
                                id INTEGER PRIMARY KEY CHECK (id = 1),
                                total_requests INTEGER NOT NULL DEFAULT 0,
                                pass_count INTEGER NOT NULL DEFAULT 0,
                                cloak_count INTEGER NOT NULL DEFAULT 0,
                                block_count INTEGER NOT NULL DEFAULT 0,
                                shadow_count INTEGER NOT NULL DEFAULT 0,
                                total_restorations INTEGER NOT NULL DEFAULT 0
                            )
                            """
                        )
                        counter_row = conn.execute("SELECT id FROM audit_counters WHERE id = 1").fetchone()
                        if counter_row is None:
                            agg = conn.execute(
                                """
                                SELECT
                                    COUNT(*) AS total_requests,
                                    COALESCE(SUM(CASE WHEN action = 'PASS' THEN 1 ELSE 0 END), 0) AS pass_count,
                                    COALESCE(SUM(CASE WHEN action = 'CLOAK' THEN 1 ELSE 0 END), 0) AS cloak_count,
                                    COALESCE(SUM(CASE WHEN action = 'BLOCK' THEN 1 ELSE 0 END), 0) AS block_count,
                                    COALESCE(SUM(CASE WHEN mode = 'shadow' OR shadow_would_action != '' THEN 1 ELSE 0 END), 0) AS shadow_count,
                                    COALESCE(SUM(restore_count), 0) AS total_restorations
                                FROM audit_logs
                                """
                            ).fetchone()
                            conn.execute(
                                """
                                INSERT OR IGNORE INTO audit_counters (
                                    id, total_requests, pass_count, cloak_count,
                                    block_count, shadow_count, total_restorations
                                ) VALUES (1, ?, ?, ?, ?, ?, ?)
                                """,
                                (
                                    int(agg["total_requests"]) if agg else 0,
                                    int(agg["pass_count"]) if agg else 0,
                                    int(agg["cloak_count"]) if agg else 0,
                                    int(agg["block_count"]) if agg else 0,
                                    int(agg["shadow_count"]) if agg else 0,
                                    int(agg["total_restorations"]) if agg else 0,
                                ),
                            )

                        # Atomic monotonic triggers: increment on INSERT / restore_count increase, NEVER decrement on DELETE!
                        conn.execute(
                            """
                            CREATE TRIGGER IF NOT EXISTS trg_audit_logs_after_insert
                            AFTER INSERT ON audit_logs
                            BEGIN
                                UPDATE audit_counters SET
                                    total_requests = total_requests + 1,
                                    pass_count = pass_count + CASE WHEN NEW.action = 'PASS' THEN 1 ELSE 0 END,
                                    cloak_count = cloak_count + CASE WHEN NEW.action = 'CLOAK' THEN 1 ELSE 0 END,
                                    block_count = block_count + CASE WHEN NEW.action = 'BLOCK' THEN 1 ELSE 0 END,
                                    shadow_count = shadow_count + CASE WHEN NEW.mode = 'shadow' OR NEW.shadow_would_action != '' THEN 1 ELSE 0 END,
                                    total_restorations = total_restorations + CASE WHEN NEW.restore_count > 0 THEN NEW.restore_count ELSE 0 END
                                WHERE id = 1;
                            END;
                            """
                        )
                        conn.execute(
                            """
                            CREATE TRIGGER IF NOT EXISTS trg_audit_logs_after_update_restore
                            AFTER UPDATE OF restore_count ON audit_logs
                            WHEN NEW.restore_count > OLD.restore_count
                            BEGIN
                                UPDATE audit_counters SET
                                    total_restorations = total_restorations + (NEW.restore_count - OLD.restore_count)
                                WHERE id = 1;
                            END;
                            """
                        )

                        conn.execute(
                            "CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs (timestamp DESC)"
                        )
                        conn.execute(
                            "CREATE INDEX IF NOT EXISTS idx_audit_action_ts ON audit_logs (action, timestamp DESC)"
                        )
                        conn.execute(
                            "CREATE INDEX IF NOT EXISTS idx_audit_risk_ts ON audit_logs (risk_category, timestamp DESC)"
                        )
                        conn.commit()
                    break
                except sqlite3.OperationalError as exc:
                    if _is_sqlite_lock_error(exc) and attempt < max_attempts - 1:
                        backoff = min(0.5, 0.03 * (1.6 ** attempt)) + (secrets.randbelow(20) / 1000.0)
                    else:
                        raise
            # Release self._lock BEFORE retry sleep!
            if backoff is not None:
                time.sleep(backoff)

        for suffix in ("", "-wal", "-shm"):
            p = Path(str(self.db_path) + suffix)
            if p.exists():
                try:
                    os.chmod(p, 0o600)
                except OSError:
                    pass

    @staticmethod
    def _build_record(
        row_data: dict[str, Any],
    ) -> AuditRecord:
        allowed_fields = AuditRecord.model_fields
        filtered = {k: v for k, v in row_data.items() if k in allowed_fields}
        return AuditRecord(**filtered)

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
        shadow_would_action: str = "",
    ) -> AuditRecord:
        ts = datetime.now(timezone.utc).isoformat()
        safe_hits = _sanitize_hits_summary(hits_summary)
        shadow_act = (shadow_would_action or "").strip().upper()

        safe_prompt = prompt_preview[:140] + ("..." if len(prompt_preview) > 140 else "")
        safe_cloaked = cloaked_preview[:140] + ("..." if len(cloaked_preview) > 140 else "")
        has_cred_hit = any(
            any(k in str(h.get("category", "")).lower() for k in ("credential", "secret", "private_key", "dsn", "jwt", "api_key"))
            for h in hits_summary
        )
        if risk_category == "credential" or has_cred_hit:
            safe_prompt = "[高危凭据已入口拦截，审计脱敏不落盘]"
            safe_cloaked = "[BLOCKED - 0 bytes egress]" if action == "BLOCK" else "[SHADOW AUDIT - REDACTED]"
        elif risk_category == "process_recipe" or action == "BLOCK":
            safe_prompt = f"[高危商密/工艺已入口拦截，{len(safe_hits)} 处特征审计脱敏不落盘]"
            safe_cloaked = "[BLOCKED - 0 bytes egress]"
        elif action == "CLOAK":
            safe_prompt = (
                f"[已保形脱敏] {safe_cloaked}"
                if safe_cloaked
                else "[已保形脱敏，原文不落盘]"
            )
        elif mode == "shadow" and shadow_act in {"BLOCK", "CLOAK"}:
            safe_prompt = f"[影子审计·模拟 {shadow_act}，{len(safe_hits)} 处敏感特征原文不落盘]"
            safe_cloaked = f"[SHADOW PASSTHROUGH - WOULD {shadow_act}]"
        elif (
            upstream_mode.startswith(_SENSITIVE_ROUTE_PREFIXES)
            or risk_category != "benign"
            or _SENSITIVE_PREVIEW_SECRET_RE.search(prompt_preview or "")
        ):
            # V4.0: Never persist raw 140-char user/document/embedding plaintext on sensitive routes
            safe_prompt = f"[敏感通道审计元数据，原文不落盘 ({upstream_mode or action})]"
            safe_cloaked = "[REDACTED_PREVIEW]"

        hits_json = json.dumps(safe_hits, ensure_ascii=False)
        l1_r = round(l1_ms, 3)
        l2_r = round(l2_ms, 3)
        cloak_r = round(cloak_ms, 3)
        total_r = round(total_detect_ms, 3)
        prev_hash = _GENESIS_HASH
        row_hash = ""

        max_attempts = 6
        for attempt in range(max_attempts):
            backoff: float | None = None
            with self._lock:
                try:
                    with closing(self._connect(isolation_level=None)) as conn:
                        conn.execute("BEGIN IMMEDIATE")
                        try:
                            last = conn.execute(
                                "SELECT row_hash FROM audit_logs ORDER BY rowid DESC LIMIT 1"
                            ).fetchone()
                            prev_hash = str(last[0]) if (last and last[0]) else _GENESIS_HASH
                            row_hash = _compute_row_hash(
                                prev_hash=prev_hash,
                                req_id=req_id,
                                timestamp=ts,
                                session_id=session_id,
                                mode=mode,
                                action=action,
                                shadow_would_action=shadow_act,
                                risk_category=risk_category,
                                hit_count=len(safe_hits),
                                prompt_preview=safe_prompt,
                                cloaked_preview=safe_cloaked,
                                hits_summary_json=hits_json,
                                upstream_mode=upstream_mode,
                            )
                            # Strictly append-only INSERT (never INSERT OR REPLACE) to preserve hash chain integrity!
                            conn.execute(
                                """
                                INSERT INTO audit_logs (
                                    id, timestamp, session_id, mode, action, risk_category,
                                    l1_ms, l2_ms, cloak_ms, total_detect_ms, upstream_mode,
                                    prompt_preview, cloaked_preview, hit_count, restore_count,
                                    hits_summary_json, shadow_would_action, prev_hash, row_hash
                                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                                """,
                                (
                                    req_id,
                                    ts,
                                    session_id,
                                    mode,
                                    action,
                                    risk_category,
                                    l1_r,
                                    l2_r,
                                    cloak_r,
                                    total_r,
                                    upstream_mode,
                                    safe_prompt,
                                    safe_cloaked,
                                    len(safe_hits),
                                    restore_count,
                                    hits_json,
                                    shadow_act,
                                    prev_hash,
                                    row_hash,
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
                            conn.execute("COMMIT")
                            break
                        except Exception:
                            if conn.in_transaction:
                                conn.execute("ROLLBACK")
                            raise
                except sqlite3.OperationalError as exc:
                    if _is_sqlite_lock_error(exc) and attempt < max_attempts - 1:
                        backoff = min(0.4, 0.03 * (1.6 ** attempt)) + (secrets.randbelow(20) / 1000.0)
                    else:
                        raise
            # Release self._lock BEFORE retry sleep!
            if backoff is not None:
                time.sleep(backoff)

        return self._build_record(
            {
                "id": req_id,
                "timestamp": ts,
                "session_id": session_id,
                "mode": mode,
                "action": action,
                "risk_category": risk_category,
                "l1_ms": l1_r,
                "l2_ms": l2_r,
                "cloak_ms": cloak_r,
                "total_detect_ms": total_r,
                "upstream_mode": upstream_mode,
                "prompt_preview": safe_prompt,
                "cloaked_preview": safe_cloaked,
                "hit_count": len(safe_hits),
                "restore_count": restore_count,
                "hits_summary": safe_hits,
                "shadow_would_action": shadow_act,
                "prev_hash": prev_hash,
                "row_hash": row_hash,
            }
        )

    def update_restore_count(self, req_id: str, restore_count: int) -> None:
        max_attempts = 6
        for attempt in range(max_attempts):
            backoff: float | None = None
            with self._lock:
                try:
                    with closing(self._connect(isolation_level=None)) as conn:
                        conn.execute("BEGIN IMMEDIATE")
                        try:
                            conn.execute(
                                "UPDATE audit_logs SET restore_count = ? WHERE id = ?",
                                (restore_count, req_id),
                            )
                            conn.execute("COMMIT")
                        except Exception:
                            if conn.in_transaction:
                                conn.execute("ROLLBACK")
                            raise
                    return
                except sqlite3.OperationalError as exc:
                    if _is_sqlite_lock_error(exc) and attempt < max_attempts - 1:
                        backoff = min(0.4, 0.03 * (1.6 ** attempt)) + (secrets.randbelow(20) / 1000.0)
                    else:
                        raise
            # Release self._lock BEFORE retry sleep!
            if backoff is not None:
                time.sleep(backoff)

    def _query_rows(
        self,
        *,
        limit: int = 50,
        action: str | None = None,
        q: str | None = None,
        risk_category: str | None = None,
        offset: int = 0,
    ) -> list[sqlite3.Row]:
        safe_limit = max(1, min(int(limit), 10_000))
        safe_offset = max(0, int(offset))
        clauses: list[str] = []
        params: list[Any] = []

        if action:
            act_u = action.strip().upper()
            if act_u in {"PASS", "CLOAK", "BLOCK"}:
                clauses.append("action = ?")
                params.append(act_u)
            elif act_u == "SHADOW":
                clauses.append("(mode = 'shadow' OR shadow_would_action != '')")

        if risk_category and risk_category.strip():
            clauses.append("risk_category = ?")
            params.append(risk_category.strip())

        if q and q.strip():
            like_pat = f"%{_escape_like(q.strip())}%"
            clauses.append(
                "("
                "id LIKE ? ESCAPE '\\' OR "
                "session_id LIKE ? ESCAPE '\\' OR "
                "risk_category LIKE ? ESCAPE '\\' OR "
                "prompt_preview LIKE ? ESCAPE '\\' OR "
                "cloaked_preview LIKE ? ESCAPE '\\' OR "
                "hits_summary_json LIKE ? ESCAPE '\\' OR "
                "upstream_mode LIKE ? ESCAPE '\\'"
                ")"
            )
            params.extend([like_pat] * 7)

        where_sql = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = f"SELECT * FROM audit_logs{where_sql} ORDER BY timestamp DESC, rowid DESC LIMIT ? OFFSET ?"
        params.extend([safe_limit, safe_offset])

        with self._lock, closing(self._connect()) as conn:
            return conn.execute(sql, params).fetchall()

    def list_recent(
        self,
        limit: int = 50,
        action: str | None = None,
        q: str | None = None,
        risk_category: str | None = None,
        offset: int = 0,
    ) -> list[AuditRecord]:
        rows = self._query_rows(
            limit=limit,
            action=action,
            q=q,
            risk_category=risk_category,
            offset=offset,
        )
        out: list[AuditRecord] = []
        for r in rows:
            keys = set(r.keys())
            out.append(
                self._build_record(
                    {
                        "id": r["id"],
                        "timestamp": r["timestamp"],
                        "session_id": r["session_id"],
                        "mode": r["mode"],
                        "action": r["action"],
                        "risk_category": r["risk_category"],
                        "l1_ms": r["l1_ms"],
                        "l2_ms": r["l2_ms"],
                        "cloak_ms": r["cloak_ms"],
                        "total_detect_ms": r["total_detect_ms"],
                        "upstream_mode": r["upstream_mode"],
                        "prompt_preview": r["prompt_preview"],
                        "cloaked_preview": r["cloaked_preview"],
                        "hit_count": r["hit_count"],
                        "restore_count": r["restore_count"],
                        "hits_summary": json.loads(r["hits_summary_json"]),
                        "shadow_would_action": r["shadow_would_action"] if "shadow_would_action" in keys else "",
                        "prev_hash": r["prev_hash"] if "prev_hash" in keys else "",
                        "row_hash": r["row_hash"] if "row_hash" in keys else "",
                    }
                )
            )
        return out

    def list_logs(
        self,
        limit: int = 50,
        action: str | None = None,
        q: str | None = None,
        risk_category: str | None = None,
        offset: int = 0,
    ) -> list[AuditRecord]:
        """Backward-compatible alias for `list_recent`."""
        return self.list_recent(
            limit=limit,
            action=action,
            q=q,
            risk_category=risk_category,
            offset=offset,
        )

    def export_rows(
        self,
        fmt: str = "csv",
        limit: int = 5000,
        action: str | None = None,
        q: str | None = None,
        risk_category: str | None = None,
    ) -> str:
        """Export filtered audit logs as sanitized CSV (formula-injection protected) or structured JSON."""
        rows = self._query_rows(
            limit=min(max(1, int(limit)), 10_000),
            action=action,
            q=q,
            risk_category=risk_category,
            offset=0,
        )
        fmt_l = (fmt or "csv").strip().lower()
        if fmt_l == "json":
            payload: list[dict[str, Any]] = []
            for r in rows:
                keys = set(r.keys())
                payload.append(
                    {
                        "id": r["id"],
                        "timestamp": r["timestamp"],
                        "session_id": r["session_id"],
                        "mode": r["mode"],
                        "action": r["action"],
                        "shadow_would_action": r["shadow_would_action"] if "shadow_would_action" in keys else "",
                        "risk_category": r["risk_category"],
                        "l1_ms": r["l1_ms"],
                        "l2_ms": r["l2_ms"],
                        "cloak_ms": r["cloak_ms"],
                        "total_detect_ms": r["total_detect_ms"],
                        "upstream_mode": r["upstream_mode"],
                        "hit_count": r["hit_count"],
                        "restore_count": r["restore_count"],
                        "prompt_preview": r["prompt_preview"],
                        "cloaked_preview": r["cloaked_preview"],
                        "hits_summary": json.loads(r["hits_summary_json"]),
                        "prev_hash": r["prev_hash"] if "prev_hash" in keys else "",
                        "row_hash": r["row_hash"] if "row_hash" in keys else "",
                    }
                )
            return json.dumps(payload, ensure_ascii=False, indent=2)

        buf = io.StringIO()
        writer = csv.writer(buf)
        headers = [
            "id",
            "timestamp",
            "session_id",
            "mode",
            "action",
            "shadow_would_action",
            "risk_category",
            "l1_ms",
            "l2_ms",
            "cloak_ms",
            "total_detect_ms",
            "upstream_mode",
            "hit_count",
            "restore_count",
            "prompt_preview",
            "cloaked_preview",
            "prev_hash",
            "row_hash",
        ]
        writer.writerow(headers)
        for r in rows:
            keys = set(r.keys())
            writer.writerow(
                [
                    _safe_csv_cell(r[col] if col in keys else "")
                    for col in headers
                ]
            )
        return buf.getvalue()

    def export_labeled_corpus(
        self,
        *,
        limit: int = 5000,
        action: str | None = None,
        q: str | None = None,
        risk_category: str | None = None,
    ) -> str:
        """Export anonymized Topic-07 Security Conversation Labeling Corpus as NDJSON (.jsonl) with zero raw plaintext."""
        rows = self._query_rows(
            limit=min(max(1, int(limit)), 10_000),
            action=action,
            q=q,
            risk_category=risk_category,
            offset=0,
        )
        lines: list[str] = []
        for r in rows:
            keys = set(r.keys())
            try:
                hits_raw = json.loads(r["hits_summary_json"] or "[]")
            except (TypeError, ValueError):
                hits_raw = []
            hit_categories = sorted(
                {
                    str(h.get("category", "")).strip()
                    for h in (hits_raw if isinstance(hits_raw, list) else [])
                    if isinstance(h, dict) and str(h.get("category", "")).strip()
                }
            )
            total_ms = round(float(r["total_detect_ms"]), 3)
            l1_ms = round(float(r["l1_ms"]), 3)
            l2_ms = round(float(r["l2_ms"]), 3)
            cost = compute_request_cost_metrics(total_ms)
            shadow_act = str(r["shadow_would_action"] if "shadow_would_action" in keys else "")
            sanitized_preview = _build_sanitized_corpus_preview(
                action=str(r["action"]),
                risk_category=str(r["risk_category"]),
                mode=str(r["mode"]),
                shadow_would_action=shadow_act,
                prompt_preview=str(r["prompt_preview"]),
                cloaked_preview=str(r["cloaked_preview"]),
                hit_count=int(r["hit_count"]),
            )
            item = {
                "id": str(r["id"]),
                "timestamp": str(r["timestamp"]),
                "risk_category": str(r["risk_category"]),
                "decision_action": str(r["action"]),
                "shadow_would_action": shadow_act,
                "mode": str(r["mode"]),
                "total_detect_ms": total_ms,
                "l1_ms": l1_ms,
                "l2_ms": l2_ms,
                "gateway_cost_usd": cost["gateway_cost_usd"],
                "llm_guard_cost_usd": cost["llm_guard_cost_usd"],
                "cost_savings_pct": cost["cost_savings_pct"],
                "hit_categories": hit_categories,
                "sanitized_preview": sanitized_preview,
                "row_hash": str(r["row_hash"] if "row_hash" in keys else ""),
            }
            lines.append(json.dumps(item, ensure_ascii=False))
        return ("\n".join(lines) + "\n") if lines else ""

    def verify_hash_chain_detailed(self, limit: int | None = None) -> dict[str, Any]:
        """Verify SHA-256 tamper-evident hash chain and return structured forensic telemetry."""
        verified_at = datetime.now(timezone.utc).isoformat()
        with self._lock, closing(self._connect()) as conn:
            if limit is not None:
                rows = conn.execute(
                    """
                    SELECT * FROM (
                        SELECT * FROM audit_logs WHERE row_hash != '' ORDER BY rowid DESC LIMIT ?
                    ) ORDER BY rowid ASC
                    """,
                    (max(1, int(limit)),),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM audit_logs WHERE row_hash != '' ORDER BY rowid ASC"
                ).fetchall()

        if not rows:
            return {
                "valid": True,
                "total_rows": 0,
                "head_hash": _GENESIS_HASH,
                "broken_row_id": None,
                "detail": "empty_chain",
                "verified_at": verified_at,
            }

        expected_prev: str | None = None
        last_hash = _GENESIS_HASH
        for idx, r in enumerate(rows):
            prev_h = str(r["prev_hash"] or "")
            stored_h = str(r["row_hash"] or "")
            row_id = str(r["id"])
            if expected_prev is not None and prev_h != expected_prev:
                return {
                    "valid": False,
                    "total_rows": idx,
                    "head_hash": last_hash,
                    "broken_row_id": row_id,
                    "detail": f"broken_link_at:{row_id}",
                    "verified_at": verified_at,
                }
            common_kwargs: dict[str, Any] = {
                "prev_hash": prev_h,
                "req_id": row_id,
                "timestamp": str(r["timestamp"]),
                "session_id": str(r["session_id"]),
                "mode": str(r["mode"]),
                "action": str(r["action"]),
                "shadow_would_action": str(r["shadow_would_action"] or ""),
                "risk_category": str(r["risk_category"]),
                "hit_count": int(r["hit_count"]),
                "prompt_preview": str(r["prompt_preview"]),
                "cloaked_preview": str(r["cloaked_preview"]),
                "hits_summary_json": str(r["hits_summary_json"]),
            }
            recomputed_v4 = _compute_row_hash(
                **common_kwargs,
                upstream_mode=str(r["upstream_mode"] or ""),
            )
            recomputed_legacy = _compute_row_hash_legacy(**common_kwargs)
            if stored_h not in {recomputed_v4, recomputed_legacy}:
                return {
                    "valid": False,
                    "total_rows": idx,
                    "head_hash": last_hash,
                    "broken_row_id": row_id,
                    "detail": f"hash_mismatch_at:{row_id}",
                    "verified_at": verified_at,
                }
            expected_prev = stored_h
            last_hash = stored_h

        return {
            "valid": True,
            "total_rows": len(rows),
            "head_hash": last_hash,
            "broken_row_id": None,
            "detail": "ok",
            "verified_at": verified_at,
        }

    def verify_hash_chain(self, limit: int | None = None) -> tuple[bool, int, str]:
        """Verify SHA-256 tamper-evident hash chain across persisted audit rows (oldest -> newest)."""
        res = self.verify_hash_chain_detailed(limit=limit)
        return bool(res["valid"]), int(res["total_rows"]), str(res["detail"])

    def get_shadow_summary(self) -> dict[str, Any]:
        """Return Shadow Mode dry-run impact breakdown across persisted audit rows."""
        with self._lock, closing(self._connect()) as conn:
            agg = conn.execute(
                """
                SELECT
                    COUNT(*) AS shadow_total,
                    COALESCE(SUM(CASE WHEN UPPER(shadow_would_action) = 'BLOCK' THEN 1 ELSE 0 END), 0) AS would_block,
                    COALESCE(SUM(CASE WHEN UPPER(shadow_would_action) = 'CLOAK' THEN 1 ELSE 0 END), 0) AS would_cloak,
                    COALESCE(SUM(CASE WHEN UPPER(shadow_would_action) IN ('', 'PASS') THEN 1 ELSE 0 END), 0) AS would_pass
                FROM audit_logs
                WHERE mode = 'shadow' OR shadow_would_action != ''
                """
            ).fetchone()
            recent = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_recent,
                    COALESCE(SUM(CASE WHEN mode = 'shadow' OR shadow_would_action != '' THEN 1 ELSE 0 END), 0) AS shadow_recent
                FROM (
                    SELECT mode, shadow_would_action FROM audit_logs ORDER BY timestamp DESC, rowid DESC LIMIT 1000
                )
                """
            ).fetchone()

        shadow_total = int(agg["shadow_total"]) if agg else 0
        would_block = int(agg["would_block"]) if agg else 0
        would_cloak = int(agg["would_cloak"]) if agg else 0
        would_pass = int(agg["would_pass"]) if agg else 0
        total_recent = int(recent["total_recent"]) if recent else 0
        shadow_recent = int(recent["shadow_recent"]) if recent else 0
        recent_rate = round(shadow_recent / total_recent, 4) if total_recent > 0 else 0.0
        return {
            "shadow_total": shadow_total,
            "would_block": would_block,
            "would_cloak": would_cloak,
            "would_pass": would_pass,
            "recent_shadow_rate": recent_rate,
        }

    def probe_writable(self) -> bool:
        """Probe SQLite audit store readability and real disk writability (for /readyz)."""
        with self._lock, closing(self._connect(isolation_level=None)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS _readyz_probe (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                        ts REAL NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    INSERT INTO _readyz_probe (id, ts) VALUES (1, ?)
                    ON CONFLICT(id) DO UPDATE SET ts = excluded.ts
                    """,
                    (time.time(),),
                )
                conn.execute("SELECT total_requests FROM audit_counters WHERE id = 1").fetchone()
                conn.execute("COMMIT")
                return True
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def get_metrics(self) -> dict[str, Any]:
        with self._lock, closing(self._connect()) as conn:
            cnt = conn.execute(
                """
                SELECT
                    total_requests,
                    pass_count,
                    cloak_count,
                    block_count,
                    shadow_count,
                    total_restorations
                FROM audit_counters
                WHERE id = 1
                """
            ).fetchone()
            recent_rows = conn.execute(
                "SELECT total_detect_ms, l1_ms, l2_ms FROM audit_logs ORDER BY timestamp DESC, rowid DESC LIMIT 1000"
            ).fetchall()

        total = int(cnt["total_requests"]) if cnt is not None else 0
        pass_c = int(cnt["pass_count"]) if cnt is not None else 0
        cloak_c = int(cnt["cloak_count"]) if cnt is not None else 0
        block_c = int(cnt["block_count"]) if cnt is not None else 0
        shadow_c = int(cnt["shadow_count"]) if cnt is not None else 0
        rest_c = int(cnt["total_restorations"]) if cnt is not None else 0

        if not recent_rows:
            return {
                "total_requests": total,
                "pass_count": pass_c,
                "cloak_count": cloak_c,
                "block_count": block_c,
                "shadow_count": shadow_c,
                "total_restorations": rest_c,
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
            "pass_count": pass_c,
            "cloak_count": cloak_c,
            "block_count": block_c,
            "shadow_count": shadow_c,
            "total_restorations": rest_c,
            "p50_detect_ms": round(float(np.percentile(lat, 50)), 2),
            "p95_detect_ms": round(float(np.percentile(lat, 95)), 2),
            "avg_l1_ms": round(float(np.mean(l1s)), 2),
            "avg_l2_ms": round(float(np.mean(l2s)), 2),
        }
