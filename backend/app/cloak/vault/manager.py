"""Session-isolated VaultManager with TTL/LRU cache and AES-256-GCM SQLite WAL persistence."""

from __future__ import annotations

import base64
import json
import os
import secrets
import sqlite3
import threading
import time
from collections import OrderedDict
from contextlib import closing
from dataclasses import asdict
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.cloak.vault.crypto import (
    VAULT_ENC_PREFIX,
    VAULT_ENC_V2_PREFIX,
    _VAULT_AAD_PREFIX,
    _allow_legacy_plaintext_vault,
    _is_sqlite_lock_error,
    _load_vault_keyring,
)
from app.cloak.vault.scales import (
    CUSTOMER_PSEUDONYM_POOL,
    PROJECT_PSEUDONYM_POOL,
    generate_secure_scale_factor,
)
from app.cloak.vault.session import NumericAnchor, SessionVault


class VaultManager:
    """Session-isolated Vault manager supporting both in-memory TTL/LRU mode and
    AES-256-GCM (AAD + keyring rotation) encrypted SQLite WAL shared-state mode.
    """

    def __init__(
        self,
        ttl_seconds: int = 1800,
        max_sessions: int = 2048,
        shared_db_path: Path | None = None,
    ) -> None:
        self._ttl = ttl_seconds
        self._max_sessions = max_sessions
        self._lock = threading.RLock()
        self._vaults: OrderedDict[str, SessionVault] = OrderedDict()
        self._shared_db = shared_db_path
        self._active_kid: str = "k1"
        self._keyring: dict[str, AESGCM] = {}
        self._legacy_v1_ciphers: list[AESGCM] = []
        self._aesgcm: AESGCM | None = None
        self._last_prune_ts: float = 0.0
        self._prune_interval_sec: float = 60.0
        if self._shared_db is not None:
            self._shared_db.parent.mkdir(parents=True, exist_ok=True)
            self._active_kid, self._keyring, self._legacy_v1_ciphers = _load_vault_keyring(self._shared_db)
            self._aesgcm = self._keyring[self._active_kid]
            self._init_shared_db()

    def _init_shared_db(self) -> None:
        assert self._shared_db is not None
        max_attempts = 8
        for attempt in range(max_attempts):
            try:
                with closing(sqlite3.connect(str(self._shared_db), timeout=10.0)) as conn:
                    conn.execute("PRAGMA busy_timeout=10000;")
                    cur_jm = conn.execute("PRAGMA journal_mode;").fetchone()
                    if not cur_jm or str(cur_jm[0]).lower() != "wal":
                        conn.execute("PRAGMA journal_mode=WAL;")
                    conn.execute("PRAGMA synchronous=NORMAL;")
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS shared_vaults (
                            session_id TEXT PRIMARY KEY,
                            payload_json TEXT NOT NULL,
                            expires_at REAL NOT NULL,
                            version INTEGER NOT NULL DEFAULT 1
                        )
                        """
                    )
                    # Backward-compatible schema migration for existing DBs without version column
                    cols = {row[1] for row in conn.execute("PRAGMA table_info(shared_vaults)").fetchall()}
                    if "version" not in cols:
                        try:
                            conn.execute("ALTER TABLE shared_vaults ADD COLUMN version INTEGER NOT NULL DEFAULT 1")
                        except sqlite3.OperationalError as alter_exc:
                            if "duplicate column" not in str(alter_exc).lower():
                                raise
                    conn.execute(
                        "CREATE INDEX IF NOT EXISTS idx_shared_vaults_expires ON shared_vaults(expires_at)"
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
            p = Path(str(self._shared_db) + suffix)
            if p.exists():
                try:
                    os.chmod(p, 0o600)
                except OSError:
                    pass

    @staticmethod
    def _aad_for_session(session_id: str) -> bytes:
        return f"{_VAULT_AAD_PREFIX}{session_id}".encode("utf-8")

    def _encrypt_payload(self, plaintext_json: str, session_id: str) -> str:
        if self._aesgcm is None:
            return plaintext_json
        nonce = os.urandom(12)
        aad = self._aad_for_session(session_id)
        ciphertext = self._aesgcm.encrypt(nonce, plaintext_json.encode("utf-8"), aad)
        b64 = base64.b64encode(nonce + ciphertext).decode("ascii")
        return f"{VAULT_ENC_V2_PREFIX}{self._active_kid}:{b64}"

    def _decrypt_payload(self, stored: str, session_id: str | None = None) -> str:
        if stored.startswith(VAULT_ENC_V2_PREFIX):
            if not self._keyring:
                raise ValueError("Encrypted enc:v2 vault payload encountered without an active AES-256-GCM keyring")
            if not session_id:
                raise ValueError("session_id is required for enc:v2 AAD-authenticated vault decryption")
            rest = stored[len(VAULT_ENC_V2_PREFIX) :]
            if ":" not in rest:
                raise ValueError("Malformed enc:v2 vault payload (missing key id)")
            kid, b64_part = rest.split(":", 1)
            cipher = self._keyring.get(kid)
            if cipher is None:
                raise ValueError(f"Unknown vault encryption key id: {kid!r}")
            blob = base64.b64decode(b64_part.encode("ascii"))
            if len(blob) < 28:
                raise ValueError("Corrupted encrypted enc:v2 vault payload")
            nonce, ciphertext = blob[:12], blob[12:]
            aad = self._aad_for_session(session_id)
            return cipher.decrypt(nonce, ciphertext, aad).decode("utf-8")

        if stored.startswith(VAULT_ENC_PREFIX):
            if not self._legacy_v1_ciphers:
                raise ValueError("Encrypted enc:v1 vault payload encountered without an active AES-256-GCM key")
            blob = base64.b64decode(stored[len(VAULT_ENC_PREFIX) :].encode("ascii"))
            if len(blob) < 28:
                raise ValueError("Corrupted encrypted enc:v1 vault payload")
            nonce, ciphertext = blob[:12], blob[12:]
            last_err: Exception | None = None
            for cipher in self._legacy_v1_ciphers:
                try:
                    return cipher.decrypt(nonce, ciphertext, None).decode("utf-8")
                except InvalidTag as exc:
                    last_err = exc
            raise last_err if last_err is not None else ValueError("Failed to decrypt enc:v1 vault payload")

        # Fail-Closed: reject unencrypted/tampered plaintext rows unless migration flag is explicitly enabled!
        if _allow_legacy_plaintext_vault():
            return stored
        raise ValueError(
            "Rejected unencrypted vault payload (Fail-Closed). "
            "Set PRISM_ALLOW_LEGACY_PLAINTEXT_VAULT=true only during one-time legacy migration."
        )

    def _serialize_vault(self, v: SessionVault) -> str:
        with v._lock:
            return json.dumps(
                {
                    "session_id": v.session_id,
                    "scale_factor": v.scale_factor,
                    "created_at": v.created_at,
                    "last_used_at": v.last_used_at,
                    "entity_to_alias": v.entity_to_alias,
                    "alias_to_entity": v.alias_to_entity,
                    "active_families": sorted(v.active_families),
                    "numeric_anchors": [asdict(a) for a in v.numeric_anchors],
                    "numeric_profile": v.numeric_profile,
                    "factor_locked": v.factor_locked,
                    "magnitude_tier": v.magnitude_tier,
                    "symbolic_slots": v.symbolic_slots,
                    "user_pct_hints": list(v.user_pct_hints),
                    "restore_token": v.restore_token,
                    "channel": v.channel,
                    "_cust_pool": v._cust_pool,
                    "_proj_pool": v._proj_pool,
                    "_cust_idx": v._cust_idx,
                    "_proj_idx": v._proj_idx,
                    "_pii_idx": v._pii_idx,
                    "_ip_idx": v._ip_idx,
                    "_sym_idx": v._sym_idx,
                },
                ensure_ascii=False,
            )

    def _deserialize_vault(
        self,
        raw: str,
        db_version: int = 0,
        expected_session_id: str | None = None,
    ) -> SessionVault:
        d = json.loads(self._decrypt_payload(raw, session_id=expected_session_id))
        inner_sid = d.get("session_id")
        if expected_session_id is not None and inner_sid != expected_session_id:
            raise ValueError(
                f"Vault session_id integrity mismatch (expected {expected_session_id!r}, got {inner_sid!r})"
            )
        return SessionVault(
            session_id=d["session_id"],
            scale_factor=d["scale_factor"],
            created_at=d["created_at"],
            last_used_at=d["last_used_at"],
            entity_to_alias=d["entity_to_alias"],
            alias_to_entity=d["alias_to_entity"],
            active_families=set(d["active_families"]),
            numeric_anchors=[
                NumericAnchor(**{**a, "orig_use_commas": a.get("orig_use_commas", "," in a.get("orig_text", ""))})
                for a in d["numeric_anchors"]
            ],
            numeric_profile=d.get("numeric_profile", "wide_anonymous"),
            factor_locked=bool(d.get("factor_locked", False)),
            magnitude_tier=str(d.get("magnitude_tier", "")),
            symbolic_slots=dict(d.get("symbolic_slots") or {}),
            user_pct_hints=[float(p) for p in (d.get("user_pct_hints") or [])],
            restore_token=d.get("restore_token") or secrets.token_urlsafe(16),
            channel=d.get("channel") or ("mcp" if str(d["session_id"]).startswith("mcp_") else "proxy"),
            _cust_pool=list(d.get("_cust_pool") or []),
            _proj_pool=list(d.get("_proj_pool") or []),
            _cust_idx=int(d.get("_cust_idx", 0)),
            _proj_idx=int(d.get("_proj_idx", 0)),
            _pii_idx=int(d.get("_pii_idx", 0)),
            _ip_idx=int(d.get("_ip_idx", 0)),
            _sym_idx=int(d.get("_sym_idx", 0)),
            _db_version=db_version,
        )

    def _merge_vault_state(self, base: SessionVault, incoming: SessionVault) -> None:
        """Merge mappings/anchors from another process if scale_factor matches."""
        with base._lock, incoming._lock:
            if abs(base.scale_factor - incoming.scale_factor) > 1e-6:
                return
            for orig, alias in incoming.entity_to_alias.items():
                if orig not in base.entity_to_alias and alias not in base.alias_to_entity:
                    base.entity_to_alias[orig] = alias
                    base.alias_to_entity[alias] = orig
            base.active_families.update(incoming.active_families)
            for slot, real_val in incoming.symbolic_slots.items():
                base.symbolic_slots.setdefault(slot, real_val)
            for p in incoming.user_pct_hints:
                base.record_pct_hint(p)
            if incoming.factor_locked and not base.factor_locked:
                base.factor_locked = True
                base.numeric_profile = incoming.numeric_profile
            if incoming.magnitude_tier and not base.magnitude_tier:
                base.magnitude_tier = incoming.magnitude_tier
            for anc in incoming.numeric_anchors:
                base.record_numeric_anchor(
                    family=anc.family,
                    orig_base=anc.orig_base,
                    scaled_base=anc.scaled_base,
                    orig_decimals=anc.orig_decimals,
                    orig_text=anc.orig_text,
                    orig_display=anc.orig_display,
                    scaled_display=anc.scaled_display,
                    unit=anc.unit,
                )
            base._cust_idx = max(base._cust_idx, incoming._cust_idx)
            base._proj_idx = max(base._proj_idx, incoming._proj_idx)
            base._pii_idx = max(base._pii_idx, incoming._pii_idx)
            base._ip_idx = max(base._ip_idx, incoming._ip_idx)
            base._sym_idx = max(base._sym_idx, incoming._sym_idx)

    def persist(self, vault: SessionVault) -> None:
        if self._shared_db is None:
            return
        max_attempts = 6
        for attempt in range(max_attempts):
            backoff: float | None = None
            with self._lock:
                now = time.time()
                try:
                    with closing(
                        sqlite3.connect(str(self._shared_db), timeout=10.0, isolation_level=None)
                    ) as conn:
                        conn.execute("PRAGMA busy_timeout=10000;")
                        conn.execute("BEGIN IMMEDIATE")
                        try:
                            row = conn.execute(
                                "SELECT payload_json, version FROM shared_vaults WHERE session_id = ? AND expires_at >= ?",
                                (vault.session_id, now),
                            ).fetchone()
                            next_ver = 1
                            if row is not None:
                                db_ver = int(row[1])
                                if db_ver > vault._db_version:
                                    remote = self._deserialize_vault(
                                        row[0],
                                        db_version=db_ver,
                                        expected_session_id=vault.session_id,
                                    )
                                    self._merge_vault_state(vault, remote)
                                next_ver = max(db_ver, vault._db_version) + 1
                            else:
                                next_ver = vault._db_version + 1

                            encrypted_payload = self._encrypt_payload(
                                self._serialize_vault(vault), vault.session_id
                            )
                            conn.execute(
                                "INSERT OR REPLACE INTO shared_vaults (session_id, payload_json, expires_at, version) VALUES (?, ?, ?, ?)",
                                (vault.session_id, encrypted_payload, now + self._ttl, next_ver),
                            )
                            # Throttled expiry pruning (at most once per 60s, indexed by idx_shared_vaults_expires)
                            if (now - self._last_prune_ts) >= self._prune_interval_sec:
                                conn.execute("DELETE FROM shared_vaults WHERE expires_at < ?", (now,))
                                self._last_prune_ts = now
                            conn.execute("COMMIT")
                            vault._db_version = next_ver
                            return
                        except Exception:
                            if conn.in_transaction:
                                conn.execute("ROLLBACK")
                            raise
                except sqlite3.OperationalError as exc:
                    if _is_sqlite_lock_error(exc) and attempt < max_attempts - 1:
                        backoff = min(0.4, 0.03 * (1.6 ** attempt)) + (secrets.randbelow(20) / 1000.0)
                    else:
                        raise
            # Release self._lock BEFORE sleeping on SQLite retry backoff!
            if backoff is not None:
                time.sleep(backoff)

    def _load_shared(self, session_id: str, min_version: int = -1) -> SessionVault | None:
        if self._shared_db is None:
            return None
        max_attempts = 6
        row = None
        for attempt in range(max_attempts):
            now = time.time()
            try:
                with closing(sqlite3.connect(str(self._shared_db), timeout=10.0)) as conn:
                    conn.execute("PRAGMA busy_timeout=10000;")
                    row = conn.execute(
                        "SELECT payload_json, version FROM shared_vaults WHERE session_id = ? AND expires_at >= ?",
                        (session_id, now),
                    ).fetchone()
                break
            except sqlite3.OperationalError as exc:
                if _is_sqlite_lock_error(exc) and attempt < max_attempts - 1:
                    backoff = min(0.4, 0.03 * (1.6 ** attempt)) + (secrets.randbelow(20) / 1000.0)
                    time.sleep(backoff)
                    continue
                raise
        if not row:
            return None
        db_ver = int(row[1])
        if min_version >= 0 and db_ver <= min_version:
            return None
        return self._deserialize_vault(row[0], db_version=db_ver, expected_session_id=session_id)

    def _evict_expired(self) -> None:
        now = time.time()
        expired = [
            sid for sid, v in self._vaults.items() if (now - v.last_used_at) > self._ttl
        ]
        for sid in expired:
            self._vaults.pop(sid, None)
        while len(self._vaults) > self._max_sessions:
            self._vaults.popitem(last=False)

    def get_or_create_with_status(
        self,
        session_id: str,
        force_new_factor: bool = False,
        channel: str = "proxy",
    ) -> tuple[SessionVault, bool]:
        """Return `(vault, is_new)` where `is_new` is True only when a brand-new SessionVault was created.

        Allows routes to issue `restore_token` ONLY once on creation and block cross-tenant token theft.
        """
        if not force_new_factor:
            with self._lock:
                self._evict_expired()
                cached = self._vaults.get(session_id)
                cached_ver = cached._db_version if cached is not None else -1

            # Perform shared SQLite read OUTSIDE self._lock so retry backoffs never block other threads
            if cached is not None:
                newer = self._load_shared(session_id, min_version=cached_ver)
                with self._lock:
                    if newer is not None:
                        self._vaults[session_id] = newer
                        cached = newer
                    if cached.channel != channel:
                        raise ValueError(
                            f"Cross-channel session_id collision blocked ({cached.channel} != {channel})"
                        )
                    cached.touch()
                    self._vaults.move_to_end(session_id)
                    return cached, False

            shared = self._load_shared(session_id)
            if shared is not None:
                with self._lock:
                    if shared.channel != channel:
                        raise ValueError(
                            f"Cross-channel session_id collision blocked ({shared.channel} != {channel})"
                        )
                    shared.touch()
                    self._vaults[session_id] = shared
                    self._vaults.move_to_end(session_id)
                    return shared, False

        with self._lock:
            self._evict_expired()
            if not force_new_factor and session_id in self._vaults:
                existing = self._vaults[session_id]
                if existing.channel != channel:
                    raise ValueError(
                        f"Cross-channel session_id collision blocked ({existing.channel} != {channel})"
                    )
                existing.touch()
                self._vaults.move_to_end(session_id)
                return existing, False
            vault = SessionVault(
                session_id=session_id,
                scale_factor=generate_secure_scale_factor(),
                channel=channel,
            )
            self._vaults[session_id] = vault
        self.persist(vault)
        return vault, True

    def get_or_create(
        self,
        session_id: str,
        force_new_factor: bool = False,
        channel: str = "proxy",
    ) -> SessionVault:
        vault, _ = self.get_or_create_with_status(
            session_id, force_new_factor=force_new_factor, channel=channel
        )
        return vault

    def get(self, session_id: str) -> SessionVault | None:
        with self._lock:
            self._evict_expired()
            v = self._vaults.get(session_id)
            v_ver = v._db_version if v is not None else -1

        if v is not None:
            newer = self._load_shared(session_id, min_version=v_ver)
            with self._lock:
                if newer is not None:
                    self._vaults[session_id] = newer
                    v = newer
                v.touch()
                return v

        loaded = self._load_shared(session_id)
        if loaded is not None:
            with self._lock:
                loaded.touch()
                self._vaults[session_id] = loaded
                return loaded
        return None

    def active_count(self) -> int:
        with self._lock:
            self._evict_expired()
            return len(self._vaults)
