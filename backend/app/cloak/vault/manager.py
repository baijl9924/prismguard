"""Session-isolated VaultManager with atomic multi-worker WAL, RootGuard budget, and AES-256-GCM."""

from __future__ import annotations

import asyncio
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
from typing import Any, Awaitable, Callable, TypeVar

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.cloak.privacy_budget import PrivacyBudgetAccountant
from app.cloak.vault.crypto import (
    VAULT_ENC_PREFIX,
    VAULT_ENC_V2_PREFIX,
    _VAULT_AAD_PREFIX,
    _allow_legacy_plaintext_vault,
    _is_sqlite_lock_error,
    _load_vault_keyring_extended,
    derive_vault_subkey,
)
from app.cloak.vault.scales import (
    generate_secure_scale_factor,
)
from app.cloak.vault.session import NumericAnchor, SessionVault, _infer_category_from_alias


class VaultConflict(RuntimeError):
    """A rendering based on a stale scaling domain must never be released."""


_T = TypeVar("_T")
MAX_RENDER_ATTEMPTS = 3


class VaultManager:
    """Session-isolated Vault manager supporting both in-memory TTL/LRU mode and
    AES-256-GCM (AAD + keyring rotation) encrypted SQLite WAL shared-state mode,
    with atomic multi-worker creation, SQLite LRU/TTL eviction, and RootGuard
    cross-session zero-plaintext HMAC privacy budget accounting.
    """

    def __init__(
        self,
        ttl_seconds: int = 1800,
        max_sessions: int = 2048,
        shared_db_path: Path | None = None,
        *,
        db_path: Path | None = None,
        budget_limit: int | None = None,
        enable_privacy_budget: bool | None = None,
    ) -> None:
        resolved_db = shared_db_path if shared_db_path is not None else db_path
        self._ttl = ttl_seconds
        self._max_sessions = max(1, int(max_sessions))
        self._lock = threading.RLock()
        self._vaults: OrderedDict[str, SessionVault] = OrderedDict()
        self._shared_db = resolved_db
        self._active_kid: str = "k1"
        self._keyring: dict[str, AESGCM] = {}
        self._v2_fallbacks: dict[str, list[AESGCM]] = {}
        self._legacy_v1_ciphers: list[AESGCM] = []
        self._aesgcm: AESGCM | None = None
        self._last_prune_ts: float = 0.0
        self._prune_interval_sec: float = 60.0
        self._budget_limit_override: int | None = budget_limit
        self._privacy_budget_active: bool = (
            bool(enable_privacy_budget)
            if enable_privacy_budget is not None
            else (resolved_db is not None or budget_limit is not None)
        )

        if self._shared_db is not None:
            self._shared_db.parent.mkdir(parents=True, exist_ok=True)
            (
                self._active_kid,
                self._keyring,
                self._v2_fallbacks,
                self._legacy_v1_ciphers,
                master_key,
            ) = _load_vault_keyring_extended(self._shared_db)
            self._aesgcm = self._keyring[self._active_kid]
            self._fpe_master_key: bytes = derive_vault_subkey(master_key, "fpe")
            self._budget_hmac_key: bytes = derive_vault_subkey(master_key, "rootguard")
            self._init_shared_db()
        else:
            try:
                from app.config import settings

                base_secret = settings.session_hmac_secret
            except Exception:
                base_secret = secrets.token_bytes(32)
            self._fpe_master_key = derive_vault_subkey(base_secret, "fpe")
            self._budget_hmac_key = derive_vault_subkey(base_secret, "rootguard")

        default_bl = budget_limit if budget_limit is not None else 3
        self._budget_accountant = PrivacyBudgetAccountant(
            db_path=self._shared_db,
            secret_key=self._budget_hmac_key,
            default_budget_limit=default_bl,
        )

    def _attach_runtime_refs(self, vault: SessionVault) -> SessionVault:
        if self._shared_db is not None:
            vault._factor_claim = self._claim_shared_factor
        vault.configure_runtime(
            fpe_master_key=self._fpe_master_key,
            budget_accountant=self._budget_accountant,
            privacy_budget_active=self._privacy_budget_active,
        )
        return vault

    def _check_identity(self, local: SessionVault, remote: SessionVault) -> None:
        if (
            local.channel != remote.channel
            or local.restore_token != remote.restore_token
            or local._fpe_master_key != self._fpe_master_key
        ):
            raise VaultConflict("Vault identity changed")

    def _claim_shared_factor(self, local: SessionVault, proposed: float, profile: str) -> tuple[float, str]:
        # Called with the local vault lock held. Never acquire the manager lock here.
        # Persist just the claim, not this request's uncommitted aliases/anchors.
        for attempt in range(6):
            try:
                with closing(sqlite3.connect(str(self._shared_db), isolation_level=None, timeout=10.0)) as conn:
                    conn.execute("PRAGMA busy_timeout=10000;")
                    conn.execute("PRAGMA synchronous=NORMAL;")
                    conn.execute("BEGIN IMMEDIATE")
                    try:
                        row = conn.execute(
                            "SELECT payload_json, version FROM shared_vaults WHERE session_id=? AND expires_at>=?",
                            (local.session_id, time.time()),
                        ).fetchone()
                        if not row:
                            raise VaultConflict("Expired vault")
                        remote = self._deserialize_vault(
                            row[0], db_version=row[1], expected_session_id=local.session_id
                        )
                        self._check_identity(local, remote)
                        if not remote.factor_locked:
                            remote.scale_factor = proposed
                            remote.factor_locked = True
                            remote.numeric_profile = profile
                            payload = self._encrypt_payload(self._serialize_vault(remote), local.session_id)
                            conn.execute(
                                "UPDATE shared_vaults SET payload_json=?,version=version+1 WHERE session_id=?",
                                (payload, local.session_id),
                            )
                        if remote.numeric_profile == "tier_symbolic":
                            raise VaultConflict("Scaling profile changed")
                        conn.execute("COMMIT")
                        return remote.scale_factor, remote.numeric_profile
                    except Exception:
                        if conn.in_transaction:
                            conn.execute("ROLLBACK")
                        raise
            except sqlite3.OperationalError as exc:
                if _is_sqlite_lock_error(exc) and attempt < 5:
                    backoff = min(0.4, 0.03 * (1.6**attempt)) + (secrets.randbelow(20) / 1000.0)
                    time.sleep(backoff)
                    continue
                raise
        raise VaultConflict("Vault factor claim timed out")

    def reload_committed(self, previous: SessionVault) -> SessionVault:
        """Discard a failed render. A recycled session requires fresh authorization."""
        with self._lock:
            saved = self._load_shared(previous.session_id)
            if saved is None or saved.channel != previous.channel or saved.restore_token != previous.restore_token:
                self._vaults.pop(previous.session_id, None)
                raise VaultConflict("Session expired or was replaced")
            self._vaults[previous.session_id] = saved
            return saved

    async def render_with_retry(
        self, vault: SessionVault, render: Callable[[SessionVault], Awaitable[_T]],
    ) -> tuple[SessionVault, _T]:
        """Repeat only pre-egress transformation, never upstream I/O or token issuance."""
        for attempt in range(MAX_RENDER_ATTEMPTS):
            try:
                return vault, await render(vault)
            except VaultConflict:
                vault = await asyncio.to_thread(self.reload_committed, vault)
                if attempt + 1 == MAX_RENDER_ATTEMPTS:
                    raise
        raise AssertionError("No render attempt")

    def get_privacy_budget_status(self) -> dict[str, Any]:
        """Return live zero-plaintext RootGuard privacy budget telemetry for `/api/privacy-budget/status`."""
        eff_limit = self._budget_limit_override
        if eff_limit is None:
            try:
                from app.config import settings

                eff_limit = int(getattr(settings.policy, "cross_session_budget_limit", 3))
            except Exception:
                eff_limit = 3
        return self._budget_accountant.get_status(budget_limit=eff_limit)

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
            try:
                return cipher.decrypt(nonce, ciphertext, aad).decode("utf-8")
            except InvalidTag as exc:
                for fb_cipher in self._v2_fallbacks.get(kid, ()):
                    try:
                        return fb_cipher.decrypt(nonce, ciphertext, aad).decode("utf-8")
                    except InvalidTag:
                        continue
                raise exc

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
                    "entity_categories": dict(v.entity_categories),
                    "fpe_aliases": sorted(v.fpe_aliases),
                    "fpe_token_categories": dict(v.fpe_token_categories),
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
        anchors: list[NumericAnchor] = []
        for a in d.get("numeric_anchors") or []:
            anchors.append(
                NumericAnchor(
                    family=a["family"],
                    orig_base=a["orig_base"],
                    scaled_base=a["scaled_base"],
                    orig_decimals=a["orig_decimals"],
                    orig_text=a["orig_text"],
                    orig_display=a.get("orig_display", 0.0),
                    scaled_display=a.get("scaled_display", 0.0),
                    unit=a.get("unit", ""),
                    orig_use_commas=a.get("orig_use_commas", "," in a.get("orig_text", "")),
                    from_external_cue=bool(a.get("from_external_cue", False)),
                    unit_inherited=bool(a.get("unit_inherited", False)),
                    scaled_text=a.get("scaled_text", ""),
                )
            )
        v = SessionVault(
            session_id=d["session_id"],
            scale_factor=d["scale_factor"],
            created_at=d["created_at"],
            last_used_at=d["last_used_at"],
            entity_to_alias=d["entity_to_alias"],
            alias_to_entity=d["alias_to_entity"],
            entity_categories=dict(d.get("entity_categories") or {}),
            fpe_aliases=set(d.get("fpe_aliases") or []),
            fpe_token_categories=dict(d.get("fpe_token_categories") or {}),
            active_families=set(d["active_families"]),
            numeric_anchors=anchors,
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
            _dirty=False,
        )
        return self._attach_runtime_refs(v)

    @staticmethod
    def _merge_entity_tables_committed_wins(
        base: SessionVault,
        incoming: SessionVault,
    ) -> dict[str, str]:
        """Reconcile entity/alias bijections so `incoming` (already committed in SQLite) ALWAYS wins.

        Any colliding local entity in `base` is re-allocated to a guaranteed unique non-colliding alias
        and recorded in `remaps` (`old_local_alias -> final_committed_alias`) so callers can rewrite
        outgoing text BEFORE sending anything upstream. Zero committed mappings are ever lost!
        """
        remaps: dict[str, str] = {}
        local_pairs = list(base.entity_to_alias.items())
        local_cats = dict(base.entity_categories)
        local_fpe_aliases = set(base.fpe_aliases)
        local_fpe_cats = dict(base.fpe_token_categories)

        # Start from authoritative committed `incoming` bijections
        base.entity_to_alias = dict(incoming.entity_to_alias)
        base.alias_to_entity = dict(incoming.alias_to_entity)
        base.entity_categories = dict(incoming.entity_categories)
        base.fpe_aliases = set(incoming.fpe_aliases)
        base.fpe_token_categories = dict(incoming.fpe_token_categories)

        for orig, local_alias in local_pairs:
            if orig in base.entity_to_alias:
                winner_alias = base.entity_to_alias[orig]
                if winner_alias != local_alias:
                    remaps[local_alias] = winner_alias
                continue
            if local_alias not in base.alias_to_entity:
                base.entity_to_alias[orig] = local_alias
                base.alias_to_entity[local_alias] = orig
                if orig in local_cats:
                    base.entity_categories[orig] = local_cats[orig]
                if local_alias in local_fpe_aliases:
                    base.fpe_aliases.add(local_alias)
                if local_alias in local_fpe_cats:
                    base.fpe_token_categories[local_alias] = local_fpe_cats[local_alias]
                continue
            # Collision: `local_alias` is already owned by a different entity in committed `incoming`!
            cat = local_cats.get(orig) or local_fpe_cats.get(local_alias) or _infer_category_from_alias(local_alias)
            if local_alias in local_fpe_aliases and local_alias in local_fpe_cats:
                new_alias, _ = base.get_or_create_fpe_alias(orig, local_fpe_cats[local_alias])
            else:
                new_alias = base.get_or_create_alias(orig, cat)
            remaps[local_alias] = new_alias

        # Reconcile symbolic slots with the same committed-wins invariant
        local_slots = list(base.symbolic_slots.items())
        base.symbolic_slots = dict(incoming.symbolic_slots)
        for slot, real_val in local_slots:
            if slot not in base.symbolic_slots:
                base.symbolic_slots[slot] = real_val
            elif base.symbolic_slots[slot] != real_val:
                new_slot = base.allocate_symbolic_slot(real_val, prefix="FIN")
                if new_slot != slot:
                    remaps[slot] = new_slot

        return remaps

    def _merge_vault_state(
        self,
        base: SessionVault,
        incoming: SessionVault,
    ) -> dict[str, str]:
        """Merge mappings/anchors from committed `incoming` into `base`, returning any alias remaps.

        Committed `incoming` ALWAYS retains ownership of its aliases so concurrent workers NEVER
        drop or overwrite each other's mappings.
        """
        with base._lock, incoming._lock:
            base._cust_idx = max(base._cust_idx, incoming._cust_idx)
            base._proj_idx = max(base._proj_idx, incoming._proj_idx)
            base._pii_idx = max(base._pii_idx, incoming._pii_idx)
            base._ip_idx = max(base._ip_idx, incoming._ip_idx)
            base._sym_idx = max(base._sym_idx, incoming._sym_idx)

            self._check_identity(base, incoming)
            if base.scale_factor != incoming.scale_factor:
                raise VaultConflict("Concurrent scaling domain change")
            if incoming.numeric_profile == "tier_symbolic" and base.numeric_profile != "tier_symbolic":
                raise VaultConflict("Session requires symbolic rerender")

            surfaces = {(a.family, a.scaled_text): a.orig_text for a in incoming.numeric_anchors if a.scaled_text}
            if any(surfaces.get((a.family, a.scaled_text), a.orig_text) != a.orig_text for a in base.numeric_anchors):
                raise VaultConflict("Ambiguous numeric surface requires rerender")
            remaps = self._merge_entity_tables_committed_wins(base, incoming)
            base.active_families.update(incoming.active_families)
            for p in incoming.user_pct_hints:
                base.record_pct_hint(p)
            # Monotonic security profile merge: tier_symbolic NEVER downgrades
            if incoming.numeric_profile == "tier_symbolic":
                base.numeric_profile = "tier_symbolic"
                base.factor_locked = True
            elif incoming.factor_locked and not base.factor_locked:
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
                    from_external_cue=anc.from_external_cue,
                    unit_inherited=anc.unit_inherited,
                    scaled_text=anc.scaled_text,
                )
            return remaps

    def _enforce_sqlite_cap_locked(self, conn: sqlite3.Connection, now: float) -> None:
        """Prune expired vaults (throttled) and strictly cap SQLite rows at `self._max_sessions` (anti-DoS)."""
        if (now - self._last_prune_ts) >= self._prune_interval_sec:
            conn.execute("DELETE FROM shared_vaults WHERE expires_at < ?", (now,))
            self._last_prune_ts = now
        row_cnt_r = conn.execute("SELECT COUNT(*) FROM shared_vaults").fetchone()
        row_cnt = int(row_cnt_r[0]) if row_cnt_r else 0
        if row_cnt > self._max_sessions:
            # First drop any expired rows, then evict earliest-expiring (LRU) rows
            conn.execute("DELETE FROM shared_vaults WHERE expires_at < ?", (now,))
            row_cnt_r2 = conn.execute("SELECT COUNT(*) FROM shared_vaults").fetchone()
            row_cnt2 = int(row_cnt_r2[0]) if row_cnt_r2 else 0
            overflow = row_cnt2 - self._max_sessions
            if overflow > 0:
                conn.execute(
                    """
                    DELETE FROM shared_vaults
                    WHERE session_id IN (
                        SELECT session_id FROM shared_vaults
                        ORDER BY expires_at ASC
                        LIMIT ?
                    )
                    """,
                    (overflow,),
                )

    def persist(self, vault: SessionVault) -> dict[str, str]:
        """Atomically persist vault state inside `BEGIN IMMEDIATE`, returning any reconciled alias remaps."""
        if self._shared_db is None:
            vault._dirty = False
            return {}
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
                        conn.execute("PRAGMA synchronous=NORMAL;")
                        conn.execute("BEGIN IMMEDIATE")
                        try:
                            remaps: dict[str, str] = {}
                            row = conn.execute(
                                "SELECT payload_json, version FROM shared_vaults WHERE session_id = ? AND expires_at >= ?",
                                (vault.session_id, now),
                            ).fetchone()
                            if row is not None:
                                db_ver = int(row[1])
                                remote = self._deserialize_vault(
                                    row[0], db_version=db_ver, expected_session_id=vault.session_id
                                )
                                if (
                                    not vault._db_version and vault._fpe_master_key is None
                                    and not vault._dirty and not vault.factor_locked
                                    and not vault.entity_to_alias and not vault.numeric_anchors
                                    and not vault.symbolic_slots and vault.channel == remote.channel
                                ):
                                    # An unbound empty candidate can adopt a simultaneous creator.
                                    # A rendered or keyed candidate always has to retry.
                                    vault.scale_factor = remote.scale_factor
                                    vault.restore_token = remote.restore_token
                                    vault.created_at = remote.created_at
                                    self._attach_runtime_refs(vault)
                                self._check_identity(vault, remote)
                                if db_ver < vault._db_version:
                                    raise VaultConflict("Vault generation moved backwards")
                                if remote.factor_locked and remote.scale_factor != vault.scale_factor:
                                    raise VaultConflict("Committed scaling factor differs")
                                if db_ver > vault._db_version or remote.factor_locked:
                                    remaps = self._merge_vault_state(vault, remote)
                                next_ver = db_ver + 1
                            else:
                                if vault._db_version:
                                    raise VaultConflict("Expired vault")
                                next_ver = 1

                            encrypted_payload = self._encrypt_payload(
                                self._serialize_vault(vault), vault.session_id
                            )
                            conn.execute(
                                "INSERT OR REPLACE INTO shared_vaults (session_id, payload_json, expires_at, version) VALUES (?, ?, ?, ?)",
                                (vault.session_id, encrypted_payload, now + self._ttl, next_ver),
                            )
                            self._enforce_sqlite_cap_locked(conn, now)
                            conn.execute("COMMIT")
                            vault._db_version = next_ver
                            vault._dirty = False
                            self._vaults[vault.session_id] = vault
                            return remaps
                        except Exception:
                            if conn.in_transaction:
                                conn.execute("ROLLBACK")
                            raise
                except sqlite3.OperationalError as exc:
                    if _is_sqlite_lock_error(exc) and attempt < max_attempts - 1:
                        backoff = min(0.4, 0.03 * (1.6 ** attempt)) + (secrets.randbelow(20) / 1000.0)
                    else:
                        raise
            if backoff is not None:
                time.sleep(backoff)
        return {}

    def _create_shared_atomic(
        self,
        vault: SessionVault,
        *,
        channel: str,
        force_new_factor: bool,
    ) -> tuple[SessionVault, bool]:
        """Atomically insert a newly created vault inside BEGIN IMMEDIATE (first-winner wins!)."""
        assert self._shared_db is not None
        for attempt in range(6):
            backoff: float | None = None
            with self._lock:
                now = time.time()
                try:
                    with closing(
                        sqlite3.connect(str(self._shared_db), timeout=10.0, isolation_level=None)
                    ) as conn:
                        conn.execute("PRAGMA busy_timeout=10000;")
                        conn.execute("PRAGMA synchronous=NORMAL;")
                        conn.execute("BEGIN IMMEDIATE")
                        try:
                            row = conn.execute(
                                "SELECT payload_json, version FROM shared_vaults WHERE session_id = ? AND expires_at >= ?",
                                (vault.session_id, now),
                            ).fetchone()
                            if row is not None and not force_new_factor:
                                db_ver = int(row[1])
                                remote = self._deserialize_vault(
                                    row[0],
                                    db_version=db_ver,
                                    expected_session_id=vault.session_id,
                                )
                                if remote.channel != channel:
                                    conn.execute("ROLLBACK")
                                    raise ValueError(
                                        f"Cross-channel session_id collision blocked ({remote.channel} != {channel})"
                                    )
                                conn.execute(
                                    "UPDATE shared_vaults SET expires_at = ? WHERE session_id = ?",
                                    (now + self._ttl, vault.session_id),
                                )
                                conn.execute("COMMIT")
                                remote.touch()
                                self._vaults[vault.session_id] = remote
                                self._vaults.move_to_end(vault.session_id)
                                return remote, False

                            next_ver = (int(row[1]) + 1) if row is not None else 1
                            encrypted_payload = self._encrypt_payload(
                                self._serialize_vault(vault), vault.session_id
                            )
                            conn.execute(
                                "INSERT OR REPLACE INTO shared_vaults (session_id, payload_json, expires_at, version) VALUES (?, ?, ?, ?)",
                                (vault.session_id, encrypted_payload, now + self._ttl, next_ver),
                            )
                            self._enforce_sqlite_cap_locked(conn, now)
                            conn.execute("COMMIT")
                            vault._db_version = next_ver
                            vault._dirty = False
                            self._vaults[vault.session_id] = vault
                            self._vaults.move_to_end(vault.session_id)
                            return vault, True
                        except Exception:
                            if conn.in_transaction:
                                conn.execute("ROLLBACK")
                            raise
                except sqlite3.OperationalError as exc:
                    if _is_sqlite_lock_error(exc) and attempt < 5:
                        backoff = min(0.4, 0.03 * (1.6 ** attempt)) + (secrets.randbelow(20) / 1000.0)
                    else:
                        raise
            if backoff is not None:
                time.sleep(backoff)
        return vault, True

    def _refresh_shared_expiry(self, session_id: str) -> None:
        if self._shared_db is None:
            return
        now = time.time()
        try:
            with closing(sqlite3.connect(str(self._shared_db), timeout=5.0)) as conn:
                conn.execute("PRAGMA busy_timeout=5000;")
                conn.execute("PRAGMA synchronous=NORMAL;")
                conn.execute(
                    "UPDATE shared_vaults SET expires_at = ? WHERE session_id = ? AND expires_at >= ?",
                    (now + self._ttl, session_id, now),
                )
                conn.commit()
        except sqlite3.OperationalError:
            pass

    def _load_shared(
        self,
        session_id: str,
        min_version: int = -1,
        *,
        refresh_ttl: bool = False,
    ) -> SessionVault | None:
        if self._shared_db is None:
            return None
        max_attempts = 6
        row = None
        for attempt in range(max_attempts):
            now = time.time()
            try:
                with closing(sqlite3.connect(str(self._shared_db), timeout=10.0)) as conn:
                    conn.execute("PRAGMA busy_timeout=10000;")
                    conn.execute("PRAGMA synchronous=NORMAL;")
                    row = conn.execute(
                        "SELECT payload_json, version, expires_at FROM shared_vaults WHERE session_id = ? AND expires_at >= ?",
                        (session_id, now),
                    ).fetchone()
                    if row is not None and refresh_ttl:
                        cur_exp = float(row[2])
                        # Slide TTL forward in SQLite WAL when accessed
                        if cur_exp < (now + self._ttl - 1.0):
                            try:
                                conn.execute(
                                    "UPDATE shared_vaults SET expires_at = ? WHERE session_id = ?",
                                    (now + self._ttl, session_id),
                                )
                                conn.commit()
                            except sqlite3.OperationalError:
                                pass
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

    def _reconcile_cached_with_newer(self, cached: SessionVault, newer: SessionVault) -> SessionVault:
        """Reconcile a newly fetched DB version with an in-memory cached vault WITHOUT discarding dirty local edits."""
        if cached._dirty:
            # A read can return a merged view but must not consume a remap or advance
            # the original writer's base version before its output is reconciled.
            payload = self._encrypt_payload(self._serialize_vault(cached), cached.session_id)
            view = self._deserialize_vault(payload, db_version=cached._db_version, expected_session_id=cached.session_id)
            try:
                self._merge_vault_state(view, newer)
            except VaultConflict:
                return newer
            view._dirty = True
            return view
        self._vaults[cached.session_id] = newer
        return newer

    def get_or_create_with_status(
        self,
        session_id: str,
        force_new_factor: bool = False,
        channel: str = "proxy",
    ) -> tuple[SessionVault, bool]:
        """Return `(vault, is_new)` where `is_new` is True only when a brand-new SessionVault was created.

        Uses atomic SQLite `BEGIN IMMEDIATE` creation so concurrent workers NEVER overwrite each other's
        committed `scale_factor` or `restore_token`.
        """
        if not force_new_factor:
            with self._lock:
                self._evict_expired()
                cached = self._vaults.get(session_id)
                cached_ver = cached._db_version if cached is not None else -1

            if cached is not None:
                newer = self._load_shared(session_id, min_version=cached_ver, refresh_ttl=True)
                with self._lock:
                    if newer is not None:
                        cached = self._reconcile_cached_with_newer(cached, newer)
                    if cached.channel != channel:
                        raise ValueError(
                            f"Cross-channel session_id collision blocked ({cached.channel} != {channel})"
                        )
                    cached.touch()
                    self._vaults.move_to_end(session_id)
                    return cached, False

            shared = self._load_shared(session_id, refresh_ttl=True)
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
            vault = self._attach_runtime_refs(
                SessionVault(
                    session_id=session_id,
                    scale_factor=generate_secure_scale_factor(),
                    channel=channel,
                )
            )
            if self._shared_db is None:
                self._vaults[session_id] = vault
                self._vaults.move_to_end(session_id)
                return vault, True

        return self._create_shared_atomic(vault, channel=channel, force_new_factor=force_new_factor)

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
            newer = self._load_shared(session_id, min_version=v_ver, refresh_ttl=True)
            with self._lock:
                if newer is not None:
                    v = self._reconcile_cached_with_newer(v, newer)
                v.touch()
                self._vaults.move_to_end(session_id)
                return v

        loaded = self._load_shared(session_id, refresh_ttl=True)
        if loaded is not None:
            with self._lock:
                loaded.touch()
                self._vaults[session_id] = loaded
                self._vaults.move_to_end(session_id)
                return loaded
        return None

    def active_count(self) -> int:
        with self._lock:
            self._evict_expired()
            return len(self._vaults)
