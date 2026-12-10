"""AES-256-GCM keyring management, scrypt key derivation, and SQLite lock helpers."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import sqlite3
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


VAULT_ENC_PREFIX = "enc:v1:"
VAULT_ENC_V2_PREFIX = "enc:v2:"
_VAULT_AAD_PREFIX = "prismguard:vault:v2:"
_VAULT_KDF_SALT = b"prismguard-vault-kdf-v2"
_VAULT_KID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")

_SCRYPT_KEY_CACHE: dict[str, bytes] = {}
_SCRYPT_CACHE_LOCK = threading.Lock()


def _decode_direct_32b_key(s: str) -> bytes | None:
    """Decode an explicit 32-byte key from 64-char hex or 32-byte standard/URL-safe base64."""
    if re.fullmatch(r"[0-9a-fA-F]{64}", s):
        return bytes.fromhex(s)
    try:
        decoded = base64.b64decode(s.encode("ascii"), validate=True)
        if len(decoded) == 32:
            return decoded
    except Exception:
        pass
    if re.fullmatch(r"[A-Za-z0-9_-]{43,44}=*", s):
        try:
            padded = s + ("=" * ((4 - len(s) % 4) % 4))
            decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
            if len(decoded) == 32:
                return decoded
        except Exception:
            pass
    return None


def _derive_vault_key_bytes(raw: str) -> bytes:
    """Derive a 32-byte AES-256 key from 32B hex/base64, or passphrase via cached scrypt (N=16384, r=8, p=1)."""
    s = raw.strip()
    direct = _decode_direct_32b_key(s)
    if direct is not None:
        return direct
    with _SCRYPT_CACHE_LOCK:
        cached = _SCRYPT_KEY_CACHE.get(s)
        if cached is not None:
            return cached
    derived = hashlib.scrypt(
        s.encode("utf-8"),
        salt=_VAULT_KDF_SALT,
        n=2**14,
        r=8,
        p=1,
        dklen=32,
    )
    with _SCRYPT_CACHE_LOCK:
        if len(_SCRYPT_KEY_CACHE) < 128:
            _SCRYPT_KEY_CACHE[s] = derived
    return derived


def _derive_legacy_v1_key_bytes(raw: str) -> bytes:
    """Legacy V3.4 decrypt-only key derivation (SHA-256 fallback for passphrase-based enc:v1: migration)."""
    s = raw.strip()
    direct = _decode_direct_32b_key(s)
    if direct is not None:
        return direct
    return hashlib.sha256(s.encode("utf-8")).digest()


def _load_or_create_vault_key(db_path: Path) -> bytes:
    """Resolve 32-byte AES-256-GCM key from PRISM_VAULT_KEY or race-safe 0o600 sibling .key file."""
    env_key = os.getenv("PRISM_VAULT_KEY", "").strip()
    if env_key:
        return _derive_vault_key_bytes(env_key)

    key_path = db_path.with_suffix(".key")
    key_path.parent.mkdir(parents=True, exist_ok=True)
    new_key = os.urandom(32)
    try:
        # Include O_BINARY on Windows so 0x0A bytes in random 32-byte keys are NEVER CRLF-expanded!
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
        fd = os.open(str(key_path), flags, 0o600)
        try:
            written = 0
            while written < len(new_key):
                written += os.write(fd, new_key[written:])
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass
        return new_key
    except FileExistsError:
        for _ in range(50):
            try:
                raw = key_path.read_bytes()
            except OSError:
                time.sleep(0.01)
                continue
            if len(raw) == 32:
                try:
                    os.chmod(key_path, 0o600)
                except OSError:
                    pass
                return raw
            if len(raw) > 32:
                txt = raw.decode("utf-8", errors="ignore").strip()
                return _derive_vault_key_bytes(txt) if txt else raw[:32]
            time.sleep(0.01)
        raise RuntimeError(f"Vault key file {key_path} exists but could not be read cleanly")


def _load_vault_keyring(db_path: Path) -> tuple[str, dict[str, AESGCM], list[AESGCM]]:
    """Load versioned AES-256-GCM keyring supporting smooth key rotation via PRISM_VAULT_KEYS_JSON."""
    keys_json = os.getenv("PRISM_VAULT_KEYS_JSON", "").strip()
    active_env = os.getenv("PRISM_VAULT_ACTIVE_KEY_ID", "").strip()

    if keys_json:
        parsed = json.loads(keys_json)
        if not isinstance(parsed, dict) or not parsed:
            raise ValueError("PRISM_VAULT_KEYS_JSON must be a non-empty JSON object mapping kid -> key")
        keyring: dict[str, AESGCM] = {}
        legacy_ciphers: list[AESGCM] = []
        seen_raw_keys: set[bytes] = set()
        for kid_raw, secret_raw in parsed.items():
            kid = str(kid_raw).strip()
            if not _VAULT_KID_RE.fullmatch(kid):
                raise ValueError(f"Invalid vault key id {kid!r}; expected [A-Za-z0-9_.-]{{1,32}}")
            sec_s = str(secret_raw).strip()
            if not sec_s:
                raise ValueError(f"Empty key material for vault key id {kid!r}")
            kb = _derive_vault_key_bytes(sec_s)
            keyring[kid] = AESGCM(kb)
            if kb not in seen_raw_keys:
                seen_raw_keys.add(kb)
                legacy_ciphers.append(keyring[kid])
            leg_kb = _derive_legacy_v1_key_bytes(sec_s)
            if leg_kb not in seen_raw_keys:
                seen_raw_keys.add(leg_kb)
                legacy_ciphers.append(AESGCM(leg_kb))
        active_kid = active_env if (active_env and active_env in keyring) else next(iter(keyring.keys()))
        return active_kid, keyring, legacy_ciphers

    env_key = os.getenv("PRISM_VAULT_KEY", "").strip()
    if env_key:
        kid = active_env if (active_env and _VAULT_KID_RE.fullmatch(active_env)) else "k1"
        kb = _derive_vault_key_bytes(env_key)
        cipher = AESGCM(kb)
        legacy_ciphers = [cipher]
        leg_kb = _derive_legacy_v1_key_bytes(env_key)
        if leg_kb != kb:
            legacy_ciphers.append(AESGCM(leg_kb))
        return kid, {kid: cipher}, legacy_ciphers

    file_key = _load_or_create_vault_key(db_path)
    cipher = AESGCM(file_key)
    return "k1", {"k1": cipher}, [cipher]


def _allow_legacy_plaintext_vault() -> bool:
    return os.getenv("PRISM_ALLOW_LEGACY_PLAINTEXT_VAULT", "").strip().lower() in {"1", "true", "yes"}


def _is_sqlite_lock_error(exc: sqlite3.OperationalError) -> bool:
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg

