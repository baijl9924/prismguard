"""AES-256-GCM keyring management, hardened scrypt key derivation, and SQLite lock helpers."""

from __future__ import annotations

import base64
import hashlib
import hmac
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
_SCRYPT_N_V4 = 2**15
_SCRYPT_N_LEGACY = 2**14
_SCRYPT_MAXMEM = 64 * 1024 * 1024  # 64 MB for n=32768, r=8, p=1 (~32 MB required)

_SCRYPT_KEY_CACHE: dict[tuple[str, bytes, int], bytes] = {}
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


def _load_or_create_kdf_salt(db_path: Path | None) -> bytes:
    """Load or atomically create a 16-byte per-deployment KDF salt sibling file (`*.kdf.salt`)."""
    if db_path is None:
        return _VAULT_KDF_SALT
    salt_path = db_path.with_suffix(".kdf.salt")
    try:
        salt_path.parent.mkdir(parents=True, exist_ok=True)
        new_salt = os.urandom(16)
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
        try:
            fd = os.open(str(salt_path), flags, 0o600)
            try:
                written = 0
                while written < len(new_salt):
                    written += os.write(fd, new_salt[written:])
                os.fsync(fd)
            finally:
                os.close(fd)
            try:
                os.chmod(salt_path, 0o600)
            except OSError:
                pass
            return new_salt
        except FileExistsError:
            for _ in range(30):
                try:
                    raw = salt_path.read_bytes()
                except OSError:
                    time.sleep(0.01)
                    continue
                if len(raw) == 16:
                    return raw
                if len(raw) > 0:
                    return hashlib.sha256(raw).digest()[:16]
                time.sleep(0.01)
    except OSError:
        pass
    return _VAULT_KDF_SALT


def _derive_vault_key_bytes(
    raw: str,
    *,
    salt: bytes = _VAULT_KDF_SALT,
    n: int = _SCRYPT_N_V4,
) -> bytes:
    """Derive a 32-byte AES-256 key from 32B hex/base64, or passphrase via cached scrypt."""
    s = raw.strip()
    direct = _decode_direct_32b_key(s)
    if direct is not None:
        return direct
    cache_key = (s, salt, n)
    with _SCRYPT_CACHE_LOCK:
        cached = _SCRYPT_KEY_CACHE.get(cache_key)
        if cached is not None:
            return cached
    derived = hashlib.scrypt(
        s.encode("utf-8"),
        salt=salt,
        n=n,
        r=8,
        p=1,
        maxmem=_SCRYPT_MAXMEM,
        dklen=32,
    )
    with _SCRYPT_CACHE_LOCK:
        if len(_SCRYPT_KEY_CACHE) < 256:
            _SCRYPT_KEY_CACHE[cache_key] = derived
    return derived


def _derive_legacy_v2_key_bytes(raw: str) -> bytes:
    """Legacy V3.5 decrypt-only scrypt (N=16384, static salt) for seamless enc:v2: migration."""
    return _derive_vault_key_bytes(raw, salt=_VAULT_KDF_SALT, n=_SCRYPT_N_LEGACY)


def _derive_legacy_v1_key_bytes(raw: str) -> bytes:
    """Legacy V3.4 decrypt-only key derivation (SHA-256 fallback for passphrase-based enc:v1: migration)."""
    s = raw.strip()
    direct = _decode_direct_32b_key(s)
    if direct is not None:
        return direct
    return hashlib.sha256(s.encode("utf-8")).digest()


def _load_or_create_vault_key(db_path: Path) -> bytes:
    """Resolve 32-byte AES-256-GCM key from PRISM_VAULT_KEY or race-safe 0o600 sibling .key file.

    Fail-Closed on corrupted `>32B` key files: ONLY accepts exact 32 raw bytes or a valid
    UTF-8 encoded 32-byte hex/base64 key!
    """
    env_key = os.getenv("PRISM_VAULT_KEY", "").strip()
    if env_key:
        salt = _load_or_create_kdf_salt(db_path)
        return _derive_vault_key_bytes(env_key, salt=salt)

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
                # Fail-Closed: ONLY accept strict UTF-8 explicit 32B hex/base64 key; reject corrupted blobs!
                try:
                    txt = raw.decode("utf-8").strip()
                except UnicodeDecodeError as exc:
                    raise RuntimeError(
                        f"Corrupted vault key file {key_path}: invalid binary length {len(raw)} bytes (expected 32)"
                    ) from exc
                direct = _decode_direct_32b_key(txt)
                if direct is not None:
                    return direct
                raise RuntimeError(
                    f"Corrupted vault key file {key_path}: {len(raw)} bytes is neither 32 raw bytes nor a valid 32B hex/base64 key"
                )
            time.sleep(0.01)
        raise RuntimeError(f"Vault key file {key_path} exists but could not be read cleanly")


def _load_vault_keyring_extended(
    db_path: Path,
) -> tuple[str, dict[str, AESGCM], dict[str, list[AESGCM]], list[AESGCM], bytes]:
    """Load versioned AES-256-GCM keyring + per-kid legacy v2 fallbacks + v1 fallbacks + master key bytes."""
    keys_json = os.getenv("PRISM_VAULT_KEYS_JSON", "").strip()
    active_env = os.getenv("PRISM_VAULT_ACTIVE_KEY_ID", "").strip()
    deploy_salt: bytes | None = None

    def _get_salt() -> bytes:
        nonlocal deploy_salt
        if deploy_salt is None:
            deploy_salt = _load_or_create_kdf_salt(db_path)
        return deploy_salt

    if keys_json:
        parsed = json.loads(keys_json)
        if not isinstance(parsed, dict) or not parsed:
            raise ValueError("PRISM_VAULT_KEYS_JSON must be a non-empty JSON object mapping kid -> key")
        keyring: dict[str, AESGCM] = {}
        raw_key_by_kid: dict[str, bytes] = {}
        v2_fallbacks: dict[str, list[AESGCM]] = {}
        legacy_ciphers: list[AESGCM] = []
        seen_raw_keys: set[bytes] = set()
        for kid_raw, secret_raw in parsed.items():
            kid = str(kid_raw).strip()
            if not _VAULT_KID_RE.fullmatch(kid):
                raise ValueError(f"Invalid vault key id {kid!r}; expected [A-Za-z0-9_.-]{{1,32}}")
            sec_s = str(secret_raw).strip()
            if not sec_s:
                raise ValueError(f"Empty key material for vault key id {kid!r}")
            direct = _decode_direct_32b_key(sec_s)
            kb = direct if direct is not None else _derive_vault_key_bytes(sec_s, salt=_get_salt(), n=_SCRYPT_N_V4)
            keyring[kid] = AESGCM(kb)
            raw_key_by_kid[kid] = kb
            if kb not in seen_raw_keys:
                seen_raw_keys.add(kb)
                legacy_ciphers.append(keyring[kid])
            if direct is None:
                leg_v2 = _derive_legacy_v2_key_bytes(sec_s)
                if leg_v2 != kb:
                    fb_cipher = AESGCM(leg_v2)
                    v2_fallbacks.setdefault(kid, []).append(fb_cipher)
                    if leg_v2 not in seen_raw_keys:
                        seen_raw_keys.add(leg_v2)
                        legacy_ciphers.append(fb_cipher)
            leg_kb = _derive_legacy_v1_key_bytes(sec_s)
            if leg_kb not in seen_raw_keys:
                seen_raw_keys.add(leg_kb)
                legacy_ciphers.append(AESGCM(leg_kb))
        active_kid = active_env if (active_env and active_env in keyring) else next(iter(keyring.keys()))
        return active_kid, keyring, v2_fallbacks, legacy_ciphers, raw_key_by_kid[active_kid]

    env_key = os.getenv("PRISM_VAULT_KEY", "").strip()
    if env_key:
        kid = active_env if (active_env and _VAULT_KID_RE.fullmatch(active_env)) else "k1"
        direct = _decode_direct_32b_key(env_key)
        kb = direct if direct is not None else _derive_vault_key_bytes(env_key, salt=_get_salt(), n=_SCRYPT_N_V4)
        cipher = AESGCM(kb)
        v2_fallbacks = {}
        legacy_ciphers = [cipher]
        if direct is None:
            leg_v2 = _derive_legacy_v2_key_bytes(env_key)
            if leg_v2 != kb:
                fb_cipher = AESGCM(leg_v2)
                v2_fallbacks[kid] = [fb_cipher]
                legacy_ciphers.append(fb_cipher)
        leg_kb = _derive_legacy_v1_key_bytes(env_key)
        if leg_kb != kb:
            legacy_ciphers.append(AESGCM(leg_kb))
        return kid, {kid: cipher}, v2_fallbacks, legacy_ciphers, kb

    file_key = _load_or_create_vault_key(db_path)
    cipher = AESGCM(file_key)
    return "k1", {"k1": cipher}, {}, [cipher], file_key


def _load_vault_keyring(db_path: Path) -> tuple[str, dict[str, AESGCM], list[AESGCM]]:
    """Backward-compatible wrapper returning `(active_kid, keyring, legacy_v1_ciphers)`."""
    active_kid, keyring, _v2_fb, legacy_ciphers, _master = _load_vault_keyring_extended(db_path)
    return active_kid, keyring, legacy_ciphers


def derive_vault_subkey(master_key: bytes, purpose: str) -> bytes:
    """Derive a domain-separated 32-byte subkey (e.g. for FPE or RootGuard HMAC)."""
    return hmac.new(master_key, f"prismguard:subkey:v4:{purpose}".encode("utf-8"), hashlib.sha256).digest()


def _allow_legacy_plaintext_vault() -> bool:
    return os.getenv("PRISM_ALLOW_LEGACY_PLAINTEXT_VAULT", "").strip().lower() in {"1", "true", "yes"}


def _is_sqlite_lock_error(exc: sqlite3.OperationalError) -> bool:
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg
