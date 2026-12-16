"""Race-safe atomic creation and loading of persistent 0o600 secret/salt files across multi-worker startup."""

from __future__ import annotations

import os
import secrets
import time
from pathlib import Path


def load_or_create_secret_file(
    target_path: Path,
    *,
    size_bytes: int = 32,
    hex_encode: bool = False,
    min_valid_bytes: int | None = None,
) -> bytes:
    """Load an existing secret file or atomically create one with first-writer-wins semantics.

    Writes full bytes to a private `0o600` temp file, fsyncs, and installs via hardlink
    (`os.link`, first-writer-wins) with `os.replace` fallback when hardlinks are unsupported.
    Concurrent cold-start workers never observe a 0-byte or partially written file.
    """
    expected_min = min_valid_bytes if min_valid_bytes is not None else size_bytes
    target_path.parent.mkdir(parents=True, exist_ok=True)

    if target_path.is_file():
        raw = target_path.read_bytes()
        cleaned = raw.strip() if hex_encode else raw
        if len(cleaned) >= expected_min:
            return cleaned

    payload = (
        secrets.token_bytes(size_bytes).hex().encode("ascii")
        if hex_encode
        else os.urandom(size_bytes)
    )
    tmp_path = target_path.parent / f".{target_path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(tmp_path), flags, 0o600)
        try:
            written = 0
            while written < len(payload):
                written += os.write(fd, payload[written:])
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass

        if not target_path.exists():
            try:
                os.link(str(tmp_path), str(target_path))
                return payload
            except FileExistsError:
                pass
            except OSError:
                os.replace(str(tmp_path), str(target_path))
                return payload

        # Another worker won the race: wait briefly for visibility and validate length
        for _ in range(30):
            if target_path.is_file():
                raw = target_path.read_bytes()
                cleaned = raw.strip() if hex_encode else raw
                if len(cleaned) >= expected_min:
                    return cleaned
            time.sleep(0.01)

        # Replace corrupted/truncated file only after retries
        os.replace(str(tmp_path), str(target_path))
        return payload
    finally:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
