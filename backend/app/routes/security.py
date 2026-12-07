"""Security guards for PrismGuard Gateway.

Provides:
- DNS rebinding Host validation & CSRF Origin guard for Admin and MCP Streamable HTTP routes
- Fail-closed admin authentication for non-loopback clients when PRISM_ADMIN_TOKEN is unset
- Unauthenticated `x-prismguard-upstream: live` override rejection when policy.upstream_mode == 'mock'
- Bounded streaming UploadFile reader (64KB chunks, immediate HTTP 413 on overflow)
- Lightweight optional in-memory token-bucket rate limiter (PRISM_RATE_LIMIT_RPM)
"""

from __future__ import annotations

import hmac
import ipaddress
import math
import threading
import time
from urllib.parse import urlparse

from fastapi import HTTPException, Request, UploadFile

from app.config import RuntimePolicy, settings

_LOCAL_HOSTNAMES = {"localhost", "127.0.0.1", "::1", "testserver"}
_LOOPBACK_CLIENTS = {"127.0.0.1", "::1", "testclient", "localhost"}

UPLOAD_CHUNK_SIZE = 64 * 1024  # 64 KiB
MAX_FILE_CLOAK_BYTES = 8 * 1024 * 1024  # 8 MiB
MAX_KB_UPLOAD_BYTES = 4 * 1024 * 1024  # 4 MiB


def _is_ip_literal(host: str | None) -> bool:
    if not host:
        return False
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _is_loopback_addr(addr: str | None) -> bool:
    s = (addr or "").strip().strip("[]").lower()
    if not s:
        return False
    if s in _LOOPBACK_CLIENTS:
        return True
    try:
        ip = ipaddress.ip_address(s)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return ip.ipv4_mapped.is_loopback
        return ip.is_loopback
    except ValueError:
        return False


def is_loopback_client(request: Request) -> bool:
    """Return True ONLY when both the direct peer and any forwarded proxy hops are strictly loopback."""
    peer = request.client.host if request.client else ""
    if not _is_loopback_addr(peer):
        return False
    xff = request.headers.get("x-forwarded-for", "").strip()
    if xff:
        for part in xff.split(","):
            hop = part.strip()
            if hop and not _is_loopback_addr(hop):
                return False
    x_real_ip = request.headers.get("x-real-ip", "").strip()
    if x_real_ip and not _is_loopback_addr(x_real_ip):
        return False
    return True


def _allowed_origin_hostnames() -> set[str]:
    hosts: set[str] = set(_LOCAL_HOSTNAMES)
    if settings.host and settings.host not in {"0.0.0.0", "::"}:
        hosts.add(settings.host.lower())
    for orig in settings.allowed_origins:
        p = urlparse(orig)
        if p.hostname:
            hosts.add(p.hostname.lower())
    return hosts


def _is_trusted_host(request_host: str) -> bool:
    if not request_host:
        return True
    parsed = urlparse(f"http://{request_host}")
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        return False
    # IP literals cannot be DNS-rebound; explicit allowlist & localhost are always trusted.
    if hostname in _allowed_origin_hostnames() or _is_ip_literal(hostname):
        return True
    return False


def _is_trusted_origin(origin: str, request_host: str) -> bool:
    parsed = urlparse(origin)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return False
    origin_norm = f"{parsed.scheme}://{parsed.netloc}".rstrip("/")
    if origin_norm in settings.allowed_origins:
        return True
    origin_host = (parsed.hostname or "").lower()
    if origin_host in {"localhost", "127.0.0.1", "::1"}:
        return True
    # Direct IP-literal deployment is immune to DNS rebinding
    if _is_ip_literal(origin_host) and parsed.netloc.lower() == request_host.lower():
        return True
    return False


def verify_admin_request(request: Request) -> None:
    """Reject DNS-rebound Hosts, cross-site CSRF, and unauthenticated non-loopback admin requests."""
    host = request.headers.get("host", "")
    if host and not _is_trusted_host(host):
        raise HTTPException(status_code=403, detail="Untrusted Host header denied (DNS rebinding protection)")
    origin = request.headers.get("origin")
    if origin and not _is_trusted_origin(origin, host):
        raise HTTPException(status_code=403, detail="Cross-origin management request denied by PrismGuard CSRF guard")

    if settings.admin_token:
        supplied = request.headers.get("x-prismguard-admin-token", "")
        if not hmac.compare_digest(supplied, settings.admin_token):
            raise HTTPException(status_code=401, detail="Missing or invalid X-PrismGuard-Admin-Token")
    elif not is_loopback_client(request) and not settings.allow_insecure_public_admin:
        raise HTTPException(
            status_code=401,
            detail=(
                "Admin API requires PRISM_ADMIN_TOKEN for non-loopback clients "
                "(or set PRISM_ALLOW_INSECURE_PUBLIC_ADMIN=true to opt out)."
            ),
        )


def verify_mcp_request(request: Request) -> None:
    """Enforce MCP 2025-03-26 Streamable HTTP security requirement: validate Origin & Host headers."""
    host = request.headers.get("host", "")
    if host and not _is_trusted_host(host):
        raise HTTPException(status_code=403, detail="MCP request denied: untrusted Host header (DNS rebinding guard)")
    origin = request.headers.get("origin")
    if origin and not _is_trusted_origin(origin, host):
        raise HTTPException(status_code=403, detail="MCP request denied: untrusted Origin header (MCP 2025-03-26)")
    if request.method == "POST":
        ctype = request.headers.get("content-type", "").lower()
        if ctype and not ctype.startswith("application/json"):
            raise HTTPException(
                status_code=415,
                detail="MCP POST requires Content-Type: application/json",
            )


def resolve_upstream_override(
    request: Request,
    requested_override: str | None,
    policy: RuntimePolicy,
) -> str | None:
    """Validate optional per-request upstream override (`live` / `mock`).

    When `policy.upstream_mode == 'mock'`, reject `x-prismguard-upstream: live` from
    non-loopback or unauthenticated clients unless `X-PrismGuard-Admin-Token` matches.
    """
    if requested_override not in {"live", "mock"}:
        return None
    if requested_override == "live" and policy.upstream_mode == "mock":
        if settings.admin_token:
            supplied = request.headers.get("x-prismguard-admin-token", "")
            if not hmac.compare_digest(supplied, settings.admin_token):
                raise HTTPException(
                    status_code=403,
                    detail="Unauthorized upstream live override denied while policy.upstream_mode is 'mock'",
                )
        elif not is_loopback_client(request):
            raise HTTPException(
                status_code=403,
                detail="Non-loopback upstream live override denied while policy.upstream_mode is 'mock'",
            )
    return requested_override


async def _read_upload_bounded(upload: UploadFile, max_bytes: int) -> bytes:
    """Stream-read an UploadFile in 64KB chunks up to max_bytes + 1, failing fast with HTTP 413."""
    chunks: list[bytes] = []
    total = 0
    while True:
        to_read = min(UPLOAD_CHUNK_SIZE, max_bytes - total + 1)
        chunk = await upload.read(to_read)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            mb = max_bytes / (1024 * 1024)
            raise HTTPException(
                status_code=413,
                detail=f"Payload Too Large: uploaded file exceeds {mb:.0f} MB safety limit",
            )
        chunks.append(chunk)
    return b"".join(chunks)


read_upload_bounded = _read_upload_bounded


class TokenBucketRateLimiter:
    """Lightweight thread-safe in-memory token-bucket rate limiter keyed by client IP."""

    def __init__(self, max_keys: int = 4096) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[float, float]] = {}  # key -> (tokens, last_ts)
        self._max_keys = max_keys

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()

    def allow(self, key: str, rpm: int) -> tuple[bool, int]:
        if rpm <= 0:
            return True, 0
        now = time.monotonic()
        capacity = max(1.0, float(rpm))
        refill_per_sec = capacity / 60.0
        with self._lock:
            if len(self._buckets) >= self._max_keys and key not in self._buckets:
                # Evict stale buckets older than 120s, or clear oldest half if still full
                cutoff = now - 120.0
                stale = [k for k, (_, ts) in self._buckets.items() if ts < cutoff]
                for k in stale:
                    del self._buckets[k]
                if len(self._buckets) >= self._max_keys:
                    for k in list(self._buckets.keys())[: self._max_keys // 2]:
                        del self._buckets[k]

            tokens, last_ts = self._buckets.get(key, (capacity, now))
            elapsed = max(0.0, now - last_ts)
            tokens = min(capacity, tokens + elapsed * refill_per_sec)
            if tokens >= 1.0:
                self._buckets[key] = (tokens - 1.0, now)
                return True, 0
            retry_after = max(1, math.ceil((1.0 - tokens) / refill_per_sec))
            self._buckets[key] = (tokens, now)
            return False, retry_after


rate_limiter = TokenBucketRateLimiter()


def enforce_rate_limit(request: Request) -> None:
    """FastAPI dependency enforcing optional PRISM_RATE_LIMIT_RPM (disabled when 0)."""
    rpm = settings.rate_limit_rpm
    if rpm <= 0:
        return
    xff = request.headers.get("x-forwarded-for", "").strip()
    if xff:
        client_key = xff.split(",")[0].strip() or "unknown"
    else:
        client_key = request.client.host if request.client else "unknown"
    ok, retry_after = rate_limiter.allow(client_key, rpm)
    if not ok:
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded ({rpm} requests/min). Retry after {retry_after}s.",
            headers={"Retry-After": str(retry_after)},
        )
