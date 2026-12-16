"""Security guards for PrismGuard Gateway (V4.0 Hardened).

Provides:
- Monotonic strictness policy gating (`resolve_effective_mode`, `resolve_effective_image_guard`)
- Trusted reverse-proxy aware client IP resolution (`PRISM_TRUSTED_PROXIES`, XFF rightmost untrusted hop + RFC 7239 Forwarded)
- Optional client API key enforcement (`PRISM_CLIENT_KEYS`) + loopback Host DNS-rebinding guard across `/v1/*`, `/mcp`, `/api/v1/*`
- Console stream auth (`verify_console_auth`), scoped restore auth (`verify_restore_auth`), & non-loopback read guard (`verify_non_loopback_read_auth`)
- DNS rebinding Host validation & CSRF Origin guard for Admin, Console, and MCP Streamable HTTP routes
- Fail-closed admin & non-loopback `/mcp` authentication + `/api/auth/status` helper
- Unauthenticated `x-prismguard-upstream: live` override rejection when `policy.upstream_mode == 'mock'`
- Bounded streaming UploadFile reader (64KB chunks, immediate HTTP 413 on overflow)
- Thread-safe LRU token-bucket rate limiter with IPv6 /64 bucketing and batch cost accounting
"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable
from functools import lru_cache
import hmac
import ipaddress
import math
import os
from pathlib import Path
import re
import sqlite3
import threading
import time
from urllib.parse import urlparse

from fastapi import HTTPException, Request, UploadFile

from app.config import DATA_DIR, MultimodalImageGuard, PolicyMode, RuntimePolicy, settings
from app.infra.sqlite_wal import SqliteWalStore

_LOCAL_HOSTNAMES = {"localhost", "127.0.0.1", "::1", "testserver"}
_LOOPBACK_CLIENTS = {"127.0.0.1", "::1", "testclient", "localhost"}

UPLOAD_CHUNK_SIZE = 64 * 1024  # 64 KiB
MAX_FILE_CLOAK_BYTES = 8 * 1024 * 1024  # 8 MiB
MAX_KB_UPLOAD_BYTES = 4 * 1024 * 1024  # 4 MiB

# Monotonic strictness orders: non-admin callers may ONLY escalate (>=), never downgrade (<)
MODE_STRICTNESS: dict[str, int] = {
    "shadow": 0,
    "smart_cloak": 1,
    "strict": 2,
}
IMAGE_GUARD_STRICTNESS: dict[str, int] = {
    "allow": 0,
    "audit": 1,
    "block": 2,
}

_FORWARDED_FOR_RE = re.compile(r'(?i)(?:^|[;,]\s*)for\s*=\s*(?:"([^"]+)"|([^;,\s]+))')


def _strip_ip_port(raw: str) -> str:
    s = (raw or "").strip().strip('"').strip("'")
    if not s or s.lower() == "unknown" or s.startswith("_"):
        return ""
    if s.startswith("["):
        end = s.find("]")
        if end != -1:
            return s[1:end].strip()
        return s.strip("[]")
    # IPv4:port (exactly one colon)
    if s.count(":") == 1:
        host, port = s.rsplit(":", 1)
        if port.isdigit():
            return host.strip()
    return s


def _normalize_ip_obj(addr: str | None) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    s = _strip_ip_port(addr or "")
    if not s:
        return None
    if s.lower() in {"testclient", "localhost"}:
        return ipaddress.IPv4Address("127.0.0.1")
    try:
        ip = ipaddress.ip_address(s)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        return ip
    except ValueError:
        return None


def _is_ip_literal(host: str | None) -> bool:
    if not host:
        return False
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _is_loopback_addr(addr: str | None) -> bool:
    s = _strip_ip_port(addr or "").lower()
    if not s:
        return False
    if s in _LOOPBACK_CLIENTS:
        return True
    ip = _normalize_ip_obj(s)
    return bool(ip is not None and ip.is_loopback)


def _is_loopback_host(request_host: str) -> bool:
    if not request_host:
        return True
    parsed = urlparse(f"http://{request_host}")
    hostname = (parsed.hostname or "").lower()
    return hostname in _LOCAL_HOSTNAMES or _is_loopback_addr(hostname)


@lru_cache(maxsize=64)
def _compile_trusted_proxy_networks(
    specs: tuple[str, ...],
) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for s in specs:
        try:
            nets.append(ipaddress.ip_network(s, strict=False))
        except ValueError:
            continue
    return tuple(nets)


def _parse_trusted_proxy_networks() -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    raw_list = getattr(settings, "trusted_proxies", []) or []
    if isinstance(raw_list, str):
        specs = tuple(x.strip() for x in raw_list.split(",") if x.strip())
        return _compile_trusted_proxy_networks(specs)
    # Handle already-parsed network objects or string lists while keeping string paths cached
    str_specs: list[str] = []
    pre_parsed: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for spec in raw_list:
        if isinstance(spec, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            pre_parsed.append(spec)
        else:
            s = str(spec).strip()
            if s:
                str_specs.append(s)
    compiled = _compile_trusted_proxy_networks(tuple(str_specs)) if str_specs else ()
    return tuple(pre_parsed) + compiled if pre_parsed else compiled


def _ip_in_networks(
    addr: str | None,
    nets: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] | list[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    if not nets:
        return False
    ip = _normalize_ip_obj(addr)
    if ip is None:
        return False
    for net in nets:
        if ip.version == net.version and ip in net:
            return True
    return False


def _parse_rfc7239_forwarded_hops(header_val: str) -> list[str]:
    hops: list[str] = []
    for m in _FORWARDED_FOR_RE.finditer(header_val or ""):
        raw_tok = m.group(1) or m.group(2) or ""
        cleaned = _strip_ip_port(raw_tok)
        if cleaned:
            hops.append(cleaned)
    return hops


def _parse_xff_hops(header_val: str) -> list[str]:
    hops: list[str] = []
    for part in (header_val or "").split(","):
        cleaned = _strip_ip_port(part)
        if cleaned:
            hops.append(cleaned)
    return hops


def get_client_ip(request: Request) -> str:
    """Return spoof-resistant client IP.

    ONLY honors `X-Forwarded-For` / RFC 7239 `Forwarded` / `X-Real-IP` when the direct TCP
    peer (`request.client.host`) matches `PRISM_TRUSTED_PROXIES`, walking right-to-left to
    select the rightmost first non-trusted hop.
    """
    peer = (request.client.host if request.client else "") or ""
    trusted_nets = _parse_trusted_proxy_networks()
    if not trusted_nets or not _ip_in_networks(peer, trusted_nets):
        return _strip_ip_port(peer) or peer or "unknown"

    xff = request.headers.get("x-forwarded-for", "").strip()
    hops = _parse_xff_hops(xff) if xff else []
    if not hops:
        fwd = request.headers.get("forwarded", "").strip()
        if fwd:
            hops = _parse_rfc7239_forwarded_hops(fwd)
    if not hops:
        x_real = _strip_ip_port(request.headers.get("x-real-ip", "").strip())
        if x_real:
            hops = [x_real]

    if not hops:
        return _strip_ip_port(peer) or peer or "unknown"

    # Walk right-to-left (proxy-appended chain) and pick the FIRST untrusted hop
    for hop in reversed(hops):
        if not _ip_in_networks(hop, trusted_nets):
            return hop
    return hops[0]


def is_loopback_client(request: Request) -> bool:
    """Fail-closed loopback check: True ONLY when direct peer AND all forwarded headers are strictly loopback."""
    peer = request.client.host if request.client else ""
    if not _is_loopback_addr(peer):
        return False
    xff = request.headers.get("x-forwarded-for", "").strip()
    if xff:
        for hop in _parse_xff_hops(xff):
            if not _is_loopback_addr(hop):
                return False
    fwd = request.headers.get("forwarded", "").strip()
    if fwd:
        for hop in _parse_rfc7239_forwarded_hops(fwd):
            if not _is_loopback_addr(hop):
                return False
    x_real_ip = request.headers.get("x-real-ip", "").strip()
    if x_real_ip and not _is_loopback_addr(x_real_ip):
        return False
    return True


def is_valid_admin_token(request: Request | None) -> bool:
    """Return True ONLY when PRISM_ADMIN_TOKEN is configured and matched in constant time."""
    if request is None or not settings.admin_token:
        return False
    supplied = request.headers.get("x-prismguard-admin-token", "")
    if not supplied:
        return False
    return hmac.compare_digest(supplied, settings.admin_token)


def is_admin_authorized(request: Request | None) -> bool:
    """Return True when the caller satisfies admin access requirements."""
    if request is None:
        return False
    if settings.admin_token:
        return is_valid_admin_token(request)
    return is_loopback_client(request) or settings.allow_insecure_public_admin


def get_auth_status(request: Request) -> dict[str, bool]:
    """Return structured authentication status for the Web Console lock badge & login modal."""
    loopback = is_loopback_client(request)
    if settings.admin_token:
        return {
            "auth_required": True,
            "authenticated": is_valid_admin_token(request),
            "client_is_loopback": loopback,
        }
    if loopback or settings.allow_insecure_public_admin:
        return {
            "auth_required": False,
            "authenticated": True,
            "client_is_loopback": loopback,
        }
    return {
        "auth_required": True,
        "authenticated": False,
        "client_is_loopback": loopback,
    }


def extract_client_api_key(request: Request | None) -> str:
    """Extract client API key from Authorization Bearer, X-API-Key, or X-PrismGuard-Client-Key."""
    if request is None:
        return ""
    auth = request.headers.get("authorization", "").strip()
    if auth:
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return auth
    x_api = request.headers.get("x-api-key", "").strip()
    if x_api:
        return x_api
    return request.headers.get("x-prismguard-client-key", "").strip()


def _configured_client_keys() -> list[str]:
    raw = getattr(settings, "client_keys", []) or []
    if isinstance(raw, str):
        return [k.strip() for k in raw.split(",") if k.strip()]
    return [str(k).strip() for k in raw if str(k).strip()]


def is_valid_client_key(request: Request | None) -> bool:
    """Check whether request carries a valid key listed in PRISM_CLIENT_KEYS."""
    keys = _configured_client_keys()
    if request is None or not keys:
        return False
    supplied = extract_client_api_key(request)
    if not supplied:
        return False
    return any(hmac.compare_digest(supplied, k) for k in keys)


def verify_client_auth(request: Request) -> None:
    """Enforce PRISM_CLIENT_KEYS when configured, and guard loopback against DNS rebinding when empty."""
    keys = _configured_client_keys()
    if not keys:
        if is_loopback_client(request):
            host = request.headers.get("host", "")
            if host and not _is_trusted_host(host):
                raise HTTPException(
                    status_code=403,
                    detail="Untrusted Host header denied on loopback (DNS rebinding protection)",
                )
        return
    if is_valid_client_key(request) or is_valid_admin_token(request):
        return
    raise HTTPException(
        status_code=401,
        detail="Missing or invalid client API key (PRISM_CLIENT_KEYS is enabled on this gateway).",
    )


def verify_console_auth(request: Request) -> None:
    """Protect `/api/console/stream` against DNS rebinding, CSRF, and unauthenticated remote/configured access."""
    host = request.headers.get("host", "")
    if host and not _is_trusted_host(host):
        raise HTTPException(status_code=403, detail="Untrusted Host header denied (DNS rebinding protection)")
    origin = request.headers.get("origin")
    if origin and not _is_trusted_origin(origin, host):
        raise HTTPException(status_code=403, detail="Cross-origin console request denied by PrismGuard CSRF guard")

    if settings.admin_token or _configured_client_keys():
        if is_valid_admin_token(request) or is_valid_client_key(request):
            return
        raise HTTPException(
            status_code=401,
            detail="Console stream requires valid X-PrismGuard-Admin-Token or configured client API key.",
        )
    if not is_loopback_client(request) and not settings.allow_insecure_public_admin:
        raise HTTPException(
            status_code=401,
            detail="Non-loopback console stream requires PRISM_ADMIN_TOKEN or PRISM_CLIENT_KEYS.",
        )


def verify_restore_auth(request: Request) -> None:
    """Authorize POST `/api/v1/restore` for either Admin or authenticated Tenant Client Key."""
    host = request.headers.get("host", "")
    if host and not _is_trusted_host(host):
        raise HTTPException(status_code=403, detail="Untrusted Host header denied (DNS rebinding protection)")
    origin = request.headers.get("origin")
    if origin and not _is_trusted_origin(origin, host):
        raise HTTPException(status_code=403, detail="Cross-origin restore request denied by PrismGuard CSRF guard")

    if is_valid_admin_token(request) or is_valid_client_key(request):
        return
    if not settings.admin_token and not _configured_client_keys():
        if is_loopback_client(request) or settings.allow_insecure_public_admin:
            return
    if _configured_client_keys():
        raise HTTPException(
            status_code=401,
            detail="Restore API requires valid client API key or X-PrismGuard-Admin-Token.",
        )
    raise HTTPException(
        status_code=401,
        detail="Restore API requires valid X-PrismGuard-Admin-Token for non-loopback or protected deployments.",
    )


def verify_non_loopback_read_auth(request: Request) -> None:
    """Protect read-only operational endpoints (`/api/policy`, `/api/audit/metrics`, `/metrics`) on non-loopback."""
    host = request.headers.get("host", "")
    if host and not _is_trusted_host(host):
        raise HTTPException(status_code=403, detail="Untrusted Host header denied (DNS rebinding protection)")
    if is_loopback_client(request):
        return
    if is_valid_admin_token(request) or is_valid_client_key(request):
        return
    if not settings.admin_token and not _configured_client_keys() and settings.allow_insecure_public_admin:
        return
    raise HTTPException(
        status_code=401,
        detail="Non-loopback access requires valid X-PrismGuard-Admin-Token or configured client API key.",
    )


def resolve_effective_mode(
    request: Request | None,
    requested_mode: str | None,
    global_mode: PolicyMode,
) -> PolicyMode:
    """Monotonic strictness gating for policy mode (`shadow(0) < smart_cloak(1) < strict(2)`).

    Non-admin callers may ONLY escalate strictness; any unauthenticated downgrade attempt is
    rejected/ignored so global `strict` can never be bypassed by client headers or body params.
    """
    if not requested_mode or requested_mode not in MODE_STRICTNESS:
        return global_mode
    req_rank = MODE_STRICTNESS[requested_mode]
    glob_rank = MODE_STRICTNESS.get(global_mode, 1)
    if req_rank >= glob_rank:
        return requested_mode  # type: ignore[return-value]
    if is_valid_admin_token(request):
        return requested_mode  # type: ignore[return-value]
    return global_mode


def resolve_effective_image_guard(
    request: Request | None,
    requested_guard: str | None,
    global_guard: MultimodalImageGuard,
) -> MultimodalImageGuard:
    """Monotonic strictness gating for multimodal image guard (`allow(0) < audit(1) < block(2)`).

    Non-admin callers may ONLY escalate strictness; global `block` or `audit` can never be
    downgraded by `X-PrismGuard-Image-Guard: allow` without a valid Admin Token.
    """
    if not requested_guard or requested_guard not in IMAGE_GUARD_STRICTNESS:
        return global_guard
    req_rank = IMAGE_GUARD_STRICTNESS[requested_guard]
    glob_rank = IMAGE_GUARD_STRICTNESS.get(global_guard, 1)
    if req_rank >= glob_rank:
        return requested_guard  # type: ignore[return-value]
    if is_valid_admin_token(request):
        return requested_guard  # type: ignore[return-value]
    return global_guard


@lru_cache(maxsize=64)
def _compile_allowed_origin_hostnames(
    host: str,
    origins: tuple[str, ...],
) -> frozenset[str]:
    hosts: set[str] = set(_LOCAL_HOSTNAMES)
    if host and host not in {"0.0.0.0", "::"}:
        hosts.add(host.lower())
    for orig in origins:
        p = urlparse(orig)
        if p.hostname:
            hosts.add(p.hostname.lower())
    return frozenset(hosts)


def _allowed_origin_hostnames() -> frozenset[str]:
    return _compile_allowed_origin_hostnames(
        str(settings.host or ""),
        tuple(settings.allowed_origins or ()),
    )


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
        # When deployed remotely with explicit PRISM_ALLOWED_ORIGINS, do NOT wildcard-allow localhost:*
        if settings.allowed_origins and not _is_loopback_host(request_host):
            return False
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
    """Enforce MCP 2025-03-26 Streamable HTTP security + client/non-loopback authentication."""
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

    # Enforce PRISM_CLIENT_KEYS globally if configured
    verify_client_auth(request)

    # Non-loopback MCP access MUST carry valid Admin Token or Client API Key (blocks public file reads & upstream abuse)
    if not is_loopback_client(request):
        if is_valid_admin_token(request) or is_valid_client_key(request):
            return
        if not settings.admin_token and not _configured_client_keys() and settings.allow_insecure_public_admin:
            return
        raise HTTPException(
            status_code=401,
            detail="Non-loopback MCP access requires valid X-PrismGuard-Admin-Token or configured PRISM_CLIENT_KEYS.",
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
            if not is_valid_admin_token(request):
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


def _rate_limit_bucket_key(raw_ip: str) -> str:
    """Normalize client IP into a rate-limit bucket key (bucketing IPv6 addresses by /64 prefix)."""
    ip = _normalize_ip_obj(raw_ip)
    if ip is None:
        return raw_ip or "unknown"
    if isinstance(ip, ipaddress.IPv6Address):
        net = ipaddress.IPv6Network(f"{ip}/64", strict=False)
        return str(net)
    return str(ip)


_RATE_LIMIT_DDL = (
    """
    CREATE TABLE IF NOT EXISTS rate_limit_buckets (
        bucket_key TEXT PRIMARY KEY,
        tokens REAL NOT NULL,
        last_ts REAL NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_rl_last_ts ON rate_limit_buckets(last_ts)",
)


class _HookedOrderedDict(OrderedDict[str, tuple[float, float]]):
    """OrderedDict subclass invoking an optional callback on `.clear()` so legacy test resets sync to SQLite WAL."""

    def __init__(self, on_clear: Callable[[], None] | None = None) -> None:
        super().__init__()
        self._on_clear = on_clear

    def clear(self) -> None:
        super().clear()
        if self._on_clear is not None:
            self._on_clear()


class TokenBucketRateLimiter:
    """Thread-safe & multi-worker SQLite WAL-capable LRU token-bucket rate limiter (IPv6 /64 bucketed)."""

    def __init__(self, max_keys: int = 4096, *, db_path: Path | None = None) -> None:
        self._lock = threading.Lock()
        self._max_keys = max(16, int(max_keys))
        self._db_path: Path | None = Path(db_path) if db_path is not None else None
        self._wal: SqliteWalStore | None = None
        self._wal_initialized: bool = False
        self._buckets: OrderedDict[str, tuple[float, float]] = _HookedOrderedDict(self._clear_wal_store)

    def _ensure_wal(self) -> SqliteWalStore | None:
        if self._db_path is None:
            return None
        if self._wal is not None and self._wal_initialized:
            return self._wal
        with self._lock:
            if self._wal is not None and self._wal_initialized:
                return self._wal
            wal = SqliteWalStore(self._db_path, timeout_sec=5.0, max_retries=6)
            try:
                wal.init_schema(_RATE_LIMIT_DDL, secure_perms=True)
                self._wal = wal
                self._wal_initialized = True
                return wal
            except Exception:
                # Fall back to in-memory buckets if filesystem is read-only
                self._db_path = None
                return None

    def _clear_wal_store(self) -> None:
        wal = self._wal
        if wal is None or not self._wal_initialized:
            return
        try:
            wal.write_tx(lambda conn: conn.execute("DELETE FROM rate_limit_buckets"))
        except Exception:
            pass

    def reset(self) -> None:
        with self._lock:
            OrderedDict.clear(self._buckets)
        self._clear_wal_store()

    def _allow_wal(self, wal: SqliteWalStore, bucket_key: str, capacity: float, refill_per_sec: float, req_cost: int) -> tuple[bool, int]:
        now = time.time()

        def _tx(conn: sqlite3.Connection) -> tuple[bool, int]:
            row = conn.execute(
                "SELECT tokens, last_ts FROM rate_limit_buckets WHERE bucket_key = ?",
                (bucket_key,),
            ).fetchone()
            if row is not None:
                tokens, last_ts = float(row[0]), float(row[1])
            else:
                cnt_row = conn.execute("SELECT COUNT(*) FROM rate_limit_buckets").fetchone()
                if cnt_row is not None and int(cnt_row[0]) >= self._max_keys:
                    cutoff = now - 120.0
                    conn.execute("DELETE FROM rate_limit_buckets WHERE last_ts < ?", (cutoff,))
                    cnt2 = conn.execute("SELECT COUNT(*) FROM rate_limit_buckets").fetchone()
                    if cnt2 is not None and int(cnt2[0]) >= self._max_keys:
                        keep = max(1, self._max_keys - 1)
                        conn.execute(
                            """
                            DELETE FROM rate_limit_buckets
                            WHERE bucket_key NOT IN (
                                SELECT bucket_key FROM rate_limit_buckets
                                ORDER BY last_ts DESC
                                LIMIT ?
                            )
                            """,
                            (keep,),
                        )
                tokens, last_ts = capacity, now

            elapsed = max(0.0, now - last_ts)
            tokens = min(capacity, tokens + elapsed * refill_per_sec)
            if tokens >= float(req_cost):
                new_tokens = tokens - float(req_cost)
                allowed, retry_after = True, 0
            else:
                new_tokens = tokens
                allowed, retry_after = False, max(1, math.ceil((float(req_cost) - tokens) / refill_per_sec))

            conn.execute(
                """
                INSERT INTO rate_limit_buckets (bucket_key, tokens, last_ts)
                VALUES (?, ?, ?)
                ON CONFLICT(bucket_key) DO UPDATE SET
                    tokens = excluded.tokens,
                    last_ts = excluded.last_ts
                """,
                (bucket_key, new_tokens, now),
            )
            return allowed, retry_after

        return wal.write_tx(_tx)

    def allow(self, key: str, rpm: int, cost: int = 1) -> tuple[bool, int]:
        if rpm <= 0:
            return True, 0
        req_cost = max(1, int(cost))
        bucket_key = _rate_limit_bucket_key(key)
        capacity = max(1.0, float(rpm))
        refill_per_sec = capacity / 60.0

        wal = self._ensure_wal()
        if wal is not None:
            return self._allow_wal(wal, bucket_key, capacity, refill_per_sec, req_cost)

        now = time.monotonic()
        with self._lock:
            if len(self._buckets) >= self._max_keys and bucket_key not in self._buckets:
                cutoff = now - 120.0
                stale = [k for k, (_, ts) in self._buckets.items() if ts < cutoff]
                for k in stale:
                    self._buckets.pop(k, None)
                while len(self._buckets) >= self._max_keys:
                    self._buckets.popitem(last=False)

            if bucket_key in self._buckets:
                tokens, last_ts = self._buckets[bucket_key]
                self._buckets.move_to_end(bucket_key)
            else:
                tokens, last_ts = capacity, now

            elapsed = max(0.0, now - last_ts)
            tokens = min(capacity, tokens + elapsed * refill_per_sec)
            if tokens >= float(req_cost):
                self._buckets[bucket_key] = (tokens - float(req_cost), now)
                return True, 0
            retry_after = max(1, math.ceil((float(req_cost) - tokens) / refill_per_sec))
            self._buckets[bucket_key] = (tokens, now)
            return False, retry_after


def _default_rate_limit_db_path() -> Path:
    env_db = os.environ.get("PRISM_RATE_LIMIT_DB_PATH", "").strip()
    return Path(env_db) if env_db else (DATA_DIR / "prismguard_ratelimit.db")


rate_limiter = TokenBucketRateLimiter(db_path=_default_rate_limit_db_path())


def enforce_rate_limit_cost(request: Request, cost: int = 1) -> None:
    """Enforce PRISM_RATE_LIMIT_RPM consuming `cost` tokens (for batch requests such as MCP batches)."""
    rpm = settings.rate_limit_rpm
    if rpm <= 0 or cost <= 0:
        return
    client_key = get_client_ip(request)
    ok, retry_after = rate_limiter.allow(client_key, rpm, cost=cost)
    if not ok:
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded ({rpm} requests/min). Retry after {retry_after}s.",
            headers={"Retry-After": str(retry_after)},
        )


def enforce_rate_limit(request: Request) -> None:
    """FastAPI dependency enforcing optional PRISM_RATE_LIMIT_RPM (disabled when 0)."""
    enforce_rate_limit_cost(request, cost=1)
