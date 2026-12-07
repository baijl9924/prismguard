"""Security guards for PrismGuard Gateway (V3.5 Hardened).

Provides:
- Monotonic strictness policy gating (`resolve_effective_mode`, `resolve_effective_image_guard`)
- Trusted reverse-proxy aware client IP resolution (`PRISM_TRUSTED_PROXIES`, XFF rightmost untrusted hop + RFC 7239 Forwarded)
- Optional client API key enforcement (`PRISM_CLIENT_KEYS`) across `/v1/*`, `/mcp`, `/api/v1/*`
- DNS rebinding Host validation & CSRF Origin guard for Admin and MCP Streamable HTTP routes
- Fail-closed admin & non-loopback `/mcp` authentication + `/api/auth/status` helper
- Unauthenticated `x-prismguard-upstream: live` override rejection when `policy.upstream_mode == 'mock'`
- Bounded streaming UploadFile reader (64KB chunks, immediate HTTP 413 on overflow)
- Thread-safe token-bucket rate limiter keyed by spoof-resistant client IP
"""

from __future__ import annotations

import hmac
import ipaddress
import math
import re
import threading
import time
from urllib.parse import urlparse

from fastapi import HTTPException, Request, UploadFile

from app.config import MultimodalImageGuard, PolicyMode, RuntimePolicy, settings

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


def _parse_trusted_proxy_networks() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    raw_list = getattr(settings, "trusted_proxies", []) or []
    if isinstance(raw_list, str):
        raw_list = [x.strip() for x in raw_list.split(",") if x.strip()]
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for spec in raw_list:
        if isinstance(spec, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            nets.append(spec)
            continue
        s = str(spec).strip()
        if not s:
            continue
        try:
            nets.append(ipaddress.ip_network(s, strict=False))
        except ValueError:
            continue
    return nets


def _ip_in_networks(
    addr: str | None,
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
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
    """Enforce PRISM_CLIENT_KEYS when configured on proxy/MCP/direct API routes."""
    keys = _configured_client_keys()
    if not keys:
        return
    if is_valid_client_key(request) or is_valid_admin_token(request):
        return
    raise HTTPException(
        status_code=401,
        detail="Missing or invalid client API key (PRISM_CLIENT_KEYS is enabled on this gateway).",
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


class TokenBucketRateLimiter:
    """Lightweight thread-safe in-memory token-bucket rate limiter keyed by spoof-resistant client IP."""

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
    client_key = get_client_ip(request)
    ok, retry_after = rate_limiter.allow(client_key, rpm)
    if not ok:
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded ({rpm} requests/min). Retry after {retry_after}s.",
            headers={"Retry-After": str(retry_after)},
        )
