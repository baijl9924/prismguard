"""PrismGuard Native MCP Server (Model Context Protocol JSON-RPC 2.0 — V3.5 Hardened).

Supports BOTH:
1. Streamable HTTP transport mounted inside FastAPI at `POST /mcp` (2025-03-26 compliant).
2. Local `stdio` transport via `python -m app.mcp_server` (UTF-8 hardened on Windows, stdout isolated).

V3.5 Hardened Security Invariants:
- Monotonic strictness policy gating (`resolve_effective_mode`): non-admin MCP callers cannot downgrade `strict`.
- Vault ownership & one-time `restore_token` issuance (`acquire_vault_checked`): reusing an existing
  `session_id` requires matching `restore_token`; third parties can never harvest an existing token.
- `prism_safe_read_file`: checks `DENIED_SUBSTRINGS` across ALL relative path segments (including parent
  directory names like `secrets/config.yaml`), bans hidden dot-segments (`.git/`, `.ssh/`, `.env*`),
  internal state dirs, backup suffixes, symlinks (`O_NOFOLLOW`), and oversized files.
- Non-blocking async dispatch: sync KB/vault/scaler/restorer I/O runs inside `asyncio.to_thread`.
- Zero-leak MCP tool contract & Shadow mode telemetry support.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import stat
import sys
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any

from app.config import APP_VERSION, DATA_DIR, REPO_ROOT, settings
from app.schemas import ArbiterMode, NumericCloakProfile

_VALID_NUMERIC_PROFILES = {"auto_intent", "wide_anonymous", "same_magnitude", "tier_symbolic"}

if TYPE_CHECKING:
    from app.runtime import GatewayRuntime


MCP_PROTOCOL_VERSION = "2025-03-26"
MCP_SUPPORTED_VERSIONS = {"2025-03-26", "2024-11-05"}
MAX_SAFE_FILE_BYTES = 60_000
MAX_STDIO_BATCH_SIZE = 20

# Strict allowlist of readable text file extensions
ALLOWED_SAFE_EXTENSIONS = {
    ".txt",
    ".md",
    ".csv",
    ".json",
    ".py",
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".yaml",
    ".yml",
    ".toml",
    ".sql",
    ".log",
    ".xml",
    ".html",
    ".css",
}
DENIED_SUBSTRINGS = (
    "secret",
    "private_key",
    "credential",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "authorized_keys",
    "passwd",
    "shadow",
    "token.json",
    "auth.json",
    "api_key",
    "apikey",
    "kubeconfig",
    "docker-compose",
    "dotenv",
    "netrc",
    "pgpass",
    "oauth",
    "jwt",
    "cert",
    "tfvars",
)
DENIED_MULTI_SUFFIXES = {".bak", ".old", ".orig", ".swp", ".tmp", ".pem", ".key", ".p12", ".pfx", ".env", ".db", ".sqlite", ".sqlite3"}
_UNIFIED_SAFE_FILE_ERROR = "L0硬锁阻断：目标路径不可访问、命中安全策略白名单/黑名单限制或超出安全上限，外发 0 字节"


MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "prism_inspect",
        "description": (
            "Inspect text locally through PrismGuard L0/L1 + Open-Source NER + L2 int8 + "
            "Monotonic Skeleton Arbiter (<100ms). Returns PASS/CLOAK/BLOCK decision and sanitized telemetry "
            "without echoing raw secrets or sending data externally."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "minLength": 1, "description": "Input text to inspect locally."},
                "mode": {"type": "string", "enum": ["shadow", "smart_cloak", "strict"]},
                "arbiter_mode": {"type": "string", "enum": ["off", "deterministic_local"]},
            },
            "required": ["text"],
        },
    },
    {
        "name": "prism_cloak",
        "description": (
            "Conformally cloak sensitive enterprise entities & linear financial numbers locally. "
            "Hard-blocks irreversible recipes/credentials (0 bytes leaked). "
            "Returns ONLY cloaked_text and session_id (raw values stay strictly in local vault)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "minLength": 1, "description": "Raw sensitive text to sanitize locally."},
                "session_id": {"type": "string"},
                "restore_token": {"type": "string", "description": "Required when reusing an existing session_id."},
                "mode": {"type": "string", "enum": ["shadow", "smart_cloak", "strict"]},
                "numeric_profile": {
                    "type": "string",
                    "enum": ["auto_intent", "same_magnitude", "tier_symbolic", "wide_anonymous"],
                    "description": "V3.1 numeric cloaking profile (default: policy auto_intent).",
                },
            },
            "required": ["text"],
        },
    },
    {
        "name": "prism_restore",
        "description": (
            "Locally inverse-restore a cloud AI reply using session_id + restore_token from prism_cloak or "
            "prism_safe_read_file (disabled by default over MCP to prevent cloud LLM tool_result leakage; "
            "enable via PRISM_MCP_ALLOW_RESTORE_TOOL=true only for local-only harnesses, or use POST /api/v1/restore)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "minLength": 1},
                "session_id": {"type": "string", "minLength": 1},
                "restore_token": {"type": "string", "minLength": 1},
            },
            "required": ["text", "session_id", "restore_token"],
        },
    },
    {
        "name": "prism_safe_read_file",
        "description": (
            "Safely read a whitelisted workspace text file (.txt/.md/.csv/.json/.py/.ts/.yaml/.sql/.log) "
            "inside authorized roots (hidden dot-paths, .git, .env, secrets dirs, keys, backups, symlinks blocked), "
            "run PrismGuard locally, block secrets/recipes with 0 bytes returned, and conformally cloak business data."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "minLength": 1},
                "session_id": {"type": "string"},
                "restore_token": {"type": "string", "description": "Required when reusing an existing session_id."},
                "mode": {"type": "string", "enum": ["shadow", "smart_cloak", "strict"]},
                "numeric_profile": {
                    "type": "string",
                    "enum": ["auto_intent", "same_magnitude", "tier_symbolic", "wide_anonymous"],
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "prism_safe_ask",
        "description": (
            "End-to-end zero-leak LLM call: inspect prompt & system_prompt -> block recipes/keys -> "
            "conformally cloak -> call upstream LLM -> returns conformally cloaked answer plus session_id "
            "for local restoration via POST /api/v1/restore (restore_token is omitted from MCP output by default; "
            "set PRISM_MCP_ALLOW_SAFE_ASK_RESTORE=true only in strictly local harnesses to restore inside MCP output)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "prompt": {"type": "string", "minLength": 1},
                "session_id": {"type": "string"},
                "restore_token": {"type": "string", "description": "Required when reusing an existing session_id."},
                "mode": {"type": "string", "enum": ["shadow", "smart_cloak", "strict"]},
                "numeric_profile": {
                    "type": "string",
                    "enum": ["auto_intent", "same_magnitude", "tier_symbolic", "wide_anonymous"],
                },
                "system_prompt": {"type": "string"},
            },
            "required": ["prompt"],
        },
    },
]

MCP_RESOURCES: list[dict[str, Any]] = [
    {
        "uri": "prismguard://policy",
        "name": "PrismGuard Live Security Policy & Engine Status",
        "mimeType": "application/json",
        "description": "Current runtime mode, L1/L2/OSS-NER/Skeleton Arbiter settings and availability.",
    },
    {
        "uri": "prismguard://audit/recent",
        "name": "Recent Audit Telemetry Summary (Zero-Content)",
        "mimeType": "application/json",
        "description": "Latest 20 gateway/MCP telemetry rows (metadata only; zero prompt or payload previews).",
    },
]


def _safe_open_and_read_file(raw_path: str) -> tuple[str | None, str, str]:
    """TOCTOU-resistant safe workspace reader with unified non-oracle denial messages.
    Returns (file_name, content, error_message). On error, file_name is None.
    """
    if not raw_path or "\x00" in raw_path:
        return None, "", _UNIFIED_SAFE_FILE_ERROR

    raw = Path(raw_path)
    # Reject explicit hidden segments in raw input immediately
    if any(part.startswith(".") and part not in {".", ".."} for part in raw.parts):
        return None, "", _UNIFIED_SAFE_FILE_ERROR

    candidates: list[Path] = [raw] if raw.is_absolute() else [root / raw for root in settings.mcp_allowed_roots]

    resolved: Path | None = None
    matched_root: Path | None = None
    for cand in candidates:
        try:
            r = cand.resolve(strict=True)
        except Exception:
            continue
        for root in settings.mcp_allowed_roots:
            try:
                r.relative_to(root)
                resolved = r
                matched_root = root
                break
            except ValueError:
                continue
        if resolved is not None:
            break

    if resolved is None or matched_root is None:
        return None, "", _UNIFIED_SAFE_FILE_ERROR

    # Reject any hidden dot-segment in canonical path relative to root (e.g. symlink target inside .git)
    rel_parts = resolved.relative_to(matched_root).parts
    if any(part.startswith(".") for part in rel_parts):
        return None, "", _UNIFIED_SAFE_FILE_ERROR

    # Check DENIED_SUBSTRINGS across ALL relative path segments (including parent dir names)
    if any(sub in seg.lower() for seg in rel_parts for sub in DENIED_SUBSTRINGS):
        return None, "", _UNIFIED_SAFE_FILE_ERROR

    # Block internal gateway state directory (KB / audit SQLite / vaults DB) and gateway source code
    for blocked_dir in (DATA_DIR.resolve(), (REPO_ROOT / "backend" / "app").resolve()):
        try:
            resolved.relative_to(blocked_dir)
            return None, "", _UNIFIED_SAFE_FILE_ERROR
        except ValueError:
            pass

    name_lower = resolved.name.lower()
    suffixes_lower = [s.lower() for s in resolved.suffixes]
    if (
        any(sub in name_lower for sub in DENIED_SUBSTRINGS)
        or any(sfx in DENIED_MULTI_SUFFIXES for sfx in suffixes_lower)
        or resolved.suffix.lower() not in ALLOWED_SAFE_EXTENSIONS
    ):
        return None, "", _UNIFIED_SAFE_FILE_ERROR

    # Atomic open (O_NOFOLLOW where supported) + fstat + bounded read (eliminates TOCTOU, OOM, and size oracles)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(resolved), flags)
    except OSError:
        return None, "", _UNIFIED_SAFE_FILE_ERROR

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "", _UNIFIED_SAFE_FILE_ERROR
        if st.st_size > MAX_SAFE_FILE_BYTES:
            return None, "", _UNIFIED_SAFE_FILE_ERROR
        chunks: list[bytes] = []
        total = 0
        while total <= MAX_SAFE_FILE_BYTES:
            chunk = os.read(fd, 8192)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > MAX_SAFE_FILE_BYTES:
            return None, "", _UNIFIED_SAFE_FILE_ERROR
        raw_bytes = b"".join(chunks)
    finally:
        os.close(fd)

    if b"\x00" in raw_bytes:
        return None, "", _UNIFIED_SAFE_FILE_ERROR

    return resolved.name, raw_bytes.decode("utf-8", errors="replace"), ""


def _ok_tool_result(payload: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}],
        "isError": is_error,
    }


def _jsonrpc_error(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


class PrismMCPDispatcher:
    """Stateless JSON-RPC 2.0 MCP request dispatcher backed by GatewayRuntime."""

    def __init__(self, runtime: GatewayRuntime) -> None:
        self.rt = runtime

    async def handle_message(self, msg: Any, *, request: Any = None) -> dict[str, Any] | None:
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            return _jsonrpc_error(None, -32600, "Invalid Request: expected JSON-RPC 2.0 object")

        is_notification = "id" not in msg
        req_id = msg.get("id")
        method = msg.get("method")
        raw_params = msg.get("params")
        if raw_params is None:
            params: dict[str, Any] = {}
        elif isinstance(raw_params, dict):
            params = raw_params
        else:
            if is_notification:
                return None
            return _jsonrpc_error(req_id, -32602, "Invalid params: expected JSON object")

        if not isinstance(method, str):
            return None if is_notification else _jsonrpc_error(req_id, -32600, "Invalid Request: missing string method")

        # Per JSON-RPC 2.0 spec: any message without 'id' is a notification and receives NO response
        if is_notification:
            return None

        if method == "initialize":
            client_ver = str(params.get("protocolVersion", MCP_PROTOCOL_VERSION))
            chosen_ver = client_ver if client_ver in MCP_SUPPORTED_VERSIONS else MCP_PROTOCOL_VERSION
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": chosen_ver,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                    },
                    "serverInfo": {"name": "prismguard-mcp", "version": APP_VERSION},
                    "instructions": (
                        "PrismGuard local security gateway MCP server. Call prism_safe_read_file or "
                        "prism_cloak before sending sensitive enterprise text to cloud LLMs. "
                        "Raw values never leave local SessionVault."
                    ),
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            tools = [
                t
                for t in MCP_TOOLS
                if (t["name"] != "prism_restore" or settings.mcp_allow_restore_tool)
            ]
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools}}

        if method == "resources/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": MCP_RESOURCES}}

        if method == "resources/read":
            uri = params.get("uri")
            if not isinstance(uri, str) or not uri.strip():
                return _jsonrpc_error(req_id, -32602, "Invalid params: missing string 'uri'")
            return await self._handle_resource_read(req_id, uri, request=request)

        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments")
            if arguments is None:
                arguments = {}
            if not isinstance(tool_name, str) or not isinstance(arguments, dict):
                return _jsonrpc_error(req_id, -32602, "Invalid params: expected tool name and object arguments")
            return await self._dispatch_tool(req_id, tool_name, arguments, request=request)

        return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")

    async def _handle_resource_read(self, req_id: Any, uri: str, *, request: Any = None) -> dict[str, Any]:
        from app.routes.proxy_helpers import resolve_tenant_id
        from app.routes.security import is_valid_admin_token

        if uri == "prismguard://policy":
            pol = settings.get_policy_snapshot()
            kb_entries = len(await asyncio.to_thread(self.rt.kb.list_entries))
            active_sessions = await asyncio.to_thread(self.rt.vaults.active_count)
            data = {
                "policy": settings.public_policy_view(),
                "oss_ner": self.rt.oss_ner.status(pol.oss_ner_backend),
                "kb_entries": kb_entries,
                "active_sessions": active_sessions,
            }
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "contents": [
                        {"uri": uri, "mimeType": "application/json", "text": json.dumps(data, ensure_ascii=False, indent=2)}
                    ]
                },
            }
        if uri == "prismguard://audit/recent":
            # V4.0 Multi-tenant audit scoping: when PRISM_CLIENT_KEYS is enabled, scope to caller tenant or require admin
            multi_tenant = bool(getattr(settings, "client_keys", []) or [])
            tenant_prefix: str | None = None
            if multi_tenant and not is_valid_admin_token(request):
                tenant_id, _ = resolve_tenant_id(request)
                if not tenant_id:
                    return _jsonrpc_error(
                        req_id,
                        -32001,
                        "Admin token or tenant client key required to read prismguard://audit/recent in multi-tenant mode",
                    )
                tenant_prefix = f"{tenant_id}:"

            fetch_limit = 200 if tenant_prefix else 20
            logs = await asyncio.to_thread(self.rt.audit.list_logs, fetch_limit)
            if tenant_prefix:
                logs = [r for r in logs if str(r.session_id).startswith(tenant_prefix)][:20]
            # Strict zero-content & zero-session-harvesting telemetry:
            # NEVER expose prompt_preview, cloaked_preview, OR raw session_id across sessions!
            safe_logs = [
                {
                    "id": r.id,
                    "timestamp": r.timestamp,
                    "session_hash": hashlib.sha256(r.session_id.encode("utf-8")).hexdigest()[:12],
                    "mode": r.mode,
                    "action": r.action,
                    "risk_category": r.risk_category,
                    "total_detect_ms": r.total_detect_ms,
                    "upstream_mode": r.upstream_mode,
                    "hit_count": r.hit_count,
                    "restore_count": r.restore_count,
                }
                for r in logs
            ]
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "contents": [
                        {"uri": uri, "mimeType": "application/json", "text": json.dumps({"logs": safe_logs}, ensure_ascii=False, indent=2)}
                    ]
                },
            }
        # MCP Resource-not-found standard error code: -32002
        return _jsonrpc_error(req_id, -32002, f"Resource not found: {uri}", {"uri": uri})

    @staticmethod
    def _extract_supplied_restore_token(args: dict[str, Any], request: Any) -> str | None:
        tok = args.get("restore_token")
        if isinstance(tok, str) and tok.strip():
            return tok.strip()
        if request is not None:
            hdr = request.headers.get("x-prismguard-restore-token")
            if hdr and hdr.strip():
                return hdr.strip()
        return None

    async def _dispatch_tool(
        self,
        req_id: Any,
        name: str,
        args: dict[str, Any],
        *,
        request: Any = None,
    ) -> dict[str, Any]:
        from app.routes.proxy_helpers import (
            acquire_vault_checked,
            apply_shadow_mode,
            namespace_session_id,
            restore_text_with_vault,
        )
        from app.routes.security import resolve_effective_mode

        pol = settings.get_policy_snapshot()
        http_client = self.rt.upstream.get_async_client()

        if name == "prism_inspect":
            text = args.get("text")
            if not isinstance(text, str) or not text.strip():
                return _jsonrpc_error(req_id, -32602, "Invalid params: 'text' must be a non-empty string")
            eff_mode = resolve_effective_mode(request, args.get("mode"), pol.mode)
            # P1-4: prism_inspect guarantees strictly 0-egress local inspection (clamp llm_skeleton -> deterministic_local)
            req_arb = args.get("arbiter_mode")
            arb: ArbiterMode | None = (
                "off"
                if req_arb == "off"
                else ("deterministic_local" if req_arb in {"deterministic_local", "llm_skeleton"} else "deterministic_local")
            )
            res, _ = await self.rt.decision.inspect_async(
                text,
                pol,
                eff_mode,
                arbiter_mode_override=arb,
                async_client=http_client,
            )
            res, shadow_would = apply_shadow_mode(res, eff_mode)
            arb_dump = res.arbiter.model_dump()
            # Zero-leak MCP invariant: hide skeleton_preview on BLOCK or un-tokenized L2 hits!
            if res.action == "BLOCK" or any(h.source == "L2_SEMANTIC" for h in res.hits):
                arb_dump["skeleton_preview"] = "[REDACTED_ON_BLOCK_OR_L2]"
            out_obj: dict[str, Any] = {
                "request_id": res.request_id,
                "action": res.action,
                "mode": res.mode,
                "risk_category": res.risk_category,
                "confidence": res.confidence,
                "hit_count": len(res.hits),
                "hit_categories": sorted({h.category for h in res.hits}),
                "hit_sources": sorted({h.source for h in res.hits}),
                "latency_ms": res.latency.model_dump(),
                "arbiter": arb_dump,
                "reason": res.safe_reason,
            }
            if eff_mode == "shadow":
                out_obj["shadow_mode"] = True
                out_obj["shadow_would_action"] = shadow_would or "PASS"
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": _ok_tool_result(out_obj),
            }

        if name == "prism_cloak":
            text = args.get("text")
            if not isinstance(text, str) or not text.strip():
                return _jsonrpc_error(req_id, -32602, "Invalid params: 'text' must be a non-empty string")
            raw_sid = str(args.get("session_id") or f"mcp_{uuid.uuid4().hex[:10]}")
            session_id = namespace_session_id(request, raw_sid)
            supplied_tok = self._extract_supplied_restore_token(args, request)
            eff_mode = resolve_effective_mode(request, args.get("mode"), pol.mode)
            req_np = args.get("numeric_profile")
            eff_np: NumericCloakProfile = (
                req_np if req_np in _VALID_NUMERIC_PROFILES else pol.numeric_cloak_profile  # type: ignore[assignment]
            )
            res, l1_out = await self.rt.decision.inspect_async(text, pol, eff_mode, async_client=http_client)
            res, shadow_would = apply_shadow_mode(res, eff_mode)
            if res.action == "BLOCK":
                await asyncio.to_thread(
                    self._audit_mcp, res, session_id, text, "[MCP BLOCKED - 0 BYTES EGRESS]", "mcp:prism_cloak"
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": _ok_tool_result(
                        {
                            "action": "BLOCK",
                            "request_id": res.request_id,
                            "risk_category": res.risk_category,
                            "egress_bytes": 0,
                            "reason": res.safe_reason,
                            "latency_ms": res.latency.model_dump(),
                        },
                        is_error=True,
                    ),
                }
            if res.action == "PASS":
                await asyncio.to_thread(
                    self._audit_mcp, res, session_id, text, text, "mcp:prism_cloak", shadow_would or None
                )
                pass_out: dict[str, Any] = {
                    "action": "PASS",
                    "session_id": session_id,
                    "cloaked_text": text,
                    "mapping_count": 0,
                    "latency_ms": res.latency.model_dump(),
                    "reason": res.safe_reason,
                }
                if eff_mode == "shadow":
                    pass_out["shadow_mode"] = True
                    pass_out["shadow_would_action"] = shadow_would or "PASS"
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": _ok_tool_result(pass_out),
                }

            try:
                vault, is_new = await asyncio.to_thread(
                    acquire_vault_checked,
                    self.rt.vaults,
                    session_id,
                    channel="mcp",
                    supplied_restore_token=supplied_tok,
                )
            except PermissionError as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": _ok_tool_result({"error": "session_unauthorized", "message": str(exc)}, is_error=True),
                }
            except ValueError as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": _ok_tool_result({"error": "cross_channel_session_blocked", "message": str(exc)}, is_error=True),
                }
            cloak_res = await asyncio.to_thread(
                self.rt.scaler.cloak_text, text, l1_out, vault, numeric_profile=eff_np, policy=pol
            )
            # Fail-Closed invariant: NEVER claim CLOAK while sending unmasked plaintext (0 mappings)!
            if len(cloak_res.mappings) == 0:
                res.action = "BLOCK"
                await asyncio.to_thread(
                    self._audit_mcp, res, session_id, text, "[MCP FAIL-CLOSED BLOCK: 0 MAPPINGS]", "mcp:prism_cloak"
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": _ok_tool_result(
                        {
                            "action": "BLOCK",
                            "request_id": res.request_id,
                            "risk_category": res.risk_category,
                            "egress_bytes": 0,
                            "reason": "检出无明确实体/量纲锚点的改写机密，无法安全保形替换，按 Fail-Closed 升级阻断（外发 0 字节）",
                            "latency_ms": res.latency.model_dump(),
                        },
                        is_error=True,
                    ),
                }

            await asyncio.to_thread(self.rt.vaults.persist, vault)
            res.latency.cloak_ms = cloak_res.cloak_ms
            res.latency.total_detect_ms = round(res.latency.total_detect_ms + cloak_res.cloak_ms, 3)
            await asyncio.to_thread(
                self._audit_mcp, res, session_id, text, cloak_res.cloaked_text, "mcp:prism_cloak"
            )
            cloak_out: dict[str, Any] = {
                "action": "CLOAK",
                "session_id": session_id,
                "cloaked_text": cloak_res.cloaked_text,
                "mapping_count": len(cloak_res.mappings),
                "cloaked_categories": sorted({m.category for m in cloak_res.mappings}),
                "active_currency_scaled": cloak_res.active_currency_scaled,
                "effective_numeric_profile": cloak_res.effective_profile,
                "magnitude_tier": cloak_res.magnitude_tier,
                "latency_ms": res.latency.model_dump(),
                "note": "Raw values stay strictly in local SQLite WAL SessionVault. Restore locally via POST /api/v1/restore with session_id (authenticated via tenant client key or local admin); restore_token is omitted from MCP tool output to prevent cloud LLM leakage.",
            }
            # V4.0 Zero-Token-Leak Default: NEVER leak restore_token into untrusted cloud LLM contexts unless explicitly opted in!
            if is_new and settings.mcp_emit_restore_token:
                cloak_out["restore_token"] = vault.restore_token
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": _ok_tool_result(cloak_out),
            }

        if name == "prism_restore":
            if not settings.mcp_allow_restore_tool:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": _ok_tool_result(
                        {
                            "error": "restore_disabled_on_mcp",
                            "message": (
                                "默认关闭 MCP prism_restore 以防云端 AI 工具将还原后的明文回传至云端上下文。"
                                "请在本地受信任终端调用 POST /api/v1/restore（携带 session_id 与 restore_token），"
                                "或仅在纯本地无云回传环境显式设置 PRISM_MCP_ALLOW_RESTORE_TOOL=true。"
                            ),
                        },
                        is_error=True,
                    ),
                }
            text = args.get("text")
            raw_restore_sid = args.get("session_id")
            restore_token = args.get("restore_token")
            if (
                not isinstance(text, str)
                or not text.strip()
                or not isinstance(raw_restore_sid, str)
                or not raw_restore_sid.strip()
                or not isinstance(restore_token, str)
                or not restore_token.strip()
            ):
                return _jsonrpc_error(
                    req_id, -32602, "Invalid params: 'text', 'session_id', and 'restore_token' must be non-empty strings"
                )
            session_id = raw_restore_sid
            restore_vault = await asyncio.to_thread(self.rt.vaults.get, session_id)
            if restore_vault is None:
                ns_sid = namespace_session_id(request, session_id)
                if ns_sid != session_id:
                    restore_vault = await asyncio.to_thread(self.rt.vaults.get, ns_sid)
            if restore_vault is None or restore_vault.channel != "mcp" or not hmac.compare_digest(restore_vault.restore_token, restore_token):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": _ok_tool_result(
                        {
                            "error": "session_unauthorized_or_not_found",
                            "message": "会话不存在、不属于 MCP 隔离命名空间或 restore_token 校验失败（已阻止跨会话保险库越权还原）",
                        },
                        is_error=True,
                    ),
                }
            restored_text, traces = await asyncio.to_thread(restore_text_with_vault, text, restore_vault)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": _ok_tool_result(
                    {
                        "session_id": session_id,
                        "restored_text": restored_text,
                        "restore_count": len(traces),
                        "traces": [t.model_dump() for t in traces],
                        "security_notice": "Restored text contains real enterprise values. Display locally ONLY; do not re-send to external cloud models.",
                    }
                ),
            }

        if name == "prism_safe_read_file":
            raw_path = args.get("path")
            if not isinstance(raw_path, str) or not raw_path.strip():
                return _jsonrpc_error(req_id, -32602, "Invalid params: 'path' must be a non-empty string")
            raw_sid = str(args.get("session_id") or f"mcpf_{uuid.uuid4().hex[:10]}")
            session_id = namespace_session_id(request, raw_sid)
            supplied_tok = self._extract_supplied_restore_token(args, request)
            eff_mode = resolve_effective_mode(request, args.get("mode"), pol.mode)
            req_np = args.get("numeric_profile")
            eff_np = (
                req_np if req_np in _VALID_NUMERIC_PROFILES else pol.numeric_cloak_profile  # type: ignore[assignment]
            )

            fname, content, err_msg = await asyncio.to_thread(_safe_open_and_read_file, raw_path)
            if fname is None:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": _ok_tool_result({"action": "BLOCK", "egress_bytes": 0, "reason": err_msg}, is_error=True),
                }

            res, l1_out = await self.rt.decision.inspect_async(content, pol, eff_mode, async_client=http_client)
            res, shadow_would = apply_shadow_mode(res, eff_mode)
            if res.action == "BLOCK":
                await asyncio.to_thread(
                    self._audit_mcp, res, session_id, f"[file:{fname}]", "[MCP FILE BLOCKED - 0 BYTES EGRESS]", "mcp:prism_safe_read_file"
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": _ok_tool_result(
                        {
                            "action": "BLOCK",
                            "file": fname,
                            "egress_bytes": 0,
                            "risk_category": res.risk_category,
                            "reason": res.safe_reason,
                            "latency_ms": res.latency.model_dump(),
                        },
                        is_error=True,
                    ),
                }

            if res.action == "CLOAK":
                try:
                    vault, is_new = await asyncio.to_thread(
                        acquire_vault_checked,
                        self.rt.vaults,
                        session_id,
                        channel="mcp",
                        supplied_restore_token=supplied_tok,
                    )
                except PermissionError as exc:
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": _ok_tool_result({"error": "session_unauthorized", "message": str(exc)}, is_error=True),
                    }
                except ValueError as exc:
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": _ok_tool_result({"error": "cross_channel_session_blocked", "message": str(exc)}, is_error=True),
                    }
                cloak_res = await asyncio.to_thread(
                    self.rt.scaler.cloak_text, content, l1_out, vault, numeric_profile=eff_np, policy=pol
                )
                if len(cloak_res.mappings) == 0:
                    res.action = "BLOCK"
                    await asyncio.to_thread(
                        self._audit_mcp, res, session_id, f"[file:{fname}]", "[MCP FILE FAIL-CLOSED BLOCK]", "mcp:prism_safe_read_file"
                    )
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": _ok_tool_result(
                            {
                                "action": "BLOCK",
                                "file": fname,
                                "egress_bytes": 0,
                                "risk_category": res.risk_category,
                                "reason": "文件含无明确替换锚点的改写商密，按 Fail-Closed 升级阻断（外发 0 字节）",
                            },
                            is_error=True,
                        ),
                    }
                await asyncio.to_thread(self.rt.vaults.persist, vault)
                res.latency.cloak_ms = cloak_res.cloak_ms
                res.latency.total_detect_ms = round(res.latency.total_detect_ms + cloak_res.cloak_ms, 3)
                await asyncio.to_thread(
                    self._audit_mcp, res, session_id, f"[file:{fname}]", cloak_res.cloaked_text[:140], "mcp:prism_safe_read_file"
                )
                file_out: dict[str, Any] = {
                    "action": "CLOAK",
                    "file": fname,
                    "session_id": session_id,
                    "cloaked_content": cloak_res.cloaked_text,
                    "mapping_count": len(cloak_res.mappings),
                    "effective_numeric_profile": cloak_res.effective_profile,
                    "magnitude_tier": cloak_res.magnitude_tier,
                    "latency_ms": res.latency.model_dump(),
                    "note": "File content conformally cloaked locally. Raw values stay strictly in local vault; restore locally via POST /api/v1/restore with tenant auth.",
                }
                if is_new and settings.mcp_emit_restore_token:
                    file_out["restore_token"] = vault.restore_token
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": _ok_tool_result(file_out),
                }

            await asyncio.to_thread(
                self._audit_mcp, res, session_id, f"[file:{fname}]", "[PASS FILE]", "mcp:prism_safe_read_file", shadow_would or None
            )
            pass_file_out: dict[str, Any] = {
                "action": "PASS",
                "file": fname,
                "session_id": session_id,
                "cloaked_content": content,
                "mapping_count": 0,
                "latency_ms": res.latency.model_dump(),
            }
            if eff_mode == "shadow":
                pass_file_out["shadow_mode"] = True
                pass_file_out["shadow_would_action"] = shadow_would or "PASS"
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": _ok_tool_result(pass_file_out),
            }

        if name == "prism_safe_ask":
            prompt = args.get("prompt")
            if not isinstance(prompt, str) or not prompt.strip():
                return _jsonrpc_error(req_id, -32602, "Invalid params: 'prompt' must be a non-empty string")
            raw_sid = str(args.get("session_id") or f"mcpa_{uuid.uuid4().hex[:10]}")
            session_id = namespace_session_id(request, raw_sid)
            supplied_tok = self._extract_supplied_restore_token(args, request)
            eff_mode = resolve_effective_mode(request, args.get("mode"), pol.mode)
            req_np = args.get("numeric_profile")
            eff_np = (
                req_np if req_np in _VALID_NUMERIC_PROFILES else pol.numeric_cloak_profile  # type: ignore[assignment]
            )
            raw_sys_prompt = args.get("system_prompt")
            sys_prompt: str = raw_sys_prompt if isinstance(raw_sys_prompt, str) else ""

            # P0-4: Inspect system_prompt & prompt independently, reuse exact L1+Arbiter outputs,
            # and enforce Fail-Closed zero-mapping check PER SEGMENT!
            seg_list = [sys_prompt, prompt]
            res, per_seg = await self.rt.decision.inspect_many_with_l1_async(
                seg_list, pol, eff_mode, async_client=http_client
            )
            res, shadow_would = apply_shadow_mode(res, eff_mode)
            if res.action == "BLOCK":
                await asyncio.to_thread(
                    self._audit_mcp, res, session_id, prompt, "[MCP ASK BLOCKED - 0 BYTES EGRESS]", "mcp:prism_safe_ask"
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": _ok_tool_result(
                        {
                            "action": "BLOCK",
                            "request_id": res.request_id,
                            "egress_bytes": 0,
                            "risk_category": res.risk_category,
                            "reason": res.safe_reason,
                        },
                        is_error=True,
                    ),
                }

            vault_for_restore = None
            vault_restore_token: str | None = None
            send_sys = sys_prompt
            send_text = prompt
            if res.action == "CLOAK":
                try:
                    vault, is_new = await asyncio.to_thread(
                        acquire_vault_checked,
                        self.rt.vaults,
                        session_id,
                        channel="mcp",
                        supplied_restore_token=supplied_tok,
                    )
                except PermissionError as exc:
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": _ok_tool_result({"error": "session_unauthorized", "message": str(exc)}, is_error=True),
                    }
                except ValueError as exc:
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": _ok_tool_result({"error": "cross_channel_session_blocked", "message": str(exc)}, is_error=True),
                    }
                if is_new:
                    vault_restore_token = vault.restore_token
                sys_res, l1_sys = per_seg[0]
                usr_res, l1_usr = per_seg[1]
                cloak_ms_total = 0.0
                if send_sys.strip() and sys_res.action == "CLOAK":
                    csys = await asyncio.to_thread(
                        self.rt.scaler.cloak_text,
                        send_sys,
                        l1_sys,
                        vault,
                        numeric_profile=eff_np,
                        append_delegation_brief=False,
                        policy=pol,
                    )
                    if len(csys.mappings) == 0:
                        res.action = "BLOCK"
                        await asyncio.to_thread(
                            self._audit_mcp, res, session_id, prompt, "[MCP ASK SYS FAIL-CLOSED BLOCK]", "mcp:prism_safe_ask"
                        )
                        return {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": _ok_tool_result(
                                {
                                    "action": "BLOCK",
                                    "request_id": res.request_id,
                                    "egress_bytes": 0,
                                    "risk_category": sys_res.risk_category,
                                    "reason": "system_prompt 含无明确替换锚点的改写商密，按 Fail-Closed 阻断外发（0 字节）",
                                },
                                is_error=True,
                            ),
                        }
                    send_sys = csys.cloaked_text
                    cloak_ms_total += csys.cloak_ms
                if usr_res.action == "CLOAK":
                    cusr = await asyncio.to_thread(
                        self.rt.scaler.cloak_text, prompt, l1_usr, vault, numeric_profile=eff_np, policy=pol
                    )
                    if len(cusr.mappings) == 0:
                        res.action = "BLOCK"
                        await asyncio.to_thread(
                            self._audit_mcp, res, session_id, prompt, "[MCP ASK PROMPT FAIL-CLOSED BLOCK]", "mcp:prism_safe_ask"
                        )
                        return {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": _ok_tool_result(
                                {
                                    "action": "BLOCK",
                                    "request_id": res.request_id,
                                    "egress_bytes": 0,
                                    "risk_category": usr_res.risk_category,
                                    "reason": "prompt 含无明确替换锚点的改写商密，按 Fail-Closed 阻断外发（0 字节）",
                                },
                                is_error=True,
                            ),
                        }
                    send_text = cusr.cloaked_text
                    cloak_ms_total += cusr.cloak_ms

                await asyncio.to_thread(self.rt.vaults.persist, vault)
                res.latency.cloak_ms = round(cloak_ms_total, 3)
                res.latency.total_detect_ms = round(res.latency.total_detect_ms + cloak_ms_total, 3)
                vault_for_restore = vault

            messages: list[dict[str, Any]] = []
            if send_sys.strip():
                messages.append({"role": "system", "content": send_sys})
            messages.append({"role": "user", "content": send_text})

            eff_up = self.rt.upstream.effective_mode()
            await asyncio.to_thread(
                self._audit_mcp, res, session_id, prompt, send_text, f"mcp:{eff_up}", shadow_would or None
            )
            raw_reply = await self.rt.upstream.complete_chat(messages, session_id=session_id)
            restore_count = 0
            restored_in_mcp = False
            # P0-2 Zero-Leak MCP: Do NOT echo restored real enterprise secrets back into cloud MCP host tool_result
            # unless operator explicitly opts in for local-only harnesses (PRISM_MCP_ALLOW_SAFE_ASK_RESTORE=true).
            if vault_for_restore is not None and settings.mcp_allow_safe_ask_restore:
                final_reply, traces = await asyncio.to_thread(restore_text_with_vault, raw_reply, vault_for_restore)
                restore_count = len(traces)
                restored_in_mcp = True
                if restore_count:
                    await asyncio.to_thread(self.rt.audit.update_restore_count, res.request_id, restore_count)
            else:
                final_reply = raw_reply

            payload_out: dict[str, Any] = {
                "action": res.action,
                "session_id": session_id,
                "request_id": res.request_id,
                "upstream_mode": eff_up,
                "detect_ms": res.latency.total_detect_ms,
                "restore_count": restore_count,
                "restored_locally_in_mcp": restored_in_mcp,
                "answer": final_reply,
                "security_notice": (
                    "Restored locally (PRISM_MCP_ALLOW_SAFE_ASK_RESTORE=true). Do not forward externally."
                    if restored_in_mcp
                    else "Answer stays conformally cloaked for MCP zero-leak safety. Restore locally via POST /api/v1/restore with session_id and local/tenant auth."
                ),
            }
            if vault_restore_token is not None and settings.mcp_emit_restore_token:
                payload_out["restore_token"] = vault_restore_token
            if eff_mode == "shadow":
                payload_out["shadow_mode"] = True
                payload_out["shadow_would_action"] = shadow_would or "PASS"
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": _ok_tool_result(payload_out),
            }

        # Per MCP 2025-03-26 spec: unknown tool returns JSON-RPC -32602 Invalid Params
        return _jsonrpc_error(req_id, -32602, f"Unknown tool: {name}")

    def _audit_mcp(
        self,
        res,
        session_id: str,
        prompt_preview: str,
        cloaked_preview: str,
        channel: str,
        shadow_would_action: str | None = None,
    ) -> None:
        from app.routes.proxy_helpers import audit_record_safe

        audit_record_safe(
            self.rt.audit,
            req_id=res.request_id,
            session_id=session_id,
            mode=res.mode,
            action=res.action,
            risk_category=res.risk_category,
            l1_ms=res.latency.l1_ms,
            l2_ms=res.latency.l2_ms,
            cloak_ms=res.latency.cloak_ms,
            total_detect_ms=res.latency.total_detect_ms,
            upstream_mode=channel,
            prompt_preview=prompt_preview,
            cloaked_preview=cloaked_preview,
            hits_summary=[h.model_dump() for h in res.hits],
            shadow_would_action=shadow_would_action,
        )


async def run_stdio_server() -> None:
    """Run PrismGuard as a hardened local UTF-8 stdio MCP Server (OS FD 1 isolated, LF framing, batch-safe)."""
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")

    # P2-2: Isolate OS file descriptor 1 so native C/C++ libs (ONNXRuntime/spaCy) cannot corrupt JSON-RPC stdout!
    sys.stdout.flush()
    proto_fd = os.dup(1)
    os.dup2(2, 1)
    proto_out = os.fdopen(proto_fd, "w", encoding="utf-8", errors="replace", newline="\n", buffering=1)
    sys.stdout = sys.stderr

    from app.runtime import get_runtime

    rt = get_runtime()
    await rt.upstream.startup()
    dispatcher = PrismMCPDispatcher(rt)
    sys.stderr.write("[PrismGuard MCP] stdio server ready (protocol 2025-03-26, OS FD1 UTF-8 LF isolated)\n")
    sys.stderr.flush()

    loop = asyncio.get_running_loop()
    try:
        while True:
            line = await loop.run_in_executor(None, sys.stdin.readline)
            if not line:
                break
            stripped = line.strip()
            if not stripped:
                continue
            try:
                payload = json.loads(stripped)
            except json.JSONDecodeError as exc:
                err = _jsonrpc_error(None, -32700, f"Parse error: {exc}")
                proto_out.write(json.dumps(err, ensure_ascii=False) + "\n")
                proto_out.flush()
                continue

            if isinstance(payload, list):
                if not payload:
                    proto_out.write(json.dumps(_jsonrpc_error(None, -32600, "Empty batch"), ensure_ascii=False) + "\n")
                    proto_out.flush()
                    continue
                if len(payload) > MAX_STDIO_BATCH_SIZE:
                    proto_out.write(
                        json.dumps(
                            _jsonrpc_error(
                                None,
                                -32600,
                                f"Batch size {len(payload)} exceeds maximum {MAX_STDIO_BATCH_SIZE}",
                            ),
                            ensure_ascii=False,
                        )
                        + "\n"
                    )
                    proto_out.flush()
                    continue
                responses: list[dict[str, Any]] = []
                for item in payload:
                    try:
                        r = await dispatcher.handle_message(item)
                    except Exception as exc:
                        rid = item.get("id") if isinstance(item, dict) else None
                        r = _jsonrpc_error(rid, -32603, f"Internal server error: {type(exc).__name__}") if rid is not None else None
                    if r is not None:
                        responses.append(r)
                if responses:
                    proto_out.write(json.dumps(responses, ensure_ascii=False) + "\n")
                    proto_out.flush()
                continue

            try:
                resp = await dispatcher.handle_message(payload)
            except Exception as exc:
                req_id = payload.get("id") if isinstance(payload, dict) else None
                sys.stderr.write(f"[PrismGuard MCP] internal error: {type(exc).__name__}: {exc}\n")
                sys.stderr.flush()
                resp = _jsonrpc_error(req_id, -32603, f"Internal server error: {type(exc).__name__}") if req_id is not None else None

            if resp is not None:
                proto_out.write(json.dumps(resp, ensure_ascii=False) + "\n")
                proto_out.flush()
    finally:
        try:
            proto_out.close()
        except Exception:
            pass
        await rt.upstream.shutdown()


if __name__ == "__main__":
    asyncio.run(run_stdio_server())
