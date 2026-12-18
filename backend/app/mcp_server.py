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
import sys
import uuid
from typing import TYPE_CHECKING, Any

from app.cloak.vault import SessionVault
from app.config import APP_VERSION, settings
from app.mcp_catalog import (
    ALLOWED_SAFE_EXTENSIONS,
    DENIED_MULTI_SUFFIXES,
    DENIED_SUBSTRINGS,
    MAX_SAFE_FILE_BYTES,
    MAX_STDIO_BATCH_SIZE,
    MCP_PROTOCOL_VERSION,
    MCP_RESOURCES,
    MCP_SUPPORTED_VERSIONS,
    MCP_TOOLS,
    _UNIFIED_SAFE_FILE_ERROR,
    _safe_open_and_read_file,
)
from app.schemas import ArbiterMode, NumericCloakProfile

_VALID_NUMERIC_PROFILES = {"auto_intent", "wide_anonymous", "same_magnitude", "tier_symbolic"}

if TYPE_CHECKING:
    from app.runtime import GatewayRuntime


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


def _jsonrpc_tool_ok(req_id: Any, payload: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": _ok_tool_result(payload, is_error=is_error)}


def _resolve_mcp_numeric_profile(args: dict[str, Any], pol: Any) -> NumericCloakProfile:
    req_np = args.get("numeric_profile")
    return req_np if req_np in _VALID_NUMERIC_PROFILES else pol.numeric_cloak_profile  # type: ignore[return-value]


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

    async def _acquire_mcp_vault_or_error(
        self,
        req_id: Any,
        session_id: str,
        supplied_tok: str | None,
    ) -> tuple[SessionVault | None, bool, dict[str, Any] | None]:
        from app.routes.proxy_helpers import acquire_vault_checked

        try:
            vault, is_new = await asyncio.to_thread(
                acquire_vault_checked,
                self.rt.vaults,
                session_id,
                channel="mcp",
                supplied_restore_token=supplied_tok,
            )
            return vault, is_new, None
        except PermissionError as exc:
            return None, False, _jsonrpc_tool_ok(
                req_id, {"error": "session_unauthorized", "message": str(exc)}, is_error=True
            )
        except ValueError as exc:
            return None, False, _jsonrpc_tool_ok(
                req_id, {"error": "cross_channel_session_blocked", "message": str(exc)}, is_error=True
            )

    async def _tool_inspect(
        self,
        req_id: Any,
        args: dict[str, Any],
        *,
        pol: Any,
        http_client: Any,
        request: Any,
    ) -> dict[str, Any]:
        from app.routes.proxy_helpers import apply_shadow_mode
        from app.routes.security import resolve_effective_mode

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
        return _jsonrpc_tool_ok(req_id, out_obj)

    async def _tool_cloak(
        self,
        req_id: Any,
        args: dict[str, Any],
        *,
        pol: Any,
        http_client: Any,
        request: Any,
    ) -> dict[str, Any]:
        from app.routes.proxy_helpers import apply_shadow_mode, namespace_session_id
        from app.routes.security import resolve_effective_mode

        text = args.get("text")
        if not isinstance(text, str) or not text.strip():
            return _jsonrpc_error(req_id, -32602, "Invalid params: 'text' must be a non-empty string")
        raw_sid = str(args.get("session_id") or f"mcp_{uuid.uuid4().hex[:10]}")
        session_id = namespace_session_id(request, raw_sid)
        supplied_tok = self._extract_supplied_restore_token(args, request)
        eff_mode = resolve_effective_mode(request, args.get("mode"), pol.mode)
        eff_np = _resolve_mcp_numeric_profile(args, pol)

        res, l1_out = await self.rt.decision.inspect_async(text, pol, eff_mode, async_client=http_client)
        res, shadow_would = apply_shadow_mode(res, eff_mode)
        if res.action == "BLOCK":
            await asyncio.to_thread(
                self._audit_mcp, res, session_id, text, "[MCP BLOCKED - 0 BYTES EGRESS]", "mcp:prism_cloak"
            )
            return _jsonrpc_tool_ok(
                req_id,
                {
                    "action": "BLOCK",
                    "request_id": res.request_id,
                    "risk_category": res.risk_category,
                    "egress_bytes": 0,
                    "reason": res.safe_reason,
                    "latency_ms": res.latency.model_dump(),
                },
                is_error=True,
            )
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
            return _jsonrpc_tool_ok(req_id, pass_out)

        vault, is_new, err_resp = await self._acquire_mcp_vault_or_error(req_id, session_id, supplied_tok)
        if err_resp is not None or vault is None:
            return err_resp or _jsonrpc_error(req_id, -32603, "Failed to acquire session vault")

        async def render(vault: SessionVault) -> Any:
            cloak_res = await asyncio.to_thread(
                self.rt.scaler.cloak_text, text, l1_out, vault, numeric_profile=eff_np, policy=pol
            )
            if not cloak_res.mappings:
                return cloak_res
            remaps = await asyncio.to_thread(self.rt.vaults.persist, vault)
            if remaps:
                from app.cloak.vault import apply_alias_remaps_to_text

                cloak_res.cloaked_text = apply_alias_remaps_to_text(cloak_res.cloaked_text, remaps)
            return cloak_res

        vault, cloak_res = await self.rt.vaults.render_with_retry(vault, render)
        # Fail-Closed invariant: NEVER claim CLOAK while sending unmasked plaintext (0 mappings)!
        if len(cloak_res.mappings) == 0:
            res.action = "BLOCK"
            await asyncio.to_thread(
                self._audit_mcp, res, session_id, text, "[MCP FAIL-CLOSED BLOCK: 0 MAPPINGS]", "mcp:prism_cloak"
            )
            return _jsonrpc_tool_ok(
                req_id,
                {
                    "action": "BLOCK",
                    "request_id": res.request_id,
                    "risk_category": res.risk_category,
                    "egress_bytes": 0,
                    "reason": "检出无明确实体/量纲锚点的改写机密，无法安全保形替换，按 Fail-Closed 升级阻断（外发 0 字节）",
                    "latency_ms": res.latency.model_dump(),
                },
                is_error=True,
            )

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
        return _jsonrpc_tool_ok(req_id, cloak_out)

    async def _tool_restore(self, req_id: Any, args: dict[str, Any], *, request: Any) -> dict[str, Any]:
        from app.routes.proxy_helpers import namespace_session_id, restore_text_with_vault

        if not settings.mcp_allow_restore_tool:
            return _jsonrpc_tool_ok(
                req_id,
                {
                    "error": "restore_disabled_on_mcp",
                    "message": (
                        "默认关闭 MCP prism_restore 以防云端 AI 工具将还原后的明文回传至云端上下文。"
                        "请在本地受信任终端调用 POST /api/v1/restore（携带 session_id 与 restore_token），"
                        "或仅在纯本地无云回传环境显式设置 PRISM_MCP_ALLOW_RESTORE_TOOL=true。"
                    ),
                },
                is_error=True,
            )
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
            return _jsonrpc_tool_ok(
                req_id,
                {
                    "error": "session_unauthorized_or_not_found",
                    "message": "会话不存在、不属于 MCP 隔离命名空间或 restore_token 校验失败（已阻止跨会话保险库越权还原）",
                },
                is_error=True,
            )
        restored_text, traces = await asyncio.to_thread(restore_text_with_vault, text, restore_vault)
        return _jsonrpc_tool_ok(
            req_id,
            {
                "session_id": session_id,
                "restored_text": restored_text,
                "restore_count": len(traces),
                "traces": [t.model_dump() for t in traces],
                "security_notice": "Restored text contains real enterprise values. Display locally ONLY; do not re-send to external cloud models.",
            },
        )

    async def _tool_safe_read_file(
        self,
        req_id: Any,
        args: dict[str, Any],
        *,
        pol: Any,
        http_client: Any,
        request: Any,
    ) -> dict[str, Any]:
        from app.routes.proxy_helpers import apply_shadow_mode, namespace_session_id
        from app.routes.security import resolve_effective_mode

        raw_path = args.get("path")
        if not isinstance(raw_path, str) or not raw_path.strip():
            return _jsonrpc_error(req_id, -32602, "Invalid params: 'path' must be a non-empty string")
        raw_sid = str(args.get("session_id") or f"mcpf_{uuid.uuid4().hex[:10]}")
        session_id = namespace_session_id(request, raw_sid)
        supplied_tok = self._extract_supplied_restore_token(args, request)
        eff_mode = resolve_effective_mode(request, args.get("mode"), pol.mode)
        eff_np = _resolve_mcp_numeric_profile(args, pol)

        fname, content, err_msg = await asyncio.to_thread(_safe_open_and_read_file, raw_path)
        if fname is None:
            return _jsonrpc_tool_ok(req_id, {"action": "BLOCK", "egress_bytes": 0, "reason": err_msg}, is_error=True)

        res, l1_out = await self.rt.decision.inspect_async(content, pol, eff_mode, async_client=http_client)
        res, shadow_would = apply_shadow_mode(res, eff_mode)
        if res.action == "BLOCK":
            await asyncio.to_thread(
                self._audit_mcp, res, session_id, f"[file:{fname}]", "[MCP FILE BLOCKED - 0 BYTES EGRESS]", "mcp:prism_safe_read_file"
            )
            return _jsonrpc_tool_ok(
                req_id,
                {
                    "action": "BLOCK",
                    "file": fname,
                    "egress_bytes": 0,
                    "risk_category": res.risk_category,
                    "reason": res.safe_reason,
                    "latency_ms": res.latency.model_dump(),
                },
                is_error=True,
            )

        if res.action == "CLOAK":
            vault, is_new, err_resp = await self._acquire_mcp_vault_or_error(req_id, session_id, supplied_tok)
            if err_resp is not None or vault is None:
                return err_resp or _jsonrpc_error(req_id, -32603, "Failed to acquire session vault")
            async def render(vault: SessionVault) -> Any:
                cloak_res = await asyncio.to_thread(
                    self.rt.scaler.cloak_text, content, l1_out, vault, numeric_profile=eff_np, policy=pol
                )
                if not cloak_res.mappings:
                    return cloak_res
                remaps = await asyncio.to_thread(self.rt.vaults.persist, vault)
                if remaps:
                    from app.cloak.vault import apply_alias_remaps_to_text

                    cloak_res.cloaked_text = apply_alias_remaps_to_text(cloak_res.cloaked_text, remaps)
                return cloak_res

            vault, cloak_res = await self.rt.vaults.render_with_retry(vault, render)
            if len(cloak_res.mappings) == 0:
                res.action = "BLOCK"
                await asyncio.to_thread(
                    self._audit_mcp, res, session_id, f"[file:{fname}]", "[MCP FILE FAIL-CLOSED BLOCK]", "mcp:prism_safe_read_file"
                )
                return _jsonrpc_tool_ok(
                    req_id,
                    {
                        "action": "BLOCK",
                        "file": fname,
                        "egress_bytes": 0,
                        "risk_category": res.risk_category,
                        "reason": "文件含无明确替换锚点的改写商密，按 Fail-Closed 升级阻断（外发 0 字节）",
                    },
                    is_error=True,
                )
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
            return _jsonrpc_tool_ok(req_id, file_out)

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
        return _jsonrpc_tool_ok(req_id, pass_file_out)

    async def _cloak_safe_ask_segments(
        self,
        *,
        req_id: Any,
        res: Any,
        per_seg: list[tuple[Any, Any]],
        session_id: str,
        sys_prompt: str,
        prompt: str,
        vault: Any,
        eff_np: NumericCloakProfile,
        pol: Any,
    ) -> tuple[str, str, dict[str, Any] | None]:
        send_sys = sys_prompt
        send_text = prompt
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
                return send_sys, send_text, _jsonrpc_tool_ok(
                    req_id,
                    {
                        "action": "BLOCK",
                        "request_id": res.request_id,
                        "egress_bytes": 0,
                        "risk_category": sys_res.risk_category,
                        "reason": "system_prompt 含无明确替换锚点的改写商密，按 Fail-Closed 阻断外发（0 字节）",
                    },
                    is_error=True,
                )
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
                return send_sys, send_text, _jsonrpc_tool_ok(
                    req_id,
                    {
                        "action": "BLOCK",
                        "request_id": res.request_id,
                        "egress_bytes": 0,
                        "risk_category": usr_res.risk_category,
                        "reason": "prompt 含无明确替换锚点的改写商密，按 Fail-Closed 阻断外发（0 字节）",
                    },
                    is_error=True,
                )
            send_text = cusr.cloaked_text
            cloak_ms_total += cusr.cloak_ms

        remaps = await asyncio.to_thread(self.rt.vaults.persist, vault)
        if remaps:
            from app.cloak.vault import apply_alias_remaps_to_text

            send_sys = apply_alias_remaps_to_text(send_sys, remaps)
            send_text = apply_alias_remaps_to_text(send_text, remaps)
        res.latency.cloak_ms = round(cloak_ms_total, 3)
        res.latency.total_detect_ms = round(res.latency.total_detect_ms + cloak_ms_total, 3)
        return send_sys, send_text, None

    async def _tool_safe_ask(
        self,
        req_id: Any,
        args: dict[str, Any],
        *,
        pol: Any,
        http_client: Any,
        request: Any,
    ) -> dict[str, Any]:
        from app.routes.proxy_helpers import apply_shadow_mode, namespace_session_id, restore_text_with_vault
        from app.routes.security import resolve_effective_mode

        prompt = args.get("prompt")
        if not isinstance(prompt, str) or not prompt.strip():
            return _jsonrpc_error(req_id, -32602, "Invalid params: 'prompt' must be a non-empty string")
        raw_sid = str(args.get("session_id") or f"mcpa_{uuid.uuid4().hex[:10]}")
        session_id = namespace_session_id(request, raw_sid)
        supplied_tok = self._extract_supplied_restore_token(args, request)
        eff_mode = resolve_effective_mode(request, args.get("mode"), pol.mode)
        eff_np = _resolve_mcp_numeric_profile(args, pol)
        raw_sys_prompt = args.get("system_prompt")
        sys_prompt: str = raw_sys_prompt if isinstance(raw_sys_prompt, str) else ""

        # P0-4: Inspect system_prompt & prompt independently, reuse exact L1+Arbiter outputs,
        # and enforce Fail-Closed zero-mapping check PER SEGMENT!
        res, per_seg = await self.rt.decision.inspect_many_with_l1_async(
            [sys_prompt, prompt], pol, eff_mode, async_client=http_client
        )
        res, shadow_would = apply_shadow_mode(res, eff_mode)
        if res.action == "BLOCK":
            await asyncio.to_thread(
                self._audit_mcp, res, session_id, prompt, "[MCP ASK BLOCKED - 0 BYTES EGRESS]", "mcp:prism_safe_ask"
            )
            return _jsonrpc_tool_ok(
                req_id,
                {
                    "action": "BLOCK",
                    "request_id": res.request_id,
                    "egress_bytes": 0,
                    "risk_category": res.risk_category,
                    "reason": res.safe_reason,
                },
                is_error=True,
            )

        vault_for_restore = None
        vault_restore_token: str | None = None
        send_sys = sys_prompt
        send_text = prompt
        if res.action == "CLOAK":
            vault, is_new, err_resp = await self._acquire_mcp_vault_or_error(req_id, session_id, supplied_tok)
            if err_resp is not None or vault is None:
                return err_resp or _jsonrpc_error(req_id, -32603, "Failed to acquire session vault")
            if is_new:
                vault_restore_token = vault.restore_token
            async def render(vault: SessionVault) -> tuple[str, str, Any]:
                return await self._cloak_safe_ask_segments(
                    req_id=req_id,
                    res=res,
                    per_seg=per_seg,
                    session_id=session_id,
                    sys_prompt=sys_prompt,
                    prompt=prompt,
                    vault=vault,
                    eff_np=eff_np,
                    pol=pol,
                )

            vault, rendered = await self.rt.vaults.render_with_retry(vault, render)
            send_sys, send_text, blk_resp = rendered
            if blk_resp is not None:
                return blk_resp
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
        return _jsonrpc_tool_ok(req_id, payload_out)

    async def _dispatch_tool(
        self,
        req_id: Any,
        name: str,
        args: dict[str, Any],
        *,
        request: Any = None,
    ) -> dict[str, Any]:
        pol = settings.get_policy_snapshot()
        http_client = self.rt.upstream.get_async_client()

        if name == "prism_inspect":
            return await self._tool_inspect(req_id, args, pol=pol, http_client=http_client, request=request)
        if name == "prism_cloak":
            return await self._tool_cloak(req_id, args, pol=pol, http_client=http_client, request=request)
        if name == "prism_restore":
            return await self._tool_restore(req_id, args, request=request)
        if name == "prism_safe_read_file":
            return await self._tool_safe_read_file(req_id, args, pol=pol, http_client=http_client, request=request)
        if name == "prism_safe_ask":
            return await self._tool_safe_ask(req_id, args, pol=pol, http_client=http_client, request=request)

        # Per MCP 2025-03-26 spec: unknown tool returns JSON-RPC -32602 Invalid Params
        return _jsonrpc_error(req_id, -32602, f"Unknown tool: {name}")

    def _audit_mcp(
        self,
        res: Any,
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


__all__ = [
    "ALLOWED_SAFE_EXTENSIONS",
    "DENIED_MULTI_SUFFIXES",
    "DENIED_SUBSTRINGS",
    "MAX_SAFE_FILE_BYTES",
    "MAX_STDIO_BATCH_SIZE",
    "MCP_PROTOCOL_VERSION",
    "MCP_RESOURCES",
    "MCP_SUPPORTED_VERSIONS",
    "MCP_TOOLS",
    "PrismMCPDispatcher",
    "_UNIFIED_SAFE_FILE_ERROR",
    "_jsonrpc_error",
    "_ok_tool_result",
    "_safe_open_and_read_file",
    "run_stdio_server",
]


if __name__ == "__main__":
    asyncio.run(run_stdio_server())
