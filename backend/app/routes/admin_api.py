"""Admin, Auth Status, Health/Readiness, Policy-as-Code, Public Entities, V4.0 Observability, KB, Audit & Metrics APIs."""

from __future__ import annotations

import asyncio
import csv
import io
import json
import sqlite3
import sys
import time
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import APIRouter, Body, Depends, File, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from app.config import (
    APP_VERSION,
    BENCHMARKS_DIR,
    BUILD_SHA,
    DEMO_DIR,
    REPO_ROOT,
    PolicyPersistenceError,
    RuntimePolicy,
    settings,
)
from app.mcp_server import MCP_PROTOCOL_VERSION, MCP_RESOURCES, MCP_TOOLS
from app.routes.security import (
    MAX_KB_UPLOAD_BYTES,
    _read_upload_bounded,
    enforce_rate_limit,
    get_auth_status,
    is_loopback_client,
    is_valid_admin_token,
    verify_admin_request,
    verify_non_loopback_read_auth,
)
from app.runtime import GatewayRuntime, require_runtime
from app.schemas import KBCreateRequest, PolicyUpdateRequest

router = APIRouter()


class PublicEntityCreateRequest(BaseModel):
    entity: str = Field(..., min_length=1, max_length=160)


class RulePackOverlayRequest(BaseModel):
    yaml_text: str = Field(..., min_length=1, max_length=524_288)
    filename: str = Field(default="custom_overlay.yaml", max_length=120)


def _probe_sqlite_writable(
    db_path: Path | None,
    table_query: str,
    *,
    expected_configured: bool = False,
    synchronous: str = "NORMAL",
) -> bool:
    if db_path is None:
        return not expected_configured
    sync_mode = "FULL" if str(synchronous).upper() == "FULL" else "NORMAL"
    with closing(sqlite3.connect(str(db_path), timeout=3.0, isolation_level=None)) as conn:
        conn.execute("PRAGMA busy_timeout=3000;")
        conn.execute(f"PRAGMA synchronous={sync_mode};")
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS _readyz_probe (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    ts REAL NOT NULL
                )
                """
            )
            conn.execute(
                """
                INSERT INTO _readyz_probe (id, ts) VALUES (1, ?)
                ON CONFLICT(id) DO UPDATE SET ts = excluded.ts
                """,
                (time.time(),),
            )
            conn.execute(table_query).fetchone()
            conn.execute("COMMIT")
            return True
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise


def _resolve_demo_video() -> Path:
    for name in (
        "PrismGuard_V40_Demo.mp4",
        "PrismGuard_V35_Demo.mp4",
        "PrismGuard_V33_Demo.mp4",
        "PrismGuard_V31_Demo.mp4",
    ):
        cand = DEMO_DIR / name
        if cand.is_file():
            return cand
    return DEMO_DIR / "PrismGuard_V40_Demo.mp4"


def _resolve_demo_transcript() -> Path:
    for name in (
        "PrismGuard_V40_Demo_Transcript.json",
        "PrismGuard_V35_Demo_Transcript.json",
        "PrismGuard_V33_Demo_Transcript.json",
        "PrismGuard_V31_Demo_Transcript.json",
    ):
        cand = DEMO_DIR / name
        if cand.is_file():
            return cand
    return DEMO_DIR / "PrismGuard_V40_Demo_Transcript.json"


def _prom_escape(val: str) -> str:
    return val.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _sanitize_origin_override(raw_origin: str | None, fallback_base: str) -> str:
    if not raw_origin:
        return fallback_base
    p = urlparse(raw_origin.strip())
    if p.scheme in {"http", "https"} and p.netloc:
        return f"{p.scheme}://{p.netloc}".rstrip("/")
    return fallback_base


def _normalize_os(raw_os: str | None, user_agent: str) -> str:
    val = (raw_os or "").strip().lower()
    if val in {"macos", "darwin", "mac"}:
        return "macos"
    if val in {"windows", "win", "win32"}:
        return "windows"
    if val in {"linux", "ubuntu", "debian"}:
        return "linux"
    ua = (user_agent or "").lower()
    if "windows" in ua:
        return "windows"
    if "mac os" in ua or "macintosh" in ua:
        return "macos"
    return "linux"


def _is_container_path(p: Path) -> bool:
    s = str(p).replace("\\", "/")
    return s == "/app" or s.startswith("/app/")


# ---------------------------------------------------------------------------
# Auth Status, Liveness/Readiness, Health, Demo Video, Policy & Engine Status
# ---------------------------------------------------------------------------


@router.get("/api/auth/status")
def api_auth_status(request: Request) -> dict[str, bool]:
    """Return frontend-facing authentication state (never exposes secrets)."""
    return get_auth_status(request)


@router.get("/healthz")
def healthz() -> dict[str, Any]:
    """Lightweight Kubernetes/Docker liveness probe."""
    return {
        "status": "ok",
        "service": "PrismGuard Gateway",
        "version": APP_VERSION,
        "build_sha": BUILD_SHA,
    }


async def _safe_probe(fn: Any, *args: Any, **kwargs: Any) -> bool:
    try:
        return bool(await asyncio.to_thread(fn, *args, **kwargs))
    except Exception:
        return False


@router.get("/readyz")
async def readyz(request: Request):
    """Kubernetes/Docker readiness probe verifying runtime, real SQLite disk writability, KB, Vault, Audit, and L2."""
    checks: dict[str, Any] = {}
    try:
        rt = require_runtime(request)
        rt_settings = rt.settings
        kb_count = len(await asyncio.to_thread(rt.kb.list_entries))
        checks["kb_loaded"] = kb_count > 0
        checks["kb_entries"] = kb_count

        # Probe real SQLite disk readability & writability across Audit, Vault, and Policy databases!
        audit_probe_fn = getattr(rt.audit, "probe_writable", None)
        if callable(audit_probe_fn):
            checks["audit_sqlite_writable"] = await _safe_probe(audit_probe_fn)
        else:
            checks["audit_sqlite_writable"] = await _safe_probe(
                _probe_sqlite_writable,
                getattr(rt.audit, "db_path", None),
                "SELECT COUNT(*) FROM audit_logs",
                expected_configured=True,
            )
        checks["audit_ready"] = bool(rt.audit is not None and checks["audit_sqlite_writable"])

        vault_db = getattr(rt.vaults, "_shared_db", None)
        checks["vault_sqlite_writable"] = await _safe_probe(
            _probe_sqlite_writable,
            vault_db,
            "SELECT COUNT(*) FROM shared_vaults",
            expected_configured=False,
        )
        checks["vault_ready"] = bool(rt.vaults is not None and checks["vault_sqlite_writable"])

        policy_probe_fn = getattr(rt_settings, "probe_policy_ready", None)
        if callable(policy_probe_fn):
            pol_ok, pol_detail = await asyncio.to_thread(policy_probe_fn)
            checks["policy_sqlite_writable"] = bool(pol_ok)
            checks["policy_valid"] = bool(pol_detail.get("valid_policy", False))
            checks["policy_version"] = int(pol_detail.get("version", 0)) if pol_ok else int(getattr(rt_settings, "_policy_version", 0))
            if pol_detail.get("digest"):
                checks["policy_digest"] = str(pol_detail["digest"])
            if not pol_ok and pol_detail.get("error"):
                checks["policy_error"] = str(pol_detail["error"])
        else:
            policy_db = getattr(rt_settings, "_policy_db_path", None)
            policy_cfg = bool(getattr(rt_settings, "_policy_db_configured", policy_db is not None))
            checks["policy_sqlite_writable"] = await _safe_probe(
                _probe_sqlite_writable,
                policy_db,
                "SELECT version FROM policy_meta WHERE id = 1",
                expected_configured=policy_cfg,
                synchronous="FULL",
            )
            checks["policy_valid"] = bool(checks["policy_sqlite_writable"])

        # Refresh snapshot AFTER policy probe so mode/version reflect latest recovered state
        snap_fn = getattr(rt_settings, "get_policy_snapshot_with_meta", None)
        if callable(snap_fn):
            pol_snap = snap_fn()
            pol = pol_snap.policy
            pol_ver = pol_snap.version
            pol_digest = pol_snap.digest
        else:
            pol = rt_settings.get_policy_snapshot()
            pol_ver = int(getattr(rt_settings, "_policy_version", 0))
            pol_digest = str(getattr(rt_settings, "_policy_digest", ""))

        if pol.l2_enabled:
            l2_session = getattr(rt.l2, "_session", None)
            checks["l2_onnx_ready"] = l2_session is not None
        else:
            checks["l2_onnx_ready"] = True

        all_ok = bool(
            checks["kb_loaded"]
            and checks["vault_ready"]
            and checks["audit_ready"]
            and checks["policy_sqlite_writable"]
            and checks["policy_valid"]
            and checks["l2_onnx_ready"]
        )
        if not all_ok:
            return JSONResponse(status_code=503, content={"status": "not_ready", "checks": checks})
        return {
            "status": "ready",
            "version": APP_VERSION,
            "build_sha": BUILD_SHA,
            "mode": pol.mode,
            "policy_version": pol_ver,
            "policy_digest": pol_digest,
            "checks": checks,
        }
    except Exception as exc:
        return JSONResponse(
            status_code=503,
            content={"status": "not_ready", "error": type(exc).__name__, "checks": checks},
        )


@router.get("/health")
@router.get("/api/health")
@router.get("/api/v1/health")
def health(rt: GatewayRuntime = Depends(require_runtime)) -> dict[str, Any]:
    pol = settings.get_policy_snapshot()
    demo_file = _resolve_demo_video()
    return {
        "status": "ok",
        "service": "PrismGuard Gateway",
        "version": APP_VERSION,
        "build_sha": BUILD_SHA,
        "mode": pol.mode,
        "upstream_effective_mode": rt.upstream.effective_mode(),
        "kb_entries": len(rt.kb.list_entries()),
        "active_sessions": rt.vaults.active_count(),
        "protocols": [
            "openai:/v1/chat/completions",
            "openai:/v1/responses",
            "openai:/v1/embeddings",
            "anthropic:/v1/messages",
            "anthropic:/v1/messages/count_tokens",
            "mcp:/mcp",
            "files:/api/v1/files/cloak",
        ],
        "oss_ner_backend": pol.oss_ner_backend,
        "arbiter_mode": pol.arbiter_mode,
        "numeric_cloak_profile": pol.numeric_cloak_profile,
        "multimodal_image_guard": pol.multimodal_image_guard,
        "conformal_risk_alpha": pol.conformal_risk_alpha,
        "cross_session_budget_limit": pol.cross_session_budget_limit,
        "fpe_enabled": pol.fpe_enabled,
        "file_gateway": True,
        "smuggling_encryption_guard": True,
        "demo_video_available": demo_file.is_file(),
    }


@router.get("/demo/prismguard-v40-demo.mp4")
@router.get("/demo/prismguard-v35-demo.mp4")
@router.get("/demo/prismguard-v33-demo.mp4")
@router.get("/demo/prismguard-v31-demo.mp4")
@router.get("/api/v1/demo-video")
def serve_demo_video():
    demo_file = _resolve_demo_video()
    if not demo_file.is_file():
        raise HTTPException(status_code=404, detail="Demo video not available")
    return FileResponse(
        path=str(demo_file),
        media_type="video/mp4",
        filename=demo_file.name,
        headers={"Cache-Control": "public, max-age=3600"},
    )


@router.get("/demo/prismguard-v40-demo-transcript.json")
@router.get("/demo/prismguard-v35-demo-transcript.json")
@router.get("/api/v1/demo-video/transcript")
@router.get("/api/v1/demo-transcript")
def serve_demo_transcript():
    transcript_file = _resolve_demo_transcript()
    if not transcript_file.is_file():
        raise HTTPException(status_code=404, detail="Demo transcript not available")
    return FileResponse(
        path=str(transcript_file),
        media_type="application/json; charset=utf-8",
        filename=transcript_file.name,
        headers={"Cache-Control": "public, max-age=3600"},
    )


@router.get("/api/policy", dependencies=[Depends(verify_non_loopback_read_auth)])
def get_policy(rt: GatewayRuntime = Depends(require_runtime)) -> dict[str, Any]:
    return rt.settings.public_policy_view()


@router.put("/api/policy", dependencies=[Depends(verify_admin_request)])
def update_policy(
    req: PolicyUpdateRequest,
    rt: GatewayRuntime = Depends(require_runtime),
) -> dict[str, Any]:
    updates = req.model_dump(exclude_none=True)
    if updates:
        try:
            rt.settings.update_policy(updates)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except PolicyPersistenceError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
    return rt.settings.public_policy_view()


@router.get(
    "/api/policy/export",
    dependencies=[Depends(verify_admin_request), Depends(enforce_rate_limit)],
)
def export_policy(rt: GatewayRuntime = Depends(require_runtime)) -> dict[str, Any]:
    """Export current runtime policy as a versioned Policy-as-Code JSON document (zero secrets)."""
    doc = rt.settings.export_policy_document()
    doc["exported_at"] = datetime.now(timezone.utc).isoformat()
    return doc


@router.post(
    "/api/policy/import",
    dependencies=[Depends(verify_admin_request), Depends(enforce_rate_limit)],
)
def import_policy(
    payload: dict[str, Any] = Body(...),
    rt: GatewayRuntime = Depends(require_runtime),
) -> dict[str, Any]:
    """Import a Policy-as-Code JSON bundle (either `{"policy": {...}}` or a flat policy dict)."""
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Policy import payload must be a JSON object")
    raw_pol = payload.get("policy") if isinstance(payload.get("policy"), dict) else payload
    if not isinstance(raw_pol, dict) or not raw_pol:
        raise HTTPException(status_code=400, detail="Missing non-empty policy object")

    allowed_fields = set(RuntimePolicy.model_fields.keys())
    filtered = {k: v for k, v in raw_pol.items() if k in allowed_fields and v is not None}
    if not filtered:
        raise HTTPException(status_code=400, detail="No recognized RuntimePolicy fields found in import payload")
    try:
        updated = rt.settings.update_policy(filtered)
    except PolicyPersistenceError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid policy configuration: {exc}") from exc
    return {
        "imported": True,
        "applied_fields": sorted(filtered.keys()),
        "policy": rt.settings.public_policy_view(),
        "mode": updated.mode,
    }


@router.get("/api/engines/status")
def engines_status(
    request: Request,
    rt: GatewayRuntime = Depends(require_runtime),
) -> dict[str, Any]:
    pol = settings.get_policy_snapshot()

    # Never leak host/container absolute paths (/app/backend, /home/..., sys.executable) to remote unauthenticated clients
    expose_local_paths = (
        (is_loopback_client(request) or is_valid_admin_token(request))
        and not _is_container_path(REPO_ROOT)
    )
    stdio_cmd = f"{sys.executable} -m app.mcp_server" if expose_local_paths else "python -m app.mcp_server"
    allowed_roots_view = (
        [str(p) for p in settings.mcp_allowed_roots]
        if expose_local_paths
        else [f"<workspace:{idx + 1}>" for idx in range(len(settings.mcp_allowed_roots))]
    )

    oss_status = rt.oss_ner.status(pol.oss_ner_backend)
    if not expose_local_paths and isinstance(oss_status, dict):
        oss_status = json.loads(json.dumps(oss_status))
        gliner_cfg = (oss_status.get("backends") or {}).get("gliner_onnx")
        if isinstance(gliner_cfg, dict) and "model_dir" in gliner_cfg:
            gliner_cfg["model_dir"] = "models/gliner-multi-pii-onnx"

    return {
        "l0_deterministic": {
            "enabled": True,
            "entropy_secret_guard": pol.entropy_secret_guard,
            "validators": [
                "Aho-Corasick C Automaton",
                "GB 11643-1999 MOD 11-2",
                "Luhn + Issuer Prefix Card Checksum",
                "Shannon Entropy Secret Guard",
                "Full Multiline PEM / DSN / JWT Rules",
            ],
        },
        "oss_ner": oss_status,
        "l2_semantic": {
            "enabled": pol.l2_enabled,
            "model": "bge-small-zh-v1.5-int8 (ONNX)",
            "block_sim_threshold": pol.l2_block_sim_threshold,
            "cloak_sim_threshold": pol.l2_cloak_sim_threshold,
        },
        "skeleton_arbiter": {
            "mode": pol.arbiter_mode,
            "monotonic_security": True,
            "zero_exposure_skeleton": True,
            "zero_egress_on_block": True,
            "can_downgrade_l0_lock": False,
        },
        "conformal_cloak": {
            "numeric_cloak_profile": pol.numeric_cloak_profile,
            "supported_profiles": [
                "auto_intent",
                "same_magnitude",
                "tier_symbolic",
                "wide_anonymous",
            ],
            "tier_guard_enabled": True,
            "papillon_symbolic_delegation": True,
        },
        "mcp": {
            "protocol_version": MCP_PROTOCOL_VERSION,
            "http_endpoint": "/mcp",
            "stdio_command": stdio_cmd,
            "tools": [
                t["name"]
                for t in MCP_TOOLS
                if (t["name"] != "prism_restore" or settings.mcp_allow_restore_tool)
            ],
            "resources": [r["uri"] for r in MCP_RESOURCES],
            "allowed_roots": allowed_roots_view,
        },
    }


@router.get("/api/integrations/snippets")
def integration_snippets(
    request: Request,
    origin: str | None = None,
    os: str | None = None,
) -> dict[str, Any]:
    pol = settings.get_policy_snapshot()
    fallback_base = str(request.base_url).rstrip("/")
    base = _sanitize_origin_override(origin, fallback_base)
    target_os = _normalize_os(os, request.headers.get("user-agent", ""))

    # Determine whether client is remote OR gateway runs inside container (/app):
    # NEVER emit server absolute paths or container /app/backend paths to end-user workstations!
    base_host = (urlparse(base).hostname or "").lower()
    is_local_workstation = (
        is_loopback_client(request)
        and base_host in {"localhost", "127.0.0.1", "::1", "testserver"}
        and not _is_container_path(REPO_ROOT)
    )

    api_key_placeholder = "<YOUR_PRISM_CLIENT_KEY>" if settings.client_keys else "<YOUR_TENANT_KEY_OR_prismguard-local>"
    claude_desktop_cfg_path = {
        "macos": "~/Library/Application Support/Claude/claude_desktop_config.json",
        "windows": r"%APPDATA%\Claude\claude_desktop_config.json",
        "linux": "~/.config/Claude/claude_desktop_config.json",
    }[target_os]

    if is_local_workstation:
        py_cmd = r".venv\Scripts\python.exe" if target_os == "windows" else ".venv/bin/python"
        backend_cwd = r"<PRISMGUARD_DIR>\backend" if target_os == "windows" else "<PRISMGUARD_DIR>/backend"
        claude_desktop_snippet = json.dumps(
            {
                "mcpServers": {
                    "prismguard": {
                        "command": py_cmd,
                        "args": ["-m", "app.mcp_server"],
                        "cwd": backend_cwd,
                        "env": {
                            "PYTHONPATH": backend_cwd,
                            "PYTHONUTF8": "1",
                        },
                    }
                }
            },
            ensure_ascii=False,
            indent=2,
        )
        claude_desktop_name = "Claude Desktop (本地 stdio MCP)"
        claude_desktop_proto = "MCP stdio（本地隔离直连）"
        claude_desktop_note = (
            "将 <PRISMGUARD_DIR> 替换为本机仓库目录即可离线进程直连；"
            "内置共享 SQLite WAL 保险库与严格文件白名单沙箱（拦截 .env/.git/secrets/私钥）。"
        )
    else:
        # Remote / Docker deployment: guide client to Streamable HTTP MCP bridge (zero server path leak!)
        remote_args = ["-y", "mcp-remote", f"{base}/mcp"]
        if settings.client_keys:
            remote_args.extend(["--header", f"Authorization: Bearer {api_key_placeholder}"])
        claude_desktop_snippet = json.dumps(
            {
                "mcpServers": {
                    "prismguard-remote": {
                        "command": "npx",
                        "args": remote_args,
                    }
                }
            },
            ensure_ascii=False,
            indent=2,
        )
        claude_desktop_name = "Claude Desktop (远程 Streamable HTTP MCP)"
        claude_desktop_proto = "MCP Streamable HTTP（经 mcp-remote 代理接入远端网关）"
        claude_desktop_note = (
            "远程/容器部署下使用 Streamable HTTP MCP 接入远端网关，无需在本机克隆仓库；"
            "非回环访问需配置 PRISM_CLIENT_KEYS 或 X-PrismGuard-Admin-Token 鉴权。"
        )

    if target_os == "windows":
        claude_code_env = (
            f"# 方式 1：挂载原生 MCP 工具（推荐用于安全读文件与脱敏）\n"
            f"claude mcp add --transport http prismguard {base}/mcp\n\n"
            f"# 方式 2：PowerShell 配置 Anthropic 透明保形代理\n"
            f'$env:ANTHROPIC_BASE_URL="{base}"\n'
            f'$env:ANTHROPIC_API_KEY="{api_key_placeholder}"'
        )
    else:
        claude_code_env = (
            f"# 方式 1：挂载原生 MCP 工具（推荐用于安全读文件与脱敏）\n"
            f"claude mcp add --transport http prismguard \\\n"
            f"  {base}/mcp\n\n"
            f"# 方式 2：Anthropic 文本对话与 tool_result 透明保形代理\n"
            f"export ANTHROPIC_BASE_URL={base}\n"
            f"export ANTHROPIC_API_KEY={api_key_placeholder}"
        )

    cursor_mcp_obj: dict[str, Any] = {"url": f"{base}/mcp"}
    if settings.client_keys:
        cursor_mcp_obj["headers"] = {"Authorization": f"Bearer {api_key_placeholder}"}

    return {
        "base_url": base,
        "os": target_os,
        "is_remote": not is_local_workstation,
        "client_key_required": bool(settings.client_keys),
        "mcp_http_url": f"{base}/mcp",
        "openai_base_url": f"{base}/v1",
        "anthropic_base_url": base,
        "tools": [
            {
                "id": "cursor",
                "name": "Cursor / Windsurf",
                "protocol": "MCP Streamable HTTP + OpenAI Proxy",
                "config_file": r"%USERPROFILE%\.cursor\mcp.json" if target_os == "windows" else "~/.cursor/mcp.json",
                "snippet": json.dumps(
                    {"mcpServers": {"prismguard": cursor_mcp_obj}},
                    ensure_ascii=False,
                    indent=2,
                ),
                "note": f"也可在 Cursor Settings → Models → Override OpenAI Base URL 填入 {base}/v1 透明接管对话、Embeddings 与 tool_calls/tool_result 递归保形。",
            },
            {
                "id": "claude_code",
                "name": "Claude Code CLI",
                "protocol": "MCP HTTP + Anthropic /v1/messages",
                "config_file": "PowerShell / Shell" if target_os == "windows" else "Shell / claude mcp add",
                "snippet": claude_code_env,
                "note": "支持 POST /v1/messages、POST /v1/messages/count_tokens、PDF document 块、tool_use/tool_result 与原生 thinking/cache_control 透传。",
            },
            {
                "id": "claude_desktop",
                "name": claude_desktop_name,
                "protocol": claude_desktop_proto,
                "config_file": claude_desktop_cfg_path,
                "snippet": claude_desktop_snippet,
                "note": claude_desktop_note,
            },
            {
                "id": "cherry_studio",
                "name": "Cherry Studio / Chatbox / Cline",
                "protocol": "OpenAI /v1 + Anthropic + MCP",
                "config_file": "模型供应商设置 → 自定义 API 地址",
                "snippet": (
                    f"OpenAI Base URL: {base}/v1\n"
                    f"Anthropic Base URL: {base}\n"
                    f"MCP Streamable HTTP: {base}/mcp\n"
                    f"API Key: {api_key_placeholder}"
                ),
                "note": "多人共享网关时请为每位成员分配独立 API Key 以启用多租户 Vault 严格隔离。",
            },
            {
                "id": "openai_responses",
                "name": "OpenAI Responses API / Codex CLI / Agents SDK",
                "protocol": "OpenAI POST /v1/responses (SDK v2)",
                "config_file": "Python SDK v2 / Codex CLI",
                "snippet": (
                    f"from openai import OpenAI\n\n"
                    f"client = OpenAI(\n"
                    f'    base_url="{base}/v1",\n'
                    f'    api_key="{api_key_placeholder}",\n'
                    f")\n"
                    f"resp = client.responses.create(\n"
                    f'    model="{pol.upstream_model}",\n'
                    f'    instructions="你是企业级财务与战略分析助手",\n'
                    f'    input="内部快报：慕尼黑星耀能源营收100亿元、成本80亿元，核算毛利",\n'
                    f")\n"
                    f"print(resp.output_text)"
                ),
                "note": "支持 OpenAI SDK v2、Codex CLI 与 Agents SDK：完整支持 input_text/input_image/input_file、function_call_output 与 previous_response_id 多轮保险库联动。",
            },
            {
                "id": "python_sdk",
                "name": "OpenAI / Anthropic Python SDK",
                "protocol": "零侵入替换 base_url",
                "config_file": "任意 Python / Node.js 应用",
                "snippet": (
                    f"from openai import OpenAI\n\n"
                    f"client = OpenAI(\n"
                    f'    base_url="{base}/v1",\n'
                    f'    api_key="{api_key_placeholder}",\n'
                    f")\n"
                    f"resp = client.chat.completions.create(\n"
                    f'    model="{pol.upstream_model}",\n'
                    f'    messages=[{{"role": "user", "content": "慕尼黑星耀能源营收100亿元、成本80亿元，算毛利"}}],\n'
                    f")\n"
                    f"print(resp.choices[0].message.content)"
                ),
                "note": "原有业务代码一行不动，全历史多轮消息同租户保险库自动指纹保形，流式返回毫秒级逆运算还原。",
            },
        ],
    }


# ---------------------------------------------------------------------------
# Knowledge Base Hot-Reload API (Protected by Admin Auth, CSRF & Rate Limit)
# ---------------------------------------------------------------------------


@router.get(
    "/api/kb/entries",
    dependencies=[Depends(verify_admin_request), Depends(enforce_rate_limit)],
)
async def list_kb_entries(
    category: str | None = None,
    rt: GatewayRuntime = Depends(require_runtime),
) -> dict[str, Any]:
    entries = await asyncio.to_thread(rt.kb.list_entries, category)  # type: ignore[arg-type]
    return {"total": len(entries), "entries": [e.model_dump() for e in entries]}


@router.post(
    "/api/kb/entries",
    dependencies=[Depends(verify_admin_request), Depends(enforce_rate_limit)],
)
async def create_kb_entry(
    req: KBCreateRequest,
    rt: GatewayRuntime = Depends(require_runtime),
) -> dict[str, Any]:
    try:
        entry = await asyncio.to_thread(rt.kb.add_entry, req.category, req.text, req.note)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    reload_stats = await asyncio.to_thread(rt.decision.reload_all)
    return {"entry": entry.model_dump(), "reload": reload_stats}


@router.delete(
    "/api/kb/entries/{entry_id}",
    dependencies=[Depends(verify_admin_request), Depends(enforce_rate_limit)],
)
async def delete_kb_entry(
    entry_id: str,
    rt: GatewayRuntime = Depends(require_runtime),
) -> dict[str, Any]:
    ok = await asyncio.to_thread(rt.kb.delete_entry, entry_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Entry not found")
    reload_stats = await asyncio.to_thread(rt.decision.reload_all)
    return {"deleted": entry_id, "reload": reload_stats}


@router.post(
    "/api/kb/upload",
    dependencies=[Depends(verify_admin_request), Depends(enforce_rate_limit)],
)
async def upload_kb_file(
    file: UploadFile = File(...),
    rt: GatewayRuntime = Depends(require_runtime),
) -> dict[str, Any]:
    raw = await _read_upload_bounded(file, MAX_KB_UPLOAD_BYTES)
    try:
        items = await asyncio.to_thread(rt.kb.parse_uploaded_bytes, file.filename or "upload.csv", raw)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"解析上传文件失败: {exc}") from exc
    added = await asyncio.to_thread(rt.kb.add_many, items)
    reload_stats = await asyncio.to_thread(rt.decision.reload_all)
    return {
        "filename": file.filename,
        "parsed_count": len(items),
        "added_count": len(added),
        "added": [e.model_dump() for e in added],
        "reload": reload_stats,
    }


@router.post(
    "/api/kb/reset",
    dependencies=[Depends(verify_admin_request), Depends(enforce_rate_limit)],
)
async def reset_kb(
    rt: GatewayRuntime = Depends(require_runtime),
) -> dict[str, Any]:
    await asyncio.to_thread(rt.kb.reset_defaults)
    reload_stats = await asyncio.to_thread(rt.decision.reload_all)
    entries = await asyncio.to_thread(rt.kb.list_entries)
    return {"total": len(entries), "reload": reload_stats}


# ---------------------------------------------------------------------------
# Audit Query, Export, Benchmark & Prometheus Metrics APIs
# ---------------------------------------------------------------------------


def _list_audit_records_compat(
    audit_store: Any,
    *,
    limit: int,
    action: str | None,
    q: str | None,
    risk_category: str | None,
    offset: int,
) -> list[Any]:
    list_recent_fn = getattr(audit_store, "list_recent", None)
    if callable(list_recent_fn):
        return list_recent_fn(
            limit=limit,
            action=action,
            q=q,
            risk_category=risk_category,
            offset=offset,
        )
    # Fallback compatible with legacy AuditStore.list_logs
    raw_rows = audit_store.list_logs(limit=min(1000, limit + offset + 200), action=action)
    q_low = (q or "").strip().lower()
    rc_low = (risk_category or "").strip().lower()
    filtered = []
    for r in raw_rows:
        if rc_low and str(r.risk_category).lower() != rc_low:
            continue
        if q_low:
            hay = f"{r.id} {r.session_id} {r.risk_category} {r.prompt_preview} {r.cloaked_preview} {r.upstream_mode}".lower()
            if q_low not in hay:
                continue
        filtered.append(r)
    return filtered[offset : offset + limit]


def _export_audit_compat(
    audit_store: Any,
    *,
    fmt: str,
    limit: int,
    action: str | None,
    q: str | None,
    risk_category: str | None,
) -> str:
    export_fn = getattr(audit_store, "export_rows", None)
    if callable(export_fn):
        return str(
            export_fn(
                fmt=fmt,
                limit=limit,
                action=action,
                q=q,
                risk_category=risk_category,
            )
        )
    rows = _list_audit_records_compat(
        audit_store, limit=limit, action=action, q=q, risk_category=risk_category, offset=0
    )
    dicts = [r.model_dump() for r in rows]
    if fmt == "json":
        return json.dumps(dicts, ensure_ascii=False, indent=2)
    buf = io.StringIO()
    cols = [
        "id",
        "timestamp",
        "session_id",
        "mode",
        "action",
        "risk_category",
        "shadow_would_action",
        "total_detect_ms",
        "upstream_mode",
        "hit_count",
        "restore_count",
        "prompt_preview",
        "cloaked_preview",
    ]
    writer = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
    writer.writeheader()
    for d in dicts:
        writer.writerow(d)
    return buf.getvalue()


@router.get("/api/audit/logs", dependencies=[Depends(verify_admin_request)])
async def get_audit_logs(
    limit: int = 50,
    action: str | None = None,
    q: str | None = None,
    risk_category: str | None = None,
    offset: int = 0,
    rt: GatewayRuntime = Depends(require_runtime),
) -> dict[str, Any]:
    safe_limit = min(max(1, limit), 200)
    safe_offset = max(0, offset)
    logs = await asyncio.to_thread(
        _list_audit_records_compat,
        rt.audit,
        limit=safe_limit,
        action=action,
        q=q,
        risk_category=risk_category,
        offset=safe_offset,
    )
    return {"logs": [l.model_dump() for l in logs]}


@router.get(
    "/api/audit/export",
    dependencies=[Depends(verify_admin_request), Depends(enforce_rate_limit)],
)
async def export_audit_logs(
    format: str = "csv",
    limit: int = 5000,
    action: str | None = None,
    q: str | None = None,
    risk_category: str | None = None,
    rt: GatewayRuntime = Depends(require_runtime),
) -> Response:
    fmt = (format or "csv").strip().lower()
    if fmt not in {"csv", "json"}:
        raise HTTPException(status_code=400, detail="Unsupported export format (expected 'csv' or 'json')")
    safe_limit = min(max(1, limit), 10_000)
    content = await asyncio.to_thread(
        _export_audit_compat,
        rt.audit,
        fmt=fmt,
        limit=safe_limit,
        action=action,
        q=q,
        risk_category=risk_category,
    )
    if fmt == "json":
        return Response(
            content=content,
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="prismguard_audit.json"'},
        )
    return Response(
        content=content,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="prismguard_audit.csv"'},
    )


def _export_labeled_compat(
    audit_store: Any,
    *,
    limit: int,
    action: str | None,
    q: str | None,
    risk_category: str | None,
) -> str:
    export_labeled_fn = getattr(audit_store, "export_labeled_corpus", None)
    if callable(export_labeled_fn):
        return str(
            export_labeled_fn(
                limit=limit,
                action=action,
                q=q,
                risk_category=risk_category,
            )
        )
    from app.proxy.audit import _build_sanitized_corpus_preview, compute_request_cost_metrics

    rows = _list_audit_records_compat(
        audit_store, limit=limit, action=action, q=q, risk_category=risk_category, offset=0
    )
    lines: list[str] = []
    for r in rows:
        d = r.model_dump()
        hits_raw = d.get("hits_summary") or []
        hit_categories = sorted(
            {
                str(h.get("category", "")).strip()
                for h in (hits_raw if isinstance(hits_raw, list) else [])
                if isinstance(h, dict) and str(h.get("category", "")).strip()
            }
        )
        total_ms = round(float(d.get("total_detect_ms", 0.0)), 3)
        cost = compute_request_cost_metrics(total_ms)
        shadow_act = str(d.get("shadow_would_action") or "")
        item = {
            "id": str(d.get("id", "")),
            "timestamp": str(d.get("timestamp", "")),
            "risk_category": str(d.get("risk_category", "benign")),
            "decision_action": str(d.get("action", "PASS")),
            "shadow_would_action": shadow_act,
            "mode": str(d.get("mode", "")),
            "total_detect_ms": total_ms,
            "l1_ms": round(float(d.get("l1_ms", 0.0)), 3),
            "l2_ms": round(float(d.get("l2_ms", 0.0)), 3),
            "gateway_cost_usd": cost["gateway_cost_usd"],
            "llm_guard_cost_usd": cost["llm_guard_cost_usd"],
            "cost_savings_pct": cost["cost_savings_pct"],
            "hit_categories": hit_categories,
            "sanitized_preview": _build_sanitized_corpus_preview(
                action=str(d.get("action", "PASS")),
                risk_category=str(d.get("risk_category", "benign")),
                mode=str(d.get("mode", "")),
                shadow_would_action=shadow_act,
                prompt_preview=str(d.get("prompt_preview", "")),
                cloaked_preview=str(d.get("cloaked_preview", "")),
                hit_count=int(d.get("hit_count", 0)),
            ),
            "row_hash": str(d.get("row_hash", "")),
        }
        lines.append(json.dumps(item, ensure_ascii=False))
    return ("\n".join(lines) + "\n") if lines else ""


@router.get(
    "/api/audit/export-labeled",
    dependencies=[Depends(verify_admin_request), Depends(enforce_rate_limit)],
)
async def export_labeled_audit_corpus(
    limit: int = 5000,
    action: str | None = None,
    q: str | None = None,
    risk_category: str | None = None,
    rt: GatewayRuntime = Depends(require_runtime),
) -> Response:
    """Export anonymized Security Conversation Labeling Corpus (NDJSON) with zero raw plaintext."""
    safe_limit = min(max(1, limit), 10_000)
    content = await asyncio.to_thread(
        _export_labeled_compat,
        rt.audit,
        limit=safe_limit,
        action=action,
        q=q,
        risk_category=risk_category,
    )
    return Response(
        content=content,
        media_type="application/x-ndjson; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="prismguard_labeled_corpus.jsonl"'},
    )


@router.get("/api/audit/metrics", dependencies=[Depends(verify_non_loopback_read_auth)])
def get_audit_metrics(rt: GatewayRuntime = Depends(require_runtime)) -> dict[str, Any]:
    return rt.audit.get_metrics()


@router.get(
    "/api/audit/verify",
    dependencies=[Depends(verify_admin_request), Depends(enforce_rate_limit)],
)
async def verify_audit_chain(
    limit: int | None = None,
    rt: GatewayRuntime = Depends(require_runtime),
) -> dict[str, Any]:
    """Verify the SHA-256 tamper-evident hash chain across persisted audit rows."""
    detailed_fn = getattr(rt.audit, "verify_hash_chain_detailed", None)
    if callable(detailed_fn):
        res = await asyncio.to_thread(detailed_fn, limit)
        return {
            "valid": bool(res.get("valid", False)),
            "total_rows": int(res.get("total_rows", 0)),
            "head_hash": str(res.get("head_hash", "")),
            "broken_row_id": res.get("broken_row_id"),
            "verified_at": str(res.get("verified_at") or datetime.now(timezone.utc).isoformat()),
        }
    ok, total_rows, detail = await asyncio.to_thread(rt.audit.verify_hash_chain, limit)
    broken_id = detail.split(":", 1)[1] if (not ok and ":" in detail) else None
    return {
        "valid": bool(ok),
        "total_rows": int(total_rows),
        "head_hash": "",
        "broken_row_id": broken_id,
        "verified_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get(
    "/api/audit/shadow-summary",
    dependencies=[Depends(verify_admin_request), Depends(enforce_rate_limit)],
)
async def get_audit_shadow_summary(
    rt: GatewayRuntime = Depends(require_runtime),
) -> dict[str, Any]:
    """Return Shadow Mode dry-run impact breakdown (would_block / would_cloak / would_pass / recent_shadow_rate)."""
    summary_fn = getattr(rt.audit, "get_shadow_summary", None)
    if callable(summary_fn):
        return await asyncio.to_thread(summary_fn)
    return {
        "shadow_total": 0,
        "would_block": 0,
        "would_cloak": 0,
        "would_pass": 0,
        "recent_shadow_rate": 0.0,
    }


# ---------------------------------------------------------------------------
# V4.0 Public Entity Allowlist, RootGuard Privacy Budget & Conformal Calibration APIs
# ---------------------------------------------------------------------------


@router.get(
    "/api/public-entities",
    dependencies=[Depends(verify_non_loopback_read_auth), Depends(enforce_rate_limit)],
)
async def api_list_public_entities(custom_only: bool = False) -> dict[str, Any]:
    from app.engine import public_entities as _pe

    meta_fn = getattr(_pe, "get_public_entities_metadata", None)
    list_fn = getattr(_pe, "list_public_entities", None)
    if not custom_only and callable(meta_fn):
        return await asyncio.to_thread(meta_fn)
    if callable(list_fn):
        ents = await asyncio.to_thread(list_fn, custom_only=custom_only)
        return {"total": len(ents), "entities": ents, "custom_only": custom_only}
    raw = list(getattr(_pe, "_PUBLIC_ENTITIES_RAW", ()))
    return {"total": len(raw), "entities": raw, "custom_only": False}


@router.post(
    "/api/public-entities",
    dependencies=[Depends(verify_admin_request), Depends(enforce_rate_limit)],
)
async def api_add_public_entity(req: PublicEntityCreateRequest) -> dict[str, Any]:
    from app.engine import public_entities as _pe

    add_fn = getattr(_pe, "add_public_entity", None)
    if not callable(add_fn):
        raise HTTPException(status_code=501, detail="Runtime public entity allowlist mutation is unavailable")
    try:
        added = await asyncio.to_thread(add_fn, req.entity)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    meta_fn = getattr(_pe, "get_public_entities_metadata", None)
    meta = await asyncio.to_thread(meta_fn) if callable(meta_fn) else {}
    return {"added": bool(added), "entity": req.entity.strip(), **meta}


@router.delete(
    "/api/public-entities/{entity}",
    dependencies=[Depends(verify_admin_request), Depends(enforce_rate_limit)],
)
async def api_delete_public_entity(entity: str) -> dict[str, Any]:
    from app.engine import public_entities as _pe

    rem_fn = getattr(_pe, "remove_public_entity", None)
    if not callable(rem_fn):
        raise HTTPException(status_code=501, detail="Runtime public entity allowlist mutation is unavailable")
    removed = await asyncio.to_thread(rem_fn, entity)
    if not removed:
        raise HTTPException(status_code=404, detail=f"Public entity '{entity}' not found")
    meta_fn = getattr(_pe, "get_public_entities_metadata", None)
    meta = await asyncio.to_thread(meta_fn) if callable(meta_fn) else {}
    return {"deleted": entity, **meta}


@router.get(
    "/api/privacy-budget/status",
    dependencies=[Depends(verify_non_loopback_read_auth), Depends(enforce_rate_limit)],
)
async def api_privacy_budget_status(
    rt: GatewayRuntime = Depends(require_runtime),
) -> dict[str, Any]:
    """Return RootGuard / DP3 zero-plaintext HMAC cross-session privacy budget status."""
    pol = settings.get_policy_snapshot()
    status_fn = getattr(rt.vaults, "get_privacy_budget_status", None)
    if callable(status_fn):
        return await asyncio.to_thread(status_fn)
    return {
        "tracked_roots": 0,
        "escalated_roots": 0,
        "budget_limit": pol.cross_session_budget_limit,
        "auto_papillon_upgrades": 0,
        "zero_plaintext_hmac": True,
    }


@router.get(
    "/api/conformal/calibration",
    dependencies=[Depends(verify_non_loopback_read_auth), Depends(enforce_rate_limit)],
)
async def api_conformal_calibration(
    alpha: float | None = None,
    rt: GatewayRuntime = Depends(require_runtime),
) -> dict[str, Any]:
    """Return Split Conformal Risk Control calibration quantiles across alpha levels."""
    pol = settings.get_policy_snapshot()
    eff_alpha = pol.conformal_risk_alpha if alpha is None else min(max(float(alpha), 0.005), 0.25)
    cal_fn = getattr(rt.decision.l2, "get_calibration_summary", None)
    if callable(cal_fn):
        return await asyncio.to_thread(cal_fn, eff_alpha)
    return {
        "active_alpha": eff_alpha,
        "calibration_n": 0,
        "curve": [
            {"alpha": a, "target_coverage": round(1.0 - a, 4), "quantile": 0.0}
            for a in (0.01, 0.02, 0.05, 0.10, 0.15)
        ],
    }


@router.get("/api/benchmark/latest")
def get_benchmark_latest() -> dict[str, Any]:
    report_path = BENCHMARKS_DIR / "report_latest.json"
    if not report_path.exists():
        return {"available": False, "message": "尚未运行 benchmarks/run_eval.py"}
    return json.loads(report_path.read_text(encoding="utf-8"))


@router.get("/api/benchmark/thirdparty")
def get_benchmark_thirdparty() -> dict[str, Any]:
    report_path = BENCHMARKS_DIR / "real_web_thirdparty_eval.json"
    if not report_path.exists():
        raise HTTPException(status_code=404, detail="Third-party benchmark report not found")
    return json.loads(report_path.read_text(encoding="utf-8"))


@router.get("/api/benchmark/live-proof")
def get_benchmark_live_proof() -> dict[str, Any]:
    report_path = BENCHMARKS_DIR / "live_llm_conformal_proof.json"
    if not report_path.exists():
        raise HTTPException(status_code=404, detail="Live Cloud LLM proof artifact not found")
    return json.loads(report_path.read_text(encoding="utf-8"))


@router.get("/api/benchmark/pv-blind")
def get_benchmark_pv_blind() -> dict[str, Any]:
    report_path = BENCHMARKS_DIR / "pv_independent_blind_eval.json"
    if not report_path.exists():
        raise HTTPException(status_code=404, detail="Independent PV blind benchmark report not found")
    return json.loads(report_path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Declarative YAML Rule Packs (Inspect, Upload/Apply Overlay, Reset)
# ---------------------------------------------------------------------------


@router.get(
    "/api/rule-packs",
    dependencies=[Depends(verify_non_loopback_read_auth), Depends(enforce_rate_limit)],
)
async def api_get_rule_packs() -> dict[str, Any]:
    """Return active declarative YAML rule pack source, counts, sections, and overlays."""
    from app.engine.rule_packs import get_rule_pack_snapshot

    return await asyncio.to_thread(get_rule_pack_snapshot)


@router.post(
    "/api/rule-packs/overlay",
    dependencies=[Depends(verify_admin_request), Depends(enforce_rate_limit)],
)
async def api_apply_rule_pack_overlay(
    req: RulePackOverlayRequest,
    rt: GatewayRuntime = Depends(require_runtime),
) -> dict[str, Any]:
    """Validate, persist, and hot-reload a YAML/JSON rule pack overlay into L1/L2 engines."""
    from app.engine.rule_packs import apply_runtime_overlay, get_rule_pack_snapshot

    try:
        _, overlay_meta, reload_ms = await asyncio.to_thread(
            apply_runtime_overlay,
            req.yaml_text,
            filename=req.filename,
            decision_engine=rt.decision,
        )
    except (ValueError, RuntimeError, Exception) as exc:
        raise HTTPException(status_code=400, detail=f"YAML 规则包校验失败：{exc}") from exc
    return {
        "status": "ok",
        "reload_ms": reload_ms,
        "overlay": overlay_meta,
        "snapshot": await asyncio.to_thread(get_rule_pack_snapshot),
    }


@router.post(
    "/api/rule-packs/upload",
    dependencies=[Depends(verify_admin_request), Depends(enforce_rate_limit)],
)
async def api_upload_rule_pack_overlay(
    file: UploadFile = File(...),
    rt: GatewayRuntime = Depends(require_runtime),
) -> dict[str, Any]:
    """Upload a `.yaml` / `.yml` / `.json` rule pack overlay file and hot-reload L1/L2 engines."""
    from app.engine.rule_packs import apply_runtime_overlay, get_rule_pack_snapshot

    fname = Path(file.filename or "overlay.yaml").name
    if Path(fname).suffix.lower() not in {".yaml", ".yml", ".json"}:
        raise HTTPException(status_code=400, detail="仅支持上传 .yaml、.yml 或 .json 规则包文件")
    raw_bytes = await _read_upload_bounded(file, 512 * 1024)
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=400, detail="规则包文件必须为 UTF-8 编码") from exc
    try:
        _, overlay_meta, reload_ms = await asyncio.to_thread(
            apply_runtime_overlay,
            raw_text,
            filename=fname,
            decision_engine=rt.decision,
        )
    except (ValueError, RuntimeError, Exception) as exc:
        raise HTTPException(status_code=400, detail=f"YAML 规则包校验失败：{exc}") from exc
    return {
        "status": "ok",
        "reload_ms": reload_ms,
        "overlay": overlay_meta,
        "snapshot": await asyncio.to_thread(get_rule_pack_snapshot),
    }


@router.delete(
    "/api/rule-packs/overlays/{pack_id}",
    dependencies=[Depends(verify_admin_request), Depends(enforce_rate_limit)],
)
async def api_delete_rule_pack_overlay(
    pack_id: str,
    rt: GatewayRuntime = Depends(require_runtime),
) -> dict[str, Any]:
    """Remove a single runtime YAML overlay by pack_id and hot-reload."""
    from app.engine.rule_packs import get_rule_pack_snapshot, remove_runtime_overlay

    _, removed, reload_ms = await asyncio.to_thread(
        remove_runtime_overlay, pack_id, decision_engine=rt.decision
    )
    if not removed:
        raise HTTPException(status_code=404, detail=f"Rule pack overlay '{pack_id}' not found")
    return {
        "status": "ok",
        "removed": pack_id,
        "reload_ms": reload_ms,
        "snapshot": await asyncio.to_thread(get_rule_pack_snapshot),
    }


@router.delete(
    "/api/rule-packs/overlays",
    dependencies=[Depends(verify_admin_request), Depends(enforce_rate_limit)],
)
async def api_clear_rule_pack_overlays(
    rt: GatewayRuntime = Depends(require_runtime),
) -> dict[str, Any]:
    """Clear all runtime YAML overlays and restore default `pv_semiconductor.yaml`."""
    from app.engine.rule_packs import clear_runtime_overlays, get_rule_pack_snapshot

    _, reload_ms = await asyncio.to_thread(clear_runtime_overlays, decision_engine=rt.decision)
    return {
        "status": "ok",
        "reload_ms": reload_ms,
        "snapshot": await asyncio.to_thread(get_rule_pack_snapshot),
    }


@router.get("/metrics", dependencies=[Depends(verify_non_loopback_read_auth)])
def prometheus_metrics(rt: GatewayRuntime = Depends(require_runtime)) -> PlainTextResponse:
    """Expose PrismGuard operational metrics in standard Prometheus text exposition format."""
    pol = settings.get_policy_snapshot()
    m = rt.audit.get_metrics()
    active_sessions = rt.vaults.active_count()
    kb_entries = len(rt.kb.list_entries())
    eff_upstream = rt.upstream.effective_mode()

    lines = [
        "# HELP prismguard_info PrismGuard Gateway runtime build and policy metadata",
        "# TYPE prismguard_info gauge",
        (
            f'prismguard_info{{version="{_prom_escape(APP_VERSION)}",'
            f'mode="{_prom_escape(pol.mode)}",'
            f'upstream_mode="{_prom_escape(eff_upstream)}"}} 1'
        ),
        "# HELP prismguard_requests_total Total inspected requests by gateway action",
        "# TYPE prismguard_requests_total counter",
        f'prismguard_requests_total{{action="PASS"}} {int(m.get("pass_count", 0))}',
        f'prismguard_requests_total{{action="CLOAK"}} {int(m.get("cloak_count", 0))}',
        f'prismguard_requests_total{{action="BLOCK"}} {int(m.get("block_count", 0))}',
        f'prismguard_requests_total{{action="SHADOW"}} {int(m.get("shadow_count", 0))}',
        "# HELP prismguard_requests_all_total Total inspected requests across all actions",
        "# TYPE prismguard_requests_all_total counter",
        f'prismguard_requests_all_total {int(m.get("total_requests", 0))}',
        "# HELP prismguard_restorations_total Total restored entities, numbers, and symbolic slots",
        "# TYPE prismguard_restorations_total counter",
        f'prismguard_restorations_total {int(m.get("total_restorations", 0))}',
        "# HELP prismguard_detect_latency_ms Gateway detection latency percentiles in milliseconds",
        "# TYPE prismguard_detect_latency_ms gauge",
        f'prismguard_detect_latency_ms{{quantile="0.5"}} {float(m.get("p50_detect_ms", 0.0))}',
        f'prismguard_detect_latency_ms{{quantile="0.95"}} {float(m.get("p95_detect_ms", 0.0))}',
        "# HELP prismguard_stage_latency_avg_ms Average per-stage detection latency in milliseconds",
        "# TYPE prismguard_stage_latency_avg_ms gauge",
        f'prismguard_stage_latency_avg_ms{{stage="l1"}} {float(m.get("avg_l1_ms", 0.0))}',
        f'prismguard_stage_latency_avg_ms{{stage="l2"}} {float(m.get("avg_l2_ms", 0.0))}',
        "# HELP prismguard_active_sessions Active conformal SessionVault instances in memory",
        "# TYPE prismguard_active_sessions gauge",
        f"prismguard_active_sessions {int(active_sessions)}",
        "# HELP prismguard_kb_entries Loaded Knowledge Base asset entries",
        "# TYPE prismguard_kb_entries gauge",
        f"prismguard_kb_entries {int(kb_entries)}",
    ]
    return PlainTextResponse(
        content="\n".join(lines) + "\n",
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )
