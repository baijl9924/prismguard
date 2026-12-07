"""Admin, Health, Policy, Engine Status, Integrations, KB, Audit, Benchmark & Prometheus Metrics APIs."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, PlainTextResponse

from app.config import APP_VERSION, BENCHMARKS_DIR, DEMO_DIR, REPO_ROOT, settings
from app.mcp_server import MCP_PROTOCOL_VERSION, MCP_RESOURCES, MCP_TOOLS
from app.routes.security import MAX_KB_UPLOAD_BYTES, _read_upload_bounded, verify_admin_request
from app.schemas import KBCreateRequest, PolicyUpdateRequest

router = APIRouter()


def _resolve_demo_video() -> Path:
    v33 = DEMO_DIR / "PrismGuard_V33_Demo.mp4"
    if v33.is_file():
        return v33
    return DEMO_DIR / "PrismGuard_V31_Demo.mp4"


def _prom_escape(val: str) -> str:
    return val.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


# ---------------------------------------------------------------------------
# Health, Demo Video, Policy, Engine Status & Integration Snippets
# ---------------------------------------------------------------------------


@router.get("/health")
@router.get("/api/health")
@router.get("/api/v1/health")
def health() -> dict[str, Any]:
    from app.main import get_runtime

    rt = get_runtime()
    pol = settings.get_policy_snapshot()
    demo_file = _resolve_demo_video()
    return {
        "status": "ok",
        "service": "PrismGuard Gateway",
        "version": APP_VERSION,
        "mode": pol.mode,
        "upstream_effective_mode": rt.upstream.effective_mode(),
        "kb_entries": len(rt.kb.list_entries()),
        "active_sessions": rt.vaults.active_count(),
        "protocols": [
            "openai:/v1/chat/completions",
            "anthropic:/v1/messages",
            "anthropic:/v1/messages/count_tokens",
            "mcp:/mcp",
            "files:/api/v1/files/cloak",
        ],
        "oss_ner_backend": pol.oss_ner_backend,
        "arbiter_mode": pol.arbiter_mode,
        "numeric_cloak_profile": pol.numeric_cloak_profile,
        "multimodal_image_guard": pol.multimodal_image_guard,
        "file_gateway": True,
        "smuggling_encryption_guard": True,
        "demo_video_available": demo_file.is_file(),
    }


@router.get("/demo/prismguard-v33-demo.mp4")
@router.get("/demo/prismguard-v31-demo.mp4")
def serve_demo_video():
    demo_file = _resolve_demo_video()
    if not demo_file.is_file():
        raise HTTPException(status_code=404, detail="Demo video not available")
    return FileResponse(
        path=str(demo_file),
        media_type="video/mp4",
        filename="PrismGuard_V33_Demo.mp4",
        headers={"Cache-Control": "public, max-age=3600"},
    )


@router.get("/api/policy")
def get_policy() -> dict[str, Any]:
    return settings.public_policy_view()


@router.put("/api/policy", dependencies=[Depends(verify_admin_request)])
def update_policy(req: PolicyUpdateRequest) -> dict[str, Any]:
    updates = req.model_dump(exclude_none=True)
    if updates:
        settings.update_policy(updates)
    return settings.public_policy_view()


@router.get("/api/engines/status")
def engines_status() -> dict[str, Any]:
    from app.main import get_runtime

    rt = get_runtime()
    pol = settings.get_policy_snapshot()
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
        "oss_ner": rt.oss_ner.status(pol.oss_ner_backend),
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
            "stdio_command": f"{sys.executable} -m app.mcp_server",
            "tools": [
                t["name"]
                for t in MCP_TOOLS
                if (t["name"] != "prism_restore" or settings.mcp_allow_restore_tool)
            ],
            "resources": [r["uri"] for r in MCP_RESOURCES],
            "allowed_roots": [str(p) for p in settings.mcp_allowed_roots],
        },
    }


@router.get("/api/integrations/snippets")
def integration_snippets(request: Request) -> dict[str, Any]:
    pol = settings.get_policy_snapshot()
    base = str(request.base_url).rstrip("/")
    backend_dir = str((REPO_ROOT / "backend").resolve())
    py_exec = sys.executable
    return {
        "base_url": base,
        "mcp_http_url": f"{base}/mcp",
        "openai_base_url": f"{base}/v1",
        "anthropic_base_url": base,
        "tools": [
            {
                "id": "cursor",
                "name": "Cursor / Windsurf",
                "protocol": "MCP Streamable HTTP + OpenAI Proxy",
                "config_file": "~/.cursor/mcp.json",
                "snippet": json.dumps(
                    {"mcpServers": {"prismguard": {"url": f"{base}/mcp"}}},
                    ensure_ascii=False,
                    indent=2,
                ),
                "note": f"也可在 Cursor Settings → Models → Override OpenAI Base URL 填入 {base}/v1 透明接管文本对话与历史 tool_calls/tool_result 递归保形。",
            },
            {
                "id": "claude_code",
                "name": "Claude Code CLI",
                "protocol": "MCP HTTP + Anthropic /v1/messages",
                "config_file": "Shell / claude mcp add",
                "snippet": (
                    f"# 方式 1：挂载原生 MCP 工具（推荐用于安全读文件与脱敏）\n"
                    f"claude mcp add --transport http prismguard \\\n"
                    f"  {base}/mcp\n\n"
                    f"# 方式 2：Anthropic 文本对话与 tool_result 透明保形代理\n"
                    f"export ANTHROPIC_BASE_URL={base}\n"
                    f"export ANTHROPIC_API_KEY=prismguard-local"
                ),
                "note": "支持 POST /v1/messages、POST /v1/messages/count_tokens 与多轮历史/tool_use/tool_result 递归保形。",
            },
            {
                "id": "claude_desktop",
                "name": "Claude Desktop (本地 stdio MCP)",
                "protocol": "MCP stdio（UTF-8 隔离直连）",
                "config_file": "claude_desktop_config.json",
                "snippet": json.dumps(
                    {
                        "mcpServers": {
                            "prismguard": {
                                "command": py_exec,
                                "args": ["-m", "app.mcp_server"],
                                "cwd": backend_dir,
                                "env": {
                                    "PYTHONPATH": backend_dir,
                                    "PYTHONUTF8": "1",
                                },
                            }
                        }
                    },
                    ensure_ascii=False,
                    indent=2,
                ),
                "note": "完全离线本地进程通信，内置共享 SQLite WAL 保险库与严格文件白名单沙箱（拦截 .env/.git/私钥）。",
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
                    f"API Key: prismguard-local"
                ),
                "note": "内置 GET /v1/models 与 POST /v1/messages/count_tokens，主流桌面客户端一键校验通过。",
            },
            {
                "id": "python_sdk",
                "name": "OpenAI / Anthropic Python SDK",
                "protocol": "零侵入替换 base_url",
                "config_file": "任意 Python / Node.js 应用",
                "snippet": (
                    f"from openai import OpenAI\n\n"
                    f"client = OpenAI(\n"
                    f"    base_url=\"{base}/v1\",\n"
                    f"    api_key=\"prismguard-local\",\n"
                    f")\n"
                    f"resp = client.chat.completions.create(\n"
                    f"    model=\"{pol.upstream_model}\",\n"
                    f"    messages=[{{\"role\": \"user\", \"content\": \"慕尼黑星耀能源营收100亿元、成本80亿元，算毛利\"}}],\n"
                    f")\n"
                    f"print(resp.choices[0].message.content)"
                ),
                "note": "原有业务代码一行不动，全历史多轮消息同保险库自动指纹保形，流式返回毫秒级逆运算还原。",
            },
        ],
    }


# ---------------------------------------------------------------------------
# Knowledge Base Hot-Reload API (Protected by Admin Auth & CSRF Guard)
# ---------------------------------------------------------------------------


@router.get("/api/kb/entries", dependencies=[Depends(verify_admin_request)])
def list_kb_entries(category: str | None = None) -> dict[str, Any]:
    from app.main import get_runtime

    rt = get_runtime()
    entries = rt.kb.list_entries(category)  # type: ignore[arg-type]
    return {"total": len(entries), "entries": [e.model_dump() for e in entries]}


@router.post("/api/kb/entries", dependencies=[Depends(verify_admin_request)])
def create_kb_entry(req: KBCreateRequest) -> dict[str, Any]:
    from app.main import get_runtime

    rt = get_runtime()
    try:
        entry = rt.kb.add_entry(req.category, req.text, req.note)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    reload_stats = rt.decision.reload_all()
    return {"entry": entry.model_dump(), "reload": reload_stats}


@router.delete("/api/kb/entries/{entry_id}", dependencies=[Depends(verify_admin_request)])
def delete_kb_entry(entry_id: str) -> dict[str, Any]:
    from app.main import get_runtime

    rt = get_runtime()
    ok = rt.kb.delete_entry(entry_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Entry not found")
    reload_stats = rt.decision.reload_all()
    return {"deleted": entry_id, "reload": reload_stats}


@router.post("/api/kb/upload", dependencies=[Depends(verify_admin_request)])
async def upload_kb_file(file: UploadFile = File(...)) -> dict[str, Any]:
    from app.main import get_runtime

    rt = get_runtime()
    raw = await _read_upload_bounded(file, MAX_KB_UPLOAD_BYTES)
    try:
        items = rt.kb.parse_uploaded_bytes(file.filename or "upload.csv", raw)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"解析上传文件失败: {exc}") from exc
    added = rt.kb.add_many(items)
    reload_stats = await asyncio.to_thread(rt.decision.reload_all)
    return {
        "filename": file.filename,
        "parsed_count": len(items),
        "added_count": len(added),
        "added": [e.model_dump() for e in added],
        "reload": reload_stats,
    }


@router.post("/api/kb/reset", dependencies=[Depends(verify_admin_request)])
def reset_kb() -> dict[str, Any]:
    from app.main import get_runtime

    rt = get_runtime()
    rt.kb.reset_defaults()
    reload_stats = rt.decision.reload_all()
    return {"total": len(rt.kb.list_entries()), "reload": reload_stats}


# ---------------------------------------------------------------------------
# Audit, Benchmark & Prometheus Metrics APIs
# ---------------------------------------------------------------------------


@router.get("/api/audit/logs", dependencies=[Depends(verify_admin_request)])
def get_audit_logs(limit: int = 40, action: str | None = None) -> dict[str, Any]:
    from app.main import get_runtime

    rt = get_runtime()
    logs = rt.audit.list_logs(limit=min(limit, 200), action=action)
    return {"logs": [l.model_dump() for l in logs]}


@router.get("/api/audit/metrics")
def get_audit_metrics() -> dict[str, Any]:
    from app.main import get_runtime

    rt = get_runtime()
    return rt.audit.get_metrics()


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


@router.get("/metrics")
def prometheus_metrics() -> PlainTextResponse:
    """Expose PrismGuard operational metrics in standard Prometheus text exposition format."""
    from app.main import get_runtime

    rt = get_runtime()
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
