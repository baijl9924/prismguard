"""PrismGuard FastAPI Main Application (V3.4 Modular Universal AI Security Gateway).

Wires:
- GatewayRuntime singleton (SQLite WAL KB, L1/L2/OSS-NER/Skeleton Arbiter, Encrypted WAL Vault, Audit, Upstream, MCP)
- Lifespan connection pool startup/shutdown & hardened CORS headers
- Modular routers under `app.routes.*` (OpenAI, Anthropic, MCP Streamable HTTP, Files, Console, Admin/Metrics)
- Single-port SPA static hosting (`frontend/dist`) with canonical path confinement
"""

from __future__ import annotations

import inspect
import threading
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.cloak.scaler import ConformalScaler
from app.cloak.vault import VaultManager
from app.config import APP_VERSION, DATA_DIR, FRONTEND_DIST_DIR, settings
from app.engine.decision import PolicyDecisionEngine
from app.engine.kb_store import KnowledgeBaseStore
from app.engine.l1_scanner import L1Scanner
from app.engine.l2_semantic import L2SemanticEngine
from app.engine.oss_detectors import OpenSourceNEREngine
from app.engine.skeleton_arbiter import MonotonicSkeletonArbiter
from app.mcp_server import PrismMCPDispatcher
from app.proxy.audit import AuditStore
from app.proxy.upstream import UpstreamProxy
from app.routes import (
    admin_api,
    anthropic_proxy,
    console_api,
    files_api,
    mcp_http,
    openai_proxy,
)

# Re-export key helpers for backward compatibility with tests and external callers
from app.routes.proxy_helpers import (  # noqa: F401
    _cloak_messages_with_inspected,
    _derive_conversation_session_id,
    _extract_message_inspect_segments,
)
from app.routes.security import (  # noqa: F401
    _read_upload_bounded,
    verify_admin_request,
    verify_mcp_request,
)


class GatewayRuntime:
    def __init__(self) -> None:
        kb_sig = inspect.signature(KnowledgeBaseStore.__init__)
        if "db_path" in kb_sig.parameters:
            self.kb = KnowledgeBaseStore(db_path=DATA_DIR / "prismguard_kb.db")  # type: ignore[call-arg]
        else:
            self.kb = KnowledgeBaseStore()
        self.l1 = L1Scanner(self.kb)
        self.l2 = L2SemanticEngine(self.kb)
        self.oss_ner = OpenSourceNEREngine()
        self.arbiter = MonotonicSkeletonArbiter(settings)
        self.decision = PolicyDecisionEngine(self.l1, self.l2, self.oss_ner, self.arbiter)
        # Enable SQLite WAL shared vault so HTTP gateway, multi-workers, & stdio MCP share sessions!
        self.vaults = VaultManager(shared_db_path=DATA_DIR / "prismguard_vaults.db")
        self.scaler = ConformalScaler()
        self.audit = AuditStore()
        self.upstream = UpstreamProxy(settings)
        self.mcp = PrismMCPDispatcher(self)


_runtime_lock = threading.Lock()
runtime: GatewayRuntime | None = None


def get_runtime() -> GatewayRuntime:
    global runtime
    if runtime is None:
        with _runtime_lock:
            if runtime is None:
                runtime = GatewayRuntime()
    return runtime


@asynccontextmanager
async def lifespan(_app: FastAPI):
    rt = get_runtime()
    await rt.upstream.startup()
    try:
        yield
    finally:
        await rt.upstream.shutdown()


app = FastAPI(
    title="PrismGuard LLM Security Gateway",
    version=APP_VERSION,
    description="<100ms Semantic-Preserving Conformal-Cloaking Universal AI Security Gateway (OpenAI + Anthropic + MCP + Document/Encrypted/Multimodal Guard)",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins,
    allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$",
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["*"],
    expose_headers=[
        "Mcp-Session-Id",
        "MCP-Protocol-Version",
        "X-PrismGuard-Request-Id",
        "X-PrismGuard-Decision",
        "X-PrismGuard-Mode",
        "X-PrismGuard-Session",
        "X-PrismGuard-Numeric-Profile",
        "X-PrismGuard-Multimodal-Images",
        "X-PrismGuard-Detect-Ms",
        "request-id",
    ],
)

# Mount modular API & protocol routers
app.include_router(admin_api.router)
app.include_router(mcp_http.router)
app.include_router(console_api.router)
app.include_router(files_api.router)
app.include_router(openai_proxy.router)
app.include_router(anthropic_proxy.router)


# Single-Port Frontend Static Hosting (frontend/dist)
if FRONTEND_DIST_DIR.exists():
    assets_dir = FRONTEND_DIST_DIR / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}")
    async def serve_spa(full_path: str):
        if (
            full_path.startswith("api/")
            or full_path.startswith("v1/")
            or full_path.startswith("demo/")
            or full_path == "mcp"
            or full_path.startswith("mcp/")
            or full_path == "metrics"
        ):
            raise HTTPException(status_code=404, detail="API route not found")
        # P0-1: Canonical path confinement prevents Windows drive-letter & traversal arbitrary file read!
        dist_root = FRONTEND_DIST_DIR.resolve()
        if full_path:
            if "\x00" in full_path or "\\" in full_path or ":" in full_path:
                raise HTTPException(status_code=403, detail="Forbidden path")
            try:
                raw_p = Path(full_path)
                if raw_p.is_absolute() or ".." in raw_p.parts:
                    raise HTTPException(status_code=403, detail="Forbidden path")
                candidate = (dist_root / full_path).resolve()
                candidate.relative_to(dist_root)
                is_reg = candidate.is_file()
            except HTTPException:
                raise
            except (ValueError, OSError):
                raise HTTPException(status_code=403, detail="Forbidden path")
            if is_reg:
                return FileResponse(str(candidate))
        return FileResponse(str(dist_root / "index.html"))
