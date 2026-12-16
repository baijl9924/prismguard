"""PrismGuard Composition Root & Dependency Injection (`GatewayRuntime`, `GatewayConfig`, `require_runtime`).

Replaces reverse imports of `app.main.get_runtime` across routes and MCP dispatcher so:
- `GatewayRuntime` accepts explicit dependencies / `GatewayConfig` ("Accept dependencies, don't create them").
- FastAPI routes declare `rt: GatewayRuntime = Depends(require_runtime)` reading `request.app.state.runtime`.
- Tests can isolate runtimes via `create_app(runtime_override=...)` without mutating global singletons.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from fastapi import Request

from app.cloak.scaler import ConformalScaler
from app.cloak.vault import VaultManager
from app.config import DATA_DIR, Settings, settings
from app.engine.decision import PolicyDecisionEngine
from app.engine.kb_store import KnowledgeBaseStore
from app.engine.l1_scanner import L1Scanner
from app.engine.l2_semantic import L2SemanticEngine
from app.engine.oss_detectors import OpenSourceNEREngine
from app.engine.skeleton_arbiter import MonotonicSkeletonArbiter
from app.mcp_server import PrismMCPDispatcher
from app.proxy.audit import AuditStore
from app.proxy.upstream import UpstreamProxy

if TYPE_CHECKING:
    from app.proxy.gateway import GovernanceGateway


@dataclass(frozen=True)
class GatewayConfig:
    """Explicit path & runtime dependency configuration for constructing an isolated `GatewayRuntime`."""

    kb_db_path: Path | None = None
    vault_db_path: Path | None = None
    audit_db_path: Path | None = None
    eager_ner_warmup: bool = True

    @classmethod
    def default(cls, data_dir: Path | None = None) -> "GatewayConfig":
        base = data_dir or DATA_DIR
        return cls(
            kb_db_path=base / "prismguard_kb.db",
            vault_db_path=base / "prismguard_vaults.db",
            audit_db_path=base / "prismguard_audit.db",
            eager_ner_warmup=True,
        )


class GatewayRuntime:
    """Assembled runtime graph for PrismGuard Gateway (injectable for both production and isolated tests)."""

    def __init__(
        self,
        config: GatewayConfig | None = None,
        *,
        app_settings: Settings | None = None,
        kb: KnowledgeBaseStore | None = None,
        l1: L1Scanner | None = None,
        l2: L2SemanticEngine | None = None,
        oss_ner: OpenSourceNEREngine | None = None,
        arbiter: MonotonicSkeletonArbiter | None = None,
        decision: PolicyDecisionEngine | None = None,
        vaults: VaultManager | None = None,
        scaler: ConformalScaler | None = None,
        audit: AuditStore | None = None,
        upstream: Any | None = None,
        gateway: GovernanceGateway | None = None,
        mcp: PrismMCPDispatcher | None = None,
    ) -> None:
        from app.proxy.gateway import GovernanceGateway as _GovernanceGateway

        cfg = config or GatewayConfig.default()
        eff_settings = app_settings or settings

        self.config = cfg
        self.settings = eff_settings
        self.kb = kb if kb is not None else KnowledgeBaseStore(db_path=cfg.kb_db_path)
        self.l1 = l1 if l1 is not None else L1Scanner(self.kb)
        self.l2 = l2 if l2 is not None else L2SemanticEngine(self.kb)
        self.oss_ner = (
            oss_ner
            if oss_ner is not None
            else OpenSourceNEREngine(eager_warmup=cfg.eager_ner_warmup)
        )
        self.arbiter = arbiter if arbiter is not None else MonotonicSkeletonArbiter(eff_settings)
        self.decision = (
            decision
            if decision is not None
            else PolicyDecisionEngine(self.l1, self.l2, self.oss_ner, self.arbiter)
        )
        # SQLite WAL shared vault so HTTP gateway, multi-workers, & stdio MCP share sessions
        self.vaults = (
            vaults
            if vaults is not None
            else VaultManager(shared_db_path=cfg.vault_db_path)
        )
        self.scaler = scaler if scaler is not None else ConformalScaler()
        self.audit = audit if audit is not None else AuditStore(db_path=cfg.audit_db_path)
        self.upstream = upstream if upstream is not None else UpstreamProxy(eff_settings)
        self.gateway: GovernanceGateway = gateway if gateway is not None else _GovernanceGateway(self)
        self.mcp = mcp if mcp is not None else PrismMCPDispatcher(self)


_runtime_lock = threading.Lock()
_default_runtime: GatewayRuntime | None = None


def get_runtime() -> GatewayRuntime:
    """Return the process-default `GatewayRuntime` (lazily initialized, thread-safe)."""
    global _default_runtime
    if _default_runtime is None:
        with _runtime_lock:
            if _default_runtime is None:
                _default_runtime = GatewayRuntime()
    return _default_runtime


def set_default_runtime(rt: GatewayRuntime | None) -> None:
    """Override or reset the process-default `GatewayRuntime` (primarily for isolated test fixtures)."""
    global _default_runtime
    with _runtime_lock:
        _default_runtime = rt


def require_runtime(request: Request) -> GatewayRuntime:
    """FastAPI dependency resolving `request.app.state.runtime` with fallback to process-default runtime."""
    state_rt = getattr(request.app.state, "runtime", None)
    if state_rt is not None:
        return state_rt
    return get_runtime()
