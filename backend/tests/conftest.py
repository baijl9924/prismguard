"""Shared pytest fixtures for isolated interface-level testing (Category 2 SQLite WAL + Category 4 Upstream Adapter)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, AsyncIterator

import pytest
from fastapi import FastAPI

from app.cloak.vault import VaultManager
from app.main import create_app
from app.proxy.audit import AuditStore
from app.proxy.upstream.protocol import UpstreamCompletion, UpstreamStreamEvent
from app.runtime import GatewayConfig, GatewayRuntime, get_runtime


@dataclass
class RecordedUpstreamCall:
    kind: str
    messages: list[dict[str, Any]]
    model: str | None
    session_id: str | None
    extra_params: dict[str, Any] = field(default_factory=dict)


class ScriptedUpstreamAdapter:
    """Category 4 test Adapter satisfying the UpstreamProxy interface without live network calls."""

    def __init__(self) -> None:
        self.calls: list[RecordedUpstreamCall] = []
        self._stream_queues: list[list[UpstreamStreamEvent]] = []
        self._completions: list[UpstreamCompletion] = []

    def enqueue_stream_events(self, events: list[UpstreamStreamEvent]) -> None:
        self._stream_queues.append(list(events))

    def enqueue_completion(self, completion: UpstreamCompletion) -> None:
        self._completions.append(completion)

    async def startup(self) -> None:
        return None

    async def shutdown(self) -> None:
        return None

    def get_async_client(self) -> Any:
        return None

    def effective_mode(self, override: str | None = None, *, for_anthropic: bool = False) -> str:
        return override or "mock"

    def is_native_anthropic_configured(self) -> bool:
        return False

    def build_headers(self, base_url: str, session_id: str) -> dict[str, str]:
        return {"Authorization": "Bearer test-scripted"}

    async def stream_chat_events(
        self,
        messages: list[dict[str, Any]],
        *,
        model: str | None = None,
        session_id: str | None = None,
        upstream_mode_override: str | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
        allow_fallback_mock: bool = False,
        extra_params: dict[str, Any] | None = None,
    ) -> AsyncIterator[UpstreamStreamEvent]:
        self.calls.append(
            RecordedUpstreamCall(
                kind="stream",
                messages=[dict(m) for m in messages],
                model=model,
                session_id=session_id,
                extra_params=dict(extra_params or {}),
            )
        )
        events = self._stream_queues.pop(0) if self._stream_queues else [
            UpstreamStreamEvent(type="content_delta", text="OK"),
            UpstreamStreamEvent(type="finish_reason", finish_reason="stop"),
        ]
        for ev in events:
            yield ev

    async def complete_chat_structured(
        self,
        messages: list[dict[str, Any]],
        *,
        model: str | None = None,
        session_id: str | None = None,
        upstream_mode_override: str | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
        allow_fallback_mock: bool = False,
        extra_params: dict[str, Any] | None = None,
    ) -> UpstreamCompletion:
        self.calls.append(
            RecordedUpstreamCall(
                kind="complete",
                messages=[dict(m) for m in messages],
                model=model,
                session_id=session_id,
                extra_params=dict(extra_params or {}),
            )
        )
        if self._completions:
            return self._completions.pop(0)
        return UpstreamCompletion(content="OK", finish_reason="stop")


@pytest.fixture
def make_isolated_gateway_app(tmp_path: Path):
    """Factory creating an isolated FastAPI app backed by real tmp_path SQLite WAL + ScriptedUpstreamAdapter.

    Reuses the process's loaded read-only ONNX/L1/NER engines for <10ms fixture setup while
    isolating Vault, Audit, GovernanceGateway, and Upstream completely from global state.
    """
    counter = 0

    def _factory(
        *,
        upstream: ScriptedUpstreamAdapter | None = None,
        budget_limit: int | None = None,
    ) -> tuple[FastAPI, GatewayRuntime, ScriptedUpstreamAdapter]:
        nonlocal counter
        counter += 1
        base = get_runtime()
        adapter = upstream or ScriptedUpstreamAdapter()
        vault_db = tmp_path / f"vaults_{counter}.db"
        audit_db = tmp_path / f"audit_{counter}.db"
        rt = GatewayRuntime(
            config=GatewayConfig(
                kb_db_path=None,
                vault_db_path=vault_db,
                audit_db_path=audit_db,
                eager_ner_warmup=False,
            ),
            kb=base.kb,
            l1=base.l1,
            l2=base.l2,
            oss_ner=base.oss_ner,
            arbiter=base.arbiter,
            decision=base.decision,
            vaults=VaultManager(
                shared_db_path=vault_db,
                budget_limit=budget_limit,
                enable_privacy_budget=(budget_limit is not None),
            ),
            audit=AuditStore(db_path=audit_db),
            upstream=adapter,
        )
        isolated_app = create_app(runtime_override=rt)
        return isolated_app, rt, adapter

    return _factory
