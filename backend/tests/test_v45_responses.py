"""Responses replay limits, structured tool compression and terminal event ordering."""

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.routes.responses_helpers import (
    _NativeResponsesSseAdapter,
    _dispatch_native_sse_frame,
    has_minimal_responses_structure,
    preflight_native_responses_stream,
)
from app.routes.responses_proxy import (
    _merge_prior_chat_history,
    _ResponseSessionLinkStore,
    _truncate_oversized_history,
)


def test_window_reserves_current_messages_and_whole_turns() -> None:
    prior = [{"role": role, "content": str(i)} for i in range(16) for role in ("user", "assistant")]
    current = [{"role": "system", "content": "Respond in Spanish."}, {"role": "user", "content": "Why?"}]
    msgs = _merge_prior_chat_history(prior, current, current_has_instructions=True)
    assert msgs == current[:1] + prior[2:] + current[1:]
    turn: list[dict[str, Any]] = [
        {"role": "user"},
        {"role": "assistant", "tool_calls": [{"id": "c"}]},
        {"role": "tool", "tool_call_id": "c"},
        {"role": "assistant"},
    ]
    assert _merge_prior_chat_history(turn, prior[:29]) == prior[:29]
    with TestClient(app) as c:
        r = c.post("/v1/responses", json={"model": "demo", "instructions": "Be brief.", "input": prior})
        assert r.status_code == 400 and r.json()["error"]["code"] == "current_turn_too_large"


def test_large_tool_fields_are_json_and_pair_survives(tmp_path: Path) -> None:
    store = _ResponseSessionLinkStore(db_path=tmp_path / "links.db")
    args = json.dumps({"items": "a" * 310000})
    call = {"id": "call_1", "function": {"name": "run", "arguments": args}, "type": "function"}
    history: list[dict[str, Any]] = [
        {"role": "user", "content": "Run"},
        {"role": "assistant", "tool_calls": [call]},
        {"role": "tool", "tool_call_id": "call_1", "content": args},
    ]
    store.bind("resp_large", "tenant", "session", history=history)
    assert store.resolve_with_history_status("resp_large", "tenant").history == history
    small = _truncate_oversized_history(history, 4096)
    assert len(json.dumps(small)) < 4096
    assert json.loads(small[1]["tool_calls"][0]["function"]["arguments"])
    assert json.loads(small[2]["content"])


@pytest.mark.parametrize("ct", ["", "text/event-streaming", "application/json"])
@pytest.mark.asyncio
async def test_sse_requires_exact_content_type(ct: str) -> None:
    r = httpx.Response(200, headers={"Content-Type": ct}, content=b"data: {}\n\n")
    assert (await preflight_native_responses_stream(r))[0] == "invalid_upstream_content_type"


@pytest.mark.asyncio
async def test_done_waits_for_valid_terminal() -> None:
    async def bind(*args: Any) -> None:
        pass

    adapter = _NativeResponsesSseAdapter(response_id="r", request_id="q")
    frames, failed = await _dispatch_native_sse_frame(adapter, "", "[DONE]", None, "r", bind)
    assert failed and "event: error" in frames[0] and "response.failed" in frames[1]
    assert "[DONE]" not in "".join(frames)
    adapter.saw_terminal_event = True
    frames, failed = await _dispatch_native_sse_frame(adapter, "", "[DONE]", None, "r", bind)
    assert not failed and frames == ["data: [DONE]\n\n"]
    assert not has_minimal_responses_structure({"status": "completed"})
    assert not has_minimal_responses_structure({"id": " ", "output": []})
    assert not has_minimal_responses_structure({"id": "r", "output": [1]})
    assert has_minimal_responses_structure({"id": "r", "status": "completed", "output": []})
