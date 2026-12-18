"""Exercise completed, failed, rejected, cancelled and timed-out pool submissions."""

import asyncio
import queue
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
from app.engine.l2_semantic import L2SemanticEngine
from app.engine.l2_semantic import prefilter
from app.engine.kb_store import KnowledgeBaseStore


def test_pool_conservation(monkeypatch: pytest.MonkeyPatch) -> None:
    engine = L2SemanticEngine(KnowledgeBaseStore())
    initial = engine.get_pool_telemetry()
    engine.encode(["test sentence"])
    monkeypatch.setattr(engine, "_session_pool", queue.Queue())
    monkeypatch.setattr(engine, "_wait_limit", 0.002)
    with pytest.raises(TimeoutError):
        engine.encode(["queue"])
    entered = threading.Event()
    resume = threading.Event()

    def cancel(texts: list[str]) -> None:
        entered.set()
        assert resume.wait(5)
        raise asyncio.CancelledError()

    monkeypatch.setattr(engine, "_admission_limit", 1)
    monkeypatch.setattr(engine, "_encode_admitted", cancel)
    with ThreadPoolExecutor(1) as ex:
        f = ex.submit(engine.encode, ["cancel"])
        try:
            assert entered.wait(5)
            with pytest.raises(RuntimeError, match="admission"):
                engine.encode(["reject"])
        finally:
            resume.set()
        with pytest.raises(asyncio.CancelledError):
            f.result()

    def fail(texts: list[str]) -> None:
        raise ValueError("test")

    monkeypatch.setattr(engine, "_encode_admitted", fail)
    with pytest.raises(ValueError):
        engine.encode(["fail"])
    final = engine.get_pool_telemetry()
    assert final["submitted"] - initial["submitted"] == 5
    for name in ("completed", "cancelled", "queue_timeout", "rejected", "failed"):
        assert final[name] - initial[name] == 1
    assert final["in_flight"] == final["queue_waiters"] == 0
    assert final["dropped"] == final["dropped_requests"] == 3


def test_prefilter_window_stripping_is_equivalent() -> None:
    sample = "中A" + "".join(map(chr, range(2048))) + "。中" + "".join(map(chr, prefilter._BG_STRIP_TABLE))
    assert prefilter._WINDOW_STRIP_RE.sub("", sample) == sample.translate(prefilter._BG_STRIP_TABLE)
