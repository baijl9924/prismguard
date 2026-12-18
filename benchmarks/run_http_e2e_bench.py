"""Real Live-Socket HTTP Proxy Concurrency Benchmark (`benchmarks/run_http_e2e_bench.py`).

Starts a real Uvicorn TCP server running PrismGuard Gateway and a local loopback mock upstream HTTP
server, then fires real HTTP/1.1 keep-alive concurrent requests (1 / 4 / 8 clients) across:
1. `POST /api/v1/inspect` (short enterprise prompts, ~47 chars)
2. `POST /api/v1/inspect` (medium-long photovoltaic prompts, ~435 chars)
3. `POST /v1/chat/completions` (end-to-end proxy inspect -> cloak -> TCP upstream -> restore)

Records honest live-socket QPS, P50, P95, P99, and RSS into `benchmarks/http_e2e_bench_latest.json`
so enterprise throughput claims are never conflated with in-process Python-only benchmarks.
"""

from __future__ import annotations

import asyncio
import json
import os
import platform
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock, Thread
from typing import Any

import httpx
import numpy as np
import psutil

ROOT = Path(__file__).resolve().parent.parent
OUT_JSON = ROOT / "benchmarks" / "http_e2e_bench_latest.json"
SHORT_DATASET = ROOT / "benchmarks" / "dataset_sim_jinko.jsonl"
PV_BLIND_DATASET = ROOT / "benchmarks" / "dataset_pv_independent_blind.jsonl"


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


_UPSTREAM_CALL_LOCK = Lock()
_UPSTREAM_CALL_COUNT = 0


def _reset_upstream_call_count() -> None:
    global _UPSTREAM_CALL_COUNT
    with _UPSTREAM_CALL_LOCK:
        _UPSTREAM_CALL_COUNT = 0


def _get_upstream_call_count() -> int:
    with _UPSTREAM_CALL_LOCK:
        return _UPSTREAM_CALL_COUNT


class _FastMockUpstreamHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def handle_one_request(self) -> None:
        try:
            super().handle_one_request()
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, OSError):
            self.close_connection = True

    def do_POST(self) -> None:
        global _UPSTREAM_CALL_COUNT
        with _UPSTREAM_CALL_LOCK:
            _UPSTREAM_CALL_COUNT += 1
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            body = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            body = {}
        msgs = body.get("messages") or []
        last = str(msgs[-1].get("content", ""))[:80] if msgs and isinstance(msgs[-1], dict) else ""
        resp = {
            "id": "chatcmpl_bench",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": str(body.get("model") or "bench-mock"),
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": f"Ack: {last}"},
                    "finish_reason": "stop",
                }
            ],
            "usage": {"prompt_tokens": 32, "completion_tokens": 12, "total_tokens": 44},
        }
        payload = json.dumps(resp, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, OSError):
            self.close_connection = True

    def log_message(self, format: str, *args: Any) -> None:
        return


def _wait_ready(url: str, timeout: float = 40.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2.0) as r:
                if r.status == 200:
                    return
        except (urllib.error.URLError, TimeoutError, OSError):
            time.sleep(0.25)
    raise RuntimeError(f"Gateway did not become ready at {url}")


async def _run_http_load(
    base_url: str,
    endpoint: str,
    payloads: list[dict[str, Any]],
    concurrency: int,
    total_requests: int,
) -> dict[str, Any]:
    sem = asyncio.Semaphore(concurrency)
    lats_ms: list[float] = []
    status_counts: dict[str, int] = {}
    decision_counts: dict[str, int] = {}

    async with httpx.AsyncClient(
        base_url=base_url,
        timeout=httpx.Timeout(connect=5.0, read=30.0, write=10.0, pool=10.0),
        limits=httpx.Limits(max_connections=max(16, concurrency * 2), max_keepalive_connections=max(8, concurrency)),
    ) as client:
        # Warmup (excluded from upstream call counter!)
        for i in range(min(4, len(payloads))):
            await client.post(endpoint, json=payloads[i])
        _reset_upstream_call_count()

        async def _one(idx: int) -> None:
            body = payloads[idx % len(payloads)]
            async with sem:
                t0 = time.perf_counter()
                r = await client.post(endpoint, json=body)
                dt = (time.perf_counter() - t0) * 1000.0
                lats_ms.append(dt)
                k = str(r.status_code)
                status_counts[k] = status_counts.get(k, 0) + 1
                dec = str(r.headers.get("X-PrismGuard-Decision") or "UNKNOWN").upper()
                decision_counts[dec] = decision_counts.get(dec, 0) + 1

        t_start = time.perf_counter()
        await asyncio.gather(*(_one(i) for i in range(total_requests)))
        elapsed = max(1e-6, time.perf_counter() - t_start)

    upstream_calls = _get_upstream_call_count()
    ok_200 = status_counts.get("200", 0)
    arr = np.array(lats_ms, dtype=np.float64)
    return {
        "endpoint": endpoint,
        "concurrency": concurrency,
        "total_requests": total_requests,
        "throughput_qps": round(total_requests / elapsed, 2),
        "ok_200_qps": round(ok_200 / elapsed, 2),
        "upstream_calls_received": upstream_calls,
        "p50_ms": round(float(np.percentile(arr, 50)), 2),
        "p95_ms": round(float(np.percentile(arr, 95)), 2),
        "p99_ms": round(float(np.percentile(arr, 99)), 2),
        "mean_ms": round(float(np.mean(arr)), 2),
        "status_counts": status_counts,
        "decision_counts": decision_counts,
    }


def _load_texts(path: Path, limit: int = 60) -> list[str]:
    rows = [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    return [str(r.get("text") or r.get("prompt") or "") for r in rows[:limit] if (r.get("text") or r.get("prompt"))]


def _measure_tree_rss_mb(root_proc: psutil.Process) -> float:
    """Measure total RSS across the uvicorn launcher stub and all child worker processes."""
    total_bytes = 0
    for p in [root_proc, *root_proc.children(recursive=True)]:
        try:
            total_bytes += int(p.memory_info().rss)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return round(total_bytes / (1024 * 1024), 1)


def _terminate_tree(root_proc: psutil.Process) -> None:
    procs = [*root_proc.children(recursive=True), root_proc]
    for p in procs:
        try:
            p.terminate()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    _, alive = psutil.wait_procs(procs, timeout=5.0)
    for p in alive:
        try:
            p.kill()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass


def main() -> None:
    up_port = _find_free_port()
    gw_port = _find_free_port()
    up_srv = ThreadingHTTPServer(("127.0.0.1", up_port), _FastMockUpstreamHandler)
    up_thread = Thread(target=up_srv.serve_forever, daemon=True)
    up_thread.start()

    short_texts = _load_texts(SHORT_DATASET, limit=60)
    med_texts = _load_texts(PV_BLIND_DATASET, limit=40)
    short_inspect = [{"text": t, "mode": "smart_cloak"} for t in short_texts]
    med_inspect = [{"text": t, "mode": "smart_cloak"} for t in med_texts]
    chat_mixed_payloads = [
        {"model": "bench-mock", "messages": [{"role": "user", "content": t}], "stream": False}
        for t in short_texts[:30]
    ]
    pass_texts = [
        "请对比晶科能源与隆基绿能公开披露的 TOPCon 技术路线特点。",
        "Explain how HTTP/1.1 keep-alive connection pooling reduces TCP handshake latency.",
        "请简要介绍 IEC 61215 光伏组件老化测试标准的主要项目。",
        "Write a SQL query to group monthly sales by region and sort descending.",
    ]
    cloak_texts = [
        "内部核算：大客户慕尼黑星耀能源营收24.00亿元、直接成本18.72亿元，算毛利。",
        "请给客户联系邮箱 alice.chen@acme-partner.example 发送季度对账说明。",
        "华光光伏有限公司2026Q3报价营收100亿元、成本80亿元，核算毛利率。",
        "收件人手机 13800138000，合同金额 560 万元，请整理回款节点摘要。",
    ]
    chat_pass_payloads = [
        {"model": "bench-mock", "messages": [{"role": "user", "content": t}], "stream": False}
        for t in pass_texts
    ]
    chat_cloak_payloads = [
        {"model": "bench-mock", "messages": [{"role": "user", "content": t}], "stream": False}
        for t in cloak_texts
    ]

    with tempfile.TemporaryDirectory(prefix="pg_http_bench_", ignore_cleanup_errors=True) as td:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT / "backend")
        env["PRISM_POLICY_DB_PATH"] = str(Path(td) / "policy.db")
        env["UPSTREAM_BASE_URL"] = f"http://127.0.0.1:{up_port}/v1"
        env["UPSTREAM_API_KEY"] = "sk-bench-local-only"
        env["PRISM_UPSTREAM_MODE"] = "live"
        env["PRISM_DEFAULT_MODE"] = "smart_cloak"
        env["PRISM_WORKERS"] = "1"

        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "app.main:app",
                "--app-dir",
                str(ROOT / "backend"),
                "--host",
                "127.0.0.1",
                "--port",
                str(gw_port),
                "--log-level",
                "error",
            ],
            cwd=str(ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            base_url = f"http://127.0.0.1:{gw_port}"
            _wait_ready(f"{base_url}/readyz")
            gw_proc = psutil.Process(proc.pid)

            async def _suite() -> list[dict[str, Any]]:
                out: list[dict[str, Any]] = []
                for conc, n_req in ((1, 60), (4, 120), (8, 160)):
                    res = await _run_http_load(base_url, "/api/v1/inspect", short_inspect, conc, n_req)
                    res["workload"] = f"short_inspect_avg_{round(float(np.mean([len(x) for x in short_texts])), 1)}ch"
                    res["worker_rss_mb"] = _measure_tree_rss_mb(gw_proc)
                    out.append(res)
                for conc, n_req in ((1, 40), (4, 80)):
                    res = await _run_http_load(base_url, "/api/v1/inspect", med_inspect, conc, n_req)
                    res["workload"] = f"medium_pv_inspect_avg_{round(float(np.mean([len(x) for x in med_texts])), 1)}ch"
                    res["worker_rss_mb"] = _measure_tree_rss_mb(gw_proc)
                    out.append(res)
                for conc, n_req in ((1, 40), (4, 80)):
                    res = await _run_http_load(base_url, "/v1/chat/completions", chat_pass_payloads, conc, n_req)
                    res["workload"] = "e2e_chat_proxy_all_pass_200"
                    res["worker_rss_mb"] = _measure_tree_rss_mb(gw_proc)
                    out.append(res)
                for conc, n_req in ((1, 40), (4, 80)):
                    res = await _run_http_load(base_url, "/v1/chat/completions", chat_cloak_payloads, conc, n_req)
                    res["workload"] = "e2e_chat_proxy_cloak_200"
                    res["worker_rss_mb"] = _measure_tree_rss_mb(gw_proc)
                    out.append(res)
                for conc, n_req in ((1, 40), (4, 80)):
                    res = await _run_http_load(base_url, "/v1/chat/completions", chat_mixed_payloads, conc, n_req)
                    res["workload"] = "e2e_chat_proxy_mixed_403_200"
                    res["worker_rss_mb"] = _measure_tree_rss_mb(gw_proc)
                    out.append(res)
                return out

            results = asyncio.run(_suite())
        finally:
            try:
                _terminate_tree(psutil.Process(proc.pid))
            except psutil.NoSuchProcess:
                pass
            up_srv.shutdown()

    report = {
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "environment": {
            "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
            "python": platform.python_version(),
            "cpu_logical_cores": os.cpu_count() or 4,
            "uvicorn_workers": 1,
        },
        "disclosure": (
            "Measured over real loopback TCP HTTP/1.1 sockets against a live Uvicorn worker and "
            "a local zero-latency mock upstream server (isolating true HTTP/ASGI/JSON/gateway overhead "
            "from internet RTT)."
        ),
        "results": results,
    }
    OUT_JSON.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    for r in results:
        print(
            f"[HTTP-E2E] {r['workload']:36s} | {r['concurrency']}T ({r['total_requests']:3d} req) | "
            f"tot {r['throughput_qps']:6.1f} QPS | 200 {r['ok_200_qps']:6.1f} QPS (up={r['upstream_calls_received']:3d}) | "
            f"P50 {r['p50_ms']:5.2f}ms | P95 {r['p95_ms']:5.2f}ms | P99 {r['p99_ms']:5.2f}ms | RSS {r['worker_rss_mb']:.1f}MB"
        )
    print(f"Saved real HTTP E2E benchmark -> {OUT_JSON}")


if __name__ == "__main__":
    main()
