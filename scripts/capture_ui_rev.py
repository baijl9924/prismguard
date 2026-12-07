"""Capture Playwright 1440x900 + 1024x768 screenshots, E2E assertions & bundle metrics for a UI revision."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent


def wait_for_health(url: str, timeout: float = 30.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as r:
                if r.status == 200:
                    return
        except Exception:
            time.sleep(0.35)
    raise RuntimeError(f"Server did not become healthy at {url}")


def measure_dist_bundle() -> dict:
    dist_assets = ROOT / "frontend" / "dist" / "assets"
    files = []
    entry_js_kb = 0.0
    total_js_kb = 0.0
    for f in sorted(dist_assets.glob("*")):
        kb = round(f.stat().st_size / 1024.0, 1)
        files.append({"name": f.name, "kb": kb})
        if f.suffix == ".js":
            total_js_kb += kb
            if f.name.startswith("index-"):
                entry_js_kb = kb
    return {
        "entry_js_kb": round(entry_js_kb, 1),
        "total_js_kb": round(total_js_kb, 1),
        "assets": files,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rev", type=str, required=True)
    parser.add_argument("--port", type=int, default=8096)
    args = parser.parse_args()

    out_dir = ROOT / ".judge_runs" / f"ui_{args.rev}"
    shots_dir = out_dir / "screenshots"
    shots_dir.mkdir(parents=True, exist_ok=True)

    bench_report = json.loads((ROOT / "benchmarks" / "report_latest.json").read_text(encoding="utf-8"))
    expected_cost_str = f"${bench_report['baselines']['prismguard_strict']['cost_per_1k_requests_usd']:.4f}"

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
            str(args.port),
            "--log-level",
            "warning",
        ],
        cwd=str(ROOT),
    )
    console_errors: list[str] = []
    page_errors: list[str] = []
    assertions: list[dict] = []

    def _record(name: str, passed: bool, detail: str = "") -> None:
        assertions.append({"check": name, "passed": passed, "detail": detail})
        if not passed:
            raise AssertionError(f"Playwright UI E2E failed [{name}]: {detail}")

    try:
        base_url = f"http://127.0.0.1:{args.port}"
        wait_for_health(f"{base_url}/api/health", timeout=35.0)

        with sync_playwright() as p:
            try:
                browser = p.chromium.launch(channel="msedge", headless=True)
            except Exception:
                browser = p.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1440, "height": 900}, device_scale_factor=1)
            page = context.new_page()
            page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
            page.on("pageerror", lambda err: page_errors.append(str(err)))

            page.request.put(f"{base_url}/api/policy", data={"mode": "smart_cloak", "upstream_mode": "mock"})
            page.goto(base_url, wait_until="networkidle")
            page.wait_for_timeout(350)

            # 0. Empty state screenshot (bonus check)
            page.screenshot(path=str(shots_dir / "00_console_empty.png"), full_page=False)

            # 1. CLOAK scenario
            page.get_by_test_id("preset-cloak_fin").click()
            page.wait_for_timeout(2600)
            reply_text = page.get_by_test_id("employee-reply-panel").inner_text()
            verdict = page.get_by_test_id("decision-action-label").inner_text().strip()
            _record("cloak_verdict_and_restored_values", verdict == "CLOAK" and "慕尼黑星耀能源" in reply_text and "20.00亿元" in reply_text, f"verdict={verdict}")
            _record("no_raw_markdown_asterisks", "**" not in reply_text, "clean markdown")
            page.screenshot(path=str(shots_dir / "01_console_cloak.png"), full_page=False)

            # Verify Telemetry & Logs inspector tabs work cleanly
            page.get_by_test_id("inspector-tab-telemetry").click()
            page.wait_for_timeout(200)
            page.screenshot(path=str(shots_dir / "01b_console_telemetry.png"), full_page=False)
            page.get_by_test_id("inspector-tab-wiretap").click()
            page.wait_for_timeout(150)

            # 2. BLOCK scenario
            page.get_by_test_id("preset-block_proc").click()
            page.wait_for_timeout(900)
            blk_verdict = page.get_by_test_id("decision-action-label").inner_text().strip()
            blk_card_visible = page.get_by_test_id("block-incident-card").is_visible()
            body_text = page.locator("body").inner_text()
            _record("block_verdict_and_zero_egress", blk_verdict == "BLOCK" and blk_card_visible and "0 字节外发" in body_text, f"verdict={blk_verdict}")
            page.screenshot(path=str(shots_dir / "02_console_block.png"), full_page=False)

            # 3. PASS scenario
            page.get_by_test_id("preset-pass_pub").click()
            page.wait_for_timeout(1500)
            pass_verdict = page.get_by_test_id("decision-action-label").inner_text().strip()
            _record("pass_public_pv_verdict", pass_verdict == "PASS", f"verdict={pass_verdict}")

            # 4. Strict mode check
            page.get_by_test_id("mode-strict").click()
            page.wait_for_timeout(250)
            page.get_by_test_id("preset-cloak_fin").click()
            page.wait_for_timeout(900)
            strict_verdict = page.get_by_test_id("decision-action-label").inner_text().strip()
            _record("strict_mode_blocks_finance", strict_verdict == "BLOCK", f"verdict={strict_verdict}")
            page.get_by_test_id("mode-smart").click()
            page.wait_for_timeout(200)

            # 5. KB & Policy Studio page
            page.get_by_test_id("nav-kb").click()
            page.wait_for_timeout(450)
            page.get_by_test_id("btn-demo-import").click()
            page.wait_for_timeout(800)
            kb_text = page.locator("body").inner_text()
            _record("kb_hot_reload_toast", "批量热更新完成" in kb_text and "ms" in kb_text, "hot reload ok")
            page.screenshot(path=str(shots_dir / "03_kb_hotreload.png"), full_page=False)
            page.request.post(f"{base_url}/api/kb/reset")

            # 6. Benchmark Lab page
            page.get_by_test_id("nav-benchmark").click()
            page.wait_for_timeout(1200)
            cost_ui = page.get_by_test_id("kpi-cost-value").inner_text().strip()
            canvas_count = page.locator("canvas").count()
            _record("benchmark_cost_sync", cost_ui == expected_cost_str, f"ui={cost_ui} expected={expected_cost_str}")
            _record("benchmark_echarts_rendered", canvas_count >= 2, f"canvas_count={canvas_count}")
            page.screenshot(path=str(shots_dir / "04_benchmark.png"), full_page=False)

            # 7. Narrow viewport 1024x768 check
            page.set_viewport_size({"width": 1024, "height": 768})
            page.get_by_test_id("nav-console").click()
            page.wait_for_timeout(400)
            overflow = page.evaluate("() => document.documentElement.scrollWidth > document.documentElement.clientWidth + 2")
            _record("narrow_1024x768_no_overflow", not overflow, f"overflow={overflow}")
            _record("zero_console_errors", len(console_errors) == 0, f"errors={console_errors}")
            _record("zero_page_errors", len(page_errors) == 0, f"errors={page_errors}")
            browser.close()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()

    bundle = measure_dist_bundle()
    report = {
        "revision": args.rev,
        "bundle": bundle,
        "total_assertions": len(assertions),
        "passed_assertions": sum(1 for a in assertions if a["passed"]),
        "console_errors": console_errors,
        "page_errors": page_errors,
        "assertions": assertions,
    }
    (out_dir / "ui_e2e_report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    (ROOT / "benchmarks" / "playwright_e2e_latest.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(
        f"[UI {args.rev}] {report['passed_assertions']}/{report['total_assertions']} Playwright PASSED | "
        f"Entry JS={bundle['entry_js_kb']} KB | Total JS={bundle['total_js_kb']} KB | errors={len(console_errors)+len(page_errors)}"
    )


if __name__ == "__main__":
    main()
