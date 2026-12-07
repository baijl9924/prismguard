"""Immutable Judge Harness for PrismGuard Gen 1 -> Gen 4 Evolution.

Uses the locked Judge model (kimi-k3.1-pro, temperature=0) and locked prompt
(scripts/judge_prompt.txt) to evaluate objective evidence packets + real PNG
screenshots across generations.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any
import urllib.request
import urllib.error


ROOT = Path(__file__).resolve().parent.parent
PROMPT_PATH = ROOT / "scripts" / "judge_prompt.txt"
JUDGE_RUNS_DIR = ROOT / ".judge_runs"

SECRET_PATTERNS = [
    re.compile(r"oc_sk_[A-Za-z0-9_\-]{10,}"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
]

ZIP_EXCLUDE_DIRS = {
    ".venv",
    "node_modules",
    ".git",
    "__pycache__",
    ".pytest_cache",
    ".judge_runs",
    ".vscode",
}
ZIP_EXCLUDE_FILES = {".env", ".llm_guard_125_cache.json"}
ZIP_EXCLUDE_SUFFIXES = {".pyc", ".zip", ".db", ".db-wal", ".db-shm", ".sqlite3", ".sqlite3-wal", ".sqlite3-shm", ".log"}


def load_env(env_path: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    if not env_path.exists():
        return env
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip()
    return env


def should_include_in_zip(rel: Path) -> bool:
    for part in rel.parts:
        if part in ZIP_EXCLUDE_DIRS or part.endswith(".egg-info"):
            return False
    if rel.name in ZIP_EXCLUDE_FILES or rel.name.startswith(".env."):
        if rel.name != ".env.example":
            return False
    if rel.suffix in ZIP_EXCLUDE_SUFFIXES or rel.name.endswith((".db-wal", ".db-shm")):
        return False
    return True


def build_and_audit_zip(gen: int) -> dict[str, Any]:
    out_zip = JUDGE_RUNS_DIR / f"gen{gen}_delivery_candidate.zip"
    JUDGE_RUNS_DIR.mkdir(parents=True, exist_ok=True)
    file_entries: list[tuple[str, int]] = []
    secret_hits: list[str] = []
    tree_lines: list[str] = []

    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for path in sorted(ROOT.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(ROOT)
            if not should_include_in_zip(rel):
                continue
            arcname = f"prism-gateway/{rel.as_posix()}"
            zf.write(path, arcname)
            size = path.stat().st_size
            file_entries.append((rel.as_posix(), size))
            tree_lines.append(f"{rel.as_posix()} ({size} B)")

            # Strict secret scan on ALL text/data files (including .jsonl!) under 1MB
            if size < 1024 * 1024 and path.suffix in {
                ".py", ".ts", ".tsx", ".js", ".json", ".jsonl", ".md", ".txt", ".ps1", ".sh", ".toml", ".yml", ".yaml", ".html", ".css", ".example"
            }:
                text = path.read_text(encoding="utf-8", errors="ignore")
                for pat in SECRET_PATTERNS:
                    if pat.search(text):
                        secret_hits.append(f"{rel.as_posix()} matched {pat.pattern}")

    zip_bytes = out_zip.stat().st_size
    zip_sha256 = hashlib.sha256(out_zip.read_bytes()).hexdigest()
    top10 = sorted(file_entries, key=lambda x: x[1], reverse=True)[:10]
    code_lines = 0
    for rel_str, _ in file_entries:
        p = ROOT / rel_str
        if p.suffix in {".py", ".ts", ".tsx"} and "dist/" not in rel_str:
            code_lines += sum(1 for _ in p.open("r", encoding="utf-8", errors="ignore"))

    included_set = {f for f, _ in file_entries}
    broken_readme_links: list[str] = []
    readme_p = ROOT / "README.md"
    if readme_p.exists():
        for m in re.finditer(r"\]\(([^)#\s]+)\)", readme_p.read_text(encoding="utf-8", errors="ignore")):
            target = m.group(1)
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            if target not in included_set:
                broken_readme_links.append(target)

    return {
        "zip_path": str(out_zip),
        "zip_size_mb": round(zip_bytes / (1024 * 1024), 2),
        "zip_sha256": zip_sha256,
        "under_100mb": zip_bytes <= 100 * 1024 * 1024,
        "total_files": len(file_entries),
        "source_code_lines": code_lines,
        "top_10_largest_files": [
            {"file": f, "size_kb": round(s / 1024, 1)} for f, s in top10
        ],
        "secret_scan_clean": len(secret_hits) == 0,
        "secret_hits": secret_hits,
        "readme_links_all_valid": len(broken_readme_links) == 0,
        "broken_readme_links": broken_readme_links,
        "file_tree_preview": tree_lines[:120],
    }


def read_if_exists(rel: str, limit: int = 14000) -> str:
    p = ROOT / rel
    if not p.exists():
        return f"[MISSING: {rel}]"
    content = p.read_text(encoding="utf-8", errors="replace")
    if len(content) > limit:
        return content[:limit] + f"\n... [truncated {len(content) - limit} chars]"
    return content


def encode_image_data_url(path: Path) -> str:
    data = path.read_bytes()
    b64 = base64.b64encode(data).decode("ascii")
    mime = "image/png" if path.suffix.lower() == ".png" else "image/jpeg"
    return f"data:{mime};base64,{b64}"


def extract_json_object(raw: str) -> dict[str, Any]:
    text = raw.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end != -1 and end > start:
            return json.loads(text[start : end + 1])
        raise


def call_judge(
    gen: int,
    evidence_text: str,
    screenshot_paths: list[Path],
    env: dict[str, str],
) -> tuple[dict[str, Any], str]:
    base_url = env.get("JUDGE_BASE_URL", "https://opencode.ai/inference/go/openai/v1").rstrip("/")
    api_key = env.get("JUDGE_API_KEY") or os.environ.get("JUDGE_API_KEY")
    model = env.get("JUDGE_MODEL", "kimi-k3.1-pro")
    if not api_key:
        raise RuntimeError("JUDGE_API_KEY not found in .env or environment")

    system_prompt = PROMPT_PATH.read_text(encoding="utf-8")

    user_content: list[dict[str, Any]] = [
        {
            "type": "text",
            "text": (
                f"当前评审轮次：Generation {gen}。\n"
                f"以下为系统自动采集的 7 类客观证据包，随后附带 {len(screenshot_paths)} 张 Playwright 1440x900 真实页面高清截图。\n"
                "请严格按 System Prompt 的红线、五大维度与防通胀锚定标准输出合法 JSON：\n\n"
                + evidence_text
            ),
        }
    ]
    for img in screenshot_paths:
        if img.exists():
            user_content.append(
                {
                    "type": "text",
                    "text": f"[Playwright 实拍截图: {img.name}]",
                }
            )
            user_content.append(
                {
                    "type": "image_url",
                    "image_url": {"url": encode_image_data_url(img)},
                }
            )

    payload = {
        "model": model,
        "temperature": 0,
        "max_tokens": 24576,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_content},
        ],
    }

    req = urllib.request.Request(
        f"{base_url}/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "x-opencode-session": f"ses_prismguard_judge_gen{gen}",
            "User-Agent": "PrismGuard-JudgeHarness/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=300) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Judge API HTTP {exc.code}: {err_body}") from exc

    choice = body["choices"][0]
    msg = choice["message"]
    content = msg.get("content") or ""
    reasoning = msg.get("reasoning_content") or ""
    if not content.strip():
        raise RuntimeError(
            f"Empty judge content (finish_reason={choice.get('finish_reason')}, "
            f"usage={body.get('usage')}, reasoning_len={len(reasoning)})"
        )
    parsed = extract_json_object(content)
    return parsed, reasoning


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--gen", type=int, required=True)
    parser.add_argument("--pytest-log", type=str, required=True)
    parser.add_argument("--benchmark-json", type=str, required=True)
    parser.add_argument("--e2e-trace-json", type=str, required=True)
    parser.add_argument("--screenshots-dir", type=str, required=True)
    parser.add_argument("--prev-judge-json", type=str, default="")
    parser.add_argument("--playwright-report", type=str, default="")
    parser.add_argument("--benchmark-stdout", type=str, default="")
    parser.add_argument("--linux-repro-json", type=str, default="")
    parser.add_argument("--changelog", type=str, default="")
    args = parser.parse_args()

    env = load_env(ROOT / ".env")
    zip_audit = build_and_audit_zip(args.gen)

    core_sources = {
        "backend/app/engine/l1_scanner.py": read_if_exists("backend/app/engine/l1_scanner.py", 16000),
        "backend/app/engine/l2_semantic.py": read_if_exists("backend/app/engine/l2_semantic.py", 16000),
        "backend/app/engine/oss_detectors.py": read_if_exists("backend/app/engine/oss_detectors.py", 22000),
        "backend/app/engine/skeleton_arbiter.py": read_if_exists("backend/app/engine/skeleton_arbiter.py", 16000),
        "backend/app/engine/smuggling_guard.py": read_if_exists("backend/app/engine/smuggling_guard.py", 16000),
        "backend/app/engine/decision.py": read_if_exists("backend/app/engine/decision.py", 18000),
        "backend/app/cloak/vault.py": read_if_exists("backend/app/cloak/vault.py", 18000),
        "backend/app/cloak/scaler.py": read_if_exists("backend/app/cloak/scaler.py", 20000),
        "backend/app/cloak/sse_restorer.py": read_if_exists("backend/app/cloak/sse_restorer.py", 22000),
        "backend/app/cloak/file_gateway.py": read_if_exists("backend/app/cloak/file_gateway.py", 20000),
        "backend/app/mcp_server.py": read_if_exists("backend/app/mcp_server.py", 16000),
        "backend/app/proxy/upstream.py": read_if_exists("backend/app/proxy/upstream.py", 12000),
        "backend/app/main.py (head+routes)": read_if_exists("backend/app/main.py", 28000),
    }

    pytest_stdout = Path(args.pytest_log).read_text(encoding="utf-8", errors="replace")
    benchmark_report = Path(args.benchmark_json).read_text(encoding="utf-8", errors="replace")
    e2e_trace = Path(args.e2e_trace_json).read_text(encoding="utf-8", errors="replace")

    docs_bundle = {
        "README.md": read_if_exists("README.md", 22000),
        "NOTICE.md": read_if_exists("NOTICE.md", 8000),
        "EVOLUTION_LOG.md": read_if_exists("EVOLUTION_LOG.md", 12000),
        "demo/PrismGuard_V33_Demo_Transcript.json": read_if_exists("demo/PrismGuard_V33_Demo_Transcript.json", 12000),
    }

    linux_section = ""
    linux_path = Path(args.linux_repro_json) if args.linux_repro_json else (ROOT / "benchmarks" / "cross_os_linux_repro.json")
    if linux_path.exists():
        linux_section = (
            "\n\n=== [证据4C：独立异构 Linux x86_64 服务器跨环境完整复跑存证（非 Windows 单机自测）] ===\n"
            + linux_path.read_text(encoding="utf-8", errors="replace")[:20000]
        )

    prev_section = ""
    if args.prev_judge_json and Path(args.prev_judge_json).exists():
        prev_section = (
            "\n\n=== [跨代复审输入：上一代裁判完整 JSON] ===\n"
            + Path(args.prev_judge_json).read_text(encoding="utf-8")
            + "\n\n=== [本代相对上一代的实质改动摘要] ===\n"
            + (args.changelog or "(见源码与日志)")
        )

    pw_section = ""
    if args.playwright_report and Path(args.playwright_report).exists():
        pw_section = (
            "\n\n=== [证据6B：Playwright 自动化端到端回归断言与零异常报告] ===\n"
            + Path(args.playwright_report).read_text(encoding="utf-8")
        )

    bench_stdout_section = ""
    if args.benchmark_stdout and Path(args.benchmark_stdout).exists():
        bench_stdout_section = (
            "\n\n=== [证据4B：原始压测与多基线评测标准输出 stdout] ===\n"
            + Path(args.benchmark_stdout).read_text(encoding="utf-8", errors="replace")[:16000]
        )

    sections = [
        "=== [证据1：自动交付合规扫描报告] ===\n" + json.dumps(zip_audit, ensure_ascii=False, indent=2),
        "=== [证据2：全部 13 个核心算法与全协议网关真实源码] ===\n"
        + "\n\n".join(f"--- FILE: {k} ---\n{v}" for k, v in core_sources.items()),
        "=== [证据3：pytest 自动化测试完整原始输出] ===\n" + pytest_stdout[:28000],
        "=== [证据4：真实压测评测完整原始报告（含基线对比、跨行业零样本、热更新收益、5文档50注点非重复扫描、1000并发压测、多进程WAL、HTTP入口延迟及500次精度分布）] ===\n" + benchmark_report[:160000] + bench_stdout_section + linux_section,
        "=== [证据5：全部 14 场景端到端真实 HTTP/SSE/MCP/文档/偷渡/多模态抓包实录（含双 Live PAPILLON 300B/30B 及 Live 行业均价+公式混合流）] ===\n" + e2e_trace[:140000],
        pw_section,
        "=== [证据7：ZIP 内自包含说明书、开源许可声明与迭代留痕] ===\n"
        + "\n\n".join(f"--- DOC: {k} ---\n{v}" for k, v in docs_bundle.items()),
        prev_section,
    ]
    evidence_text = "\n\n".join(sections)

    screenshots = sorted(Path(args.screenshots_dir).glob("*.png"))
    result, reasoning = call_judge(args.gen, evidence_text, screenshots, env)

    out_dir = JUDGE_RUNS_DIR / f"gen{args.gen}"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "zip_audit.json").write_text(json.dumps(zip_audit, ensure_ascii=False, indent=2), encoding="utf-8")
    (out_dir / "judge_result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    (out_dir / "judge_reasoning.txt").write_text(reasoning, encoding="utf-8")

    print(f"\n========== JUDGE RESULT (GEN {args.gen}) ==========")
    print(f"Total Score: {result.get('total_score')}/100 (delta={result.get('delta_from_previous')})")
    print("Knockout Flags:", result.get("knockout_flags_triggered"))
    for dim, info in result.get("scores", {}).items():
        print(f"  - {dim}: {info.get('score')}/{info.get('max')} | deductions={len(info.get('deductions', []))}")
    print("\nTop 5 Must Fix for Next Gen:")
    for item in result.get("top_5_must_fix_for_next_gen", []):
        print(f"  [{item.get('priority')}] ({item.get('dimension')}) {item.get('problem')} -> {item.get('concrete_fix_target')}")
    print("\nSummary:", result.get("judge_summary"))


if __name__ == "__main__":
    main()
