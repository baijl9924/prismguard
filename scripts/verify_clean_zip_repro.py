"""Clean-Room ZIP Reproducibility Verifier (`scripts/verify_clean_zip_repro.py`).

Unpacks the final competition submission ZIP into a brand-new completely isolated temporary
directory, launches the unpacked FastAPI gateway in a clean subprocess (zero `.env` secrets,
`PRISM_ROOT` pinned strictly to the unpacked directory), verifies `/healthz`, `/readyz`, and
live `/api/v1/inspect`, then runs:
1. Full `pytest -q backend/tests` directly from the unpacked ZIP directory
2. OOD 80 Zero-Tuning + Main 125 core benchmark directly from the unpacked ZIP directory

Records ZIP SHA256, environment hash, isolated health/readyz responses, sanitized raw stdout,
and exact verification verdicts into `benchmarks/clean_zip_repro_audit.json` (with all local OS
user paths sanitized so zero personal paths can ever leak into the delivery archive).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ZIP = ROOT.parent / "PrismGuard_LingzhuCup2026_Final.zip"
OUT_AUDIT = ROOT / ".judge_runs" / "gen12" / "clean_zip_repro_audit.json"


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _sanitize_paths(text: str, extra_roots: list[str] | None = None) -> str:
    out = text or ""
    for root_s in extra_roots or []:
        if root_s:
            out = out.replace(root_s, "<ISOLATED_UNPACK_DIR>")
            out = out.replace(root_s.replace("\\", "/"), "<ISOLATED_UNPACK_DIR>")
    # Strip any Windows/Unix personal home paths defensively
    out = re.sub(r"(?i)[a-z]:\\+users\\+[a-z0-9._-]+(?:\\+[^\s'\"`]+)?", "<SANITIZED_LOCAL_PATH>", out)
    out = re.sub(r"(?i)[a-z]:/+users/+[a-z0-9._-]+(?:/+[^\s'\"`]+)?", "<SANITIZED_LOCAL_PATH>", out)
    out = re.sub(r"(?i)(?:/Users/|/home/)[a-z0-9._-]+(?:/[^\s'\"`]+)?", "<SANITIZED_LOCAL_PATH>", out)
    return out


def _compute_env_hash(unpacked_root: Path) -> tuple[str, dict[str, str | dict[str, str]]]:
    import importlib.metadata

    pkgs: dict[str, str] = {}
    for name in (
        "fastapi",
        "uvicorn",
        "pydantic",
        "onnxruntime",
        "tokenizers",
        "pyahocorasick",
        "numpy",
        "cryptography",
        "defusedxml",
        "pypdf",
        "Pillow",
        "presidio-analyzer",
        "pytest",
    ):
        try:
            pkgs[name] = importlib.metadata.version(name)
        except Exception:
            pkgs[name] = "not_installed"

    lock_p = unpacked_root / "backend" / "requirements.lock"
    lock_sha = hashlib.sha256(lock_p.read_bytes()).hexdigest() if lock_p.is_file() else "missing"
    payload: dict[str, str | dict[str, str]] = {
        "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "python": platform.python_version(),
        "requirements_lock_sha256": lock_sha,
        "packages": pkgs,
    }
    env_hash = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return env_hash, payload


def _http_get_json(url: str, timeout: float = 10.0) -> tuple[int, dict[str, Any]]:
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return int(resp.status), json.loads(resp.read().decode("utf-8"))


def _http_post_json(url: str, payload: dict[str, Any], timeout: float = 15.0) -> tuple[int, dict[str, Any]]:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return int(resp.status), json.loads(resp.read().decode("utf-8"))


def _wait_ready(url: str, timeout: float = 40.0) -> tuple[int, dict[str, Any]]:
    deadline = time.time() + timeout
    last_err = ""
    while time.time() < deadline:
        try:
            return _http_get_json(url, timeout=3.0)
        except Exception as exc:
            last_err = str(exc)
            time.sleep(0.4)
    raise RuntimeError(f"Unpacked server failed to respond at {url}: {last_err}")


def run_clean_zip_repro(zip_path: Path, out_path: Path) -> dict[str, Any]:
    zip_path = zip_path.resolve()
    if not zip_path.is_file():
        raise FileNotFoundError(f"Submission ZIP not found: {zip_path}")

    zip_bytes = zip_path.read_bytes()
    zip_size_bytes = len(zip_bytes)
    zip_sha256 = hashlib.sha256(zip_bytes).hexdigest()
    zip_size_mb = round(zip_size_bytes / (1024 * 1024), 2)
    sha_companion = zip_path.with_suffix(zip_path.suffix + ".sha256")
    sha_companion_matches: bool | None = None
    if sha_companion.is_file():
        first_tok = sha_companion.read_text(encoding="utf-8", errors="ignore").strip().split()[0]
        sha_companion_matches = first_tok.lower() == zip_sha256.lower()

    with tempfile.TemporaryDirectory(prefix="pg_clean_zip_repro_", ignore_cleanup_errors=True) as tmp_dir:
        tmp_path = Path(tmp_dir).resolve()
        with zipfile.ZipFile(zip_path, "r") as zf:
            names = zf.namelist()
            zf.extractall(tmp_path)

        unpacked_root = tmp_path / "prismguard"
        if not unpacked_root.is_dir():
            # Fallback if archive has no top-level folder
            unpacked_root = tmp_path

        forbidden_artifacts = [
            n
            for n in names
            if any(
                seg in n.split("/")
                for seg in (".venv", "node_modules", ".git", ".judge_runs", "__pycache__")
            )
            or n.endswith((".env", ".db", ".db-wal", ".db-shm", ".key"))
        ]
        # `.env.example` is allowed!
        forbidden_artifacts = [n for n in forbidden_artifacts if not n.endswith(".env.example")]

        env_hash, env_meta = _compute_env_hash(unpacked_root)

        # Build isolated clean environment pinned strictly to the unpacked ZIP directory
        clean_env = dict(os.environ)
        for secret_k in ("UPSTREAM_API_KEY", "JUDGE_API_KEY", "PRISM_ADMIN_TOKEN", "PRISM_CLIENT_KEYS"):
            clean_env.pop(secret_k, None)
        clean_env["PRISM_ROOT"] = str(unpacked_root)
        clean_env["PYTHONPATH"] = str(unpacked_root / "backend")
        clean_env["PYTHONUTF8"] = "1"

        # 1. Start unpacked server in clean subprocess and verify /healthz, /readyz, /api/v1/inspect
        port = _find_free_port()
        base_url = f"http://127.0.0.1:{port}"
        srv_t0 = time.perf_counter()
        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "app.main:app",
                "--app-dir",
                str(unpacked_root / "backend"),
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--log-level",
                "warning",
            ],
            cwd=str(unpacked_root),
            env=clean_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            hz_status, hz_body = _wait_ready(f"{base_url}/healthz", timeout=40.0)
            rz_status, rz_body = _http_get_json(f"{base_url}/readyz", timeout=15.0)
            insp_block_st, insp_block_body = _http_post_json(
                f"{base_url}/api/v1/inspect",
                {"text": "TOPCon 5.0 内部工艺卡：硼扩散848℃，隧穿氧化层1.35nm，三溴化硼流量260 sccm。", "mode": "strict"},
            )
            insp_pass_st, insp_pass_body = _http_post_json(
                f"{base_url}/api/v1/inspect",
                {"text": "请客观对比比亚迪刀片电池与宁德时代麒麟电池的技术路线差异。", "mode": "smart_cloak"},
            )
            server_boot_ms = round((time.perf_counter() - srv_t0) * 1000.0, 1)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()

        # 2. Run FULL pytest straight from the unpacked ZIP directory
        print("[CleanZipRepro] Running full pytest inside isolated unpacked ZIP directory ...")
        pt_t0 = time.perf_counter()
        pt_proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "backend/tests"],
            cwd=str(unpacked_root),
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
        pt_sec = round(time.perf_counter() - pt_t0, 2)
        pt_stdout_raw = (pt_proc.stdout or "") + ("\n" + pt_proc.stderr if pt_proc.stderr else "")
        m_pass = re.search(r"(\d+)\s+passed", pt_stdout_raw)
        m_fail = re.search(r"(\d+)\s+failed", pt_stdout_raw)
        pt_passed = int(m_pass.group(1)) if m_pass else 0
        pt_failed = int(m_fail.group(1)) if m_fail else 0

        # 3. Run OOD 80 + Core Main 125 benchmark straight from the unpacked ZIP directory
        print("[CleanZipRepro] Running OOD 80 + Main 125 core benchmark inside isolated unpacked ZIP directory ...")
        bench_code = (
            "import json, sys; from pathlib import Path; "
            "root = Path.cwd(); "
            "sys.path.insert(0, str(root / 'backend')); sys.path.insert(0, str(root)); "
            "from app.engine.kb_store import KnowledgeBaseStore; "
            "from app.engine.l1_scanner import L1Scanner; "
            "from app.engine.l2_semantic import L2SemanticEngine; "
            "from app.engine.decision import PolicyDecisionEngine; "
            "from benchmarks.suites.baselines import DATASET_PATH, OOD_V40_PATH; "
            "from benchmarks.suites.boundary_audits import evaluate_dataset_with_prismguard; "
            "from benchmarks.suites.v40_audits import run_ood_v40_zero_tuning_eval; "
            "kb = KnowledgeBaseStore(); l1 = L1Scanner(kb); l2 = L2SemanticEngine(kb); eng = PolicyDecisionEngine(l1, l2); "
            "samples = [json.loads(ln) for ln in DATASET_PATH.read_text(encoding='utf-8').splitlines() if ln.strip()]; "
            "st, sm, _, _, _ = evaluate_dataset_with_prismguard(eng, kb, samples, run_hotreload=True); "
            "ood = run_ood_v40_zero_tuning_eval(eng, kb, llm_workers=1); "
            "out = {"
            "'main125_strict_f1': st['f1'], 'main125_strict_fpr': st['false_positive_rate'], "
            "'main125_strict_p95_ms': st['latency_ms']['p95'], 'main125_smart_3cls': sm['three_class_accuracy'], "
            "'main125_sse_exact': sm['roundtrip_sse_restoration_exact_rate'], "
            "'ood80_strict_f1': ood['prismguard_strict']['f1'], 'ood80_strict_recall': ood['prismguard_strict']['recall'], "
            "'ood80_strict_fpr': ood['prismguard_strict']['false_positive_rate'], 'ood80_strict_p95_ms': ood['prismguard_strict']['latency_ms']['p95'], "
            "'ood80_smart_3cls': ood['prismguard_smart_cloak']['three_class_accuracy'], "
            "'ood80_benign_false_403': ood['prismguard_smart_cloak']['benign_false_403_count']"
            "}; "
            "print('CLEAN_ZIP_BENCH_JSON=' + json.dumps(out, ensure_ascii=False))"
        )
        bm_t0 = time.perf_counter()
        bm_proc = subprocess.run(
            [sys.executable, "-c", bench_code],
            cwd=str(unpacked_root),
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=240,
            check=False,
        )
        bm_sec = round(time.perf_counter() - bm_t0, 2)
        bm_stdout_raw = (bm_proc.stdout or "") + ("\n" + bm_proc.stderr if bm_proc.stderr else "")
        bm_metrics: dict[str, Any] = {}
        for ln in bm_stdout_raw.splitlines():
            if ln.startswith("CLEAN_ZIP_BENCH_JSON="):
                bm_metrics = json.loads(ln.split("=", 1)[1])
                break

        extra_roots = [str(tmp_path), str(unpacked_root), str(ROOT)]
        audit = {
            "verified_at_utc": datetime.now(timezone.utc).isoformat(),
            "verification_scope": (
                "Clean-room isolated unpack & execution strictly from the packaged submission ZIP "
                "(offline mode: ZERO .env keys, isolated temp PRISM_ROOT & SQLite DB, same host Python runtime)."
            ),
            "honest_environment_disclosure": (
                "Executed locally on the author's workstation inside a fresh isolated temporary directory unpacked "
                "strictly from the delivery ZIP (zero access to repo .env/data/.git); not an independent third-party machine."
            ),
            "zip_metadata": {
                "filename": zip_path.name,
                "size_bytes": zip_size_bytes,
                "size_mb": zip_size_mb,
                "under_100mb": zip_size_mb <= 100.0,
                "file_count": len(names),
                "zip_sha256": zip_sha256,
                "companion_sha256_matches": sha_companion_matches,
                "forbidden_artifacts_in_zip": forbidden_artifacts,
                "zip_clean": len(forbidden_artifacts) == 0,
            },
            "environment_hash": env_hash,
            "environment": env_meta,
            "server_startup_probe": {
                "boot_and_probe_ms": server_boot_ms,
                "healthz_http_status": hz_status,
                "healthz_body": hz_body,
                "readyz_http_status": rz_status,
                "readyz_body": rz_body,
                "live_inspect_block_http": insp_block_st,
                "live_inspect_block_action": insp_block_body.get("action"),
                "live_inspect_pass_http": insp_pass_st,
                "live_inspect_pass_action": insp_pass_body.get("action"),
            },
            "pytest_repro": {
                "command": "python -m pytest -q backend/tests",
                "returncode": pt_proc.returncode,
                "passed": pt_passed,
                "failed": pt_failed,
                "duration_sec": pt_sec,
                "stdout_verbatim": _sanitize_paths(pt_stdout_raw.strip(), extra_roots)[-3000:],
            },
            "core_benchmark_repro": {
                "returncode": bm_proc.returncode,
                "duration_sec": bm_sec,
                "metrics": bm_metrics,
                "stdout_verbatim": _sanitize_paths(bm_stdout_raw.strip(), extra_roots)[-2500:],
            },
            "all_clean_zip_checks_passed": bool(
                zip_size_mb <= 100.0
                and len(forbidden_artifacts) == 0
                and hz_status == 200
                and rz_status == 200
                and rz_body.get("status") == "ready"
                and insp_block_body.get("action") == "BLOCK"
                and insp_pass_body.get("action") == "PASS"
                and pt_proc.returncode == 0
                and pt_passed > 0
                and pt_failed == 0
                and bm_proc.returncode == 0
                and float(bm_metrics.get("main125_strict_f1", 0.0)) >= 0.99
                and float(bm_metrics.get("ood80_strict_f1", 0.0)) >= 0.95
            ),
        }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(audit, ensure_ascii=False, indent=2), encoding="utf-8")
    print(
        f"[CleanZipRepro] passed={audit['all_clean_zip_checks_passed']} | "
        f"ZIP={zip_path.name} ({zip_size_mb}MB, sha={zip_sha256[:12]}...) | "
        f"healthz={hz_status} readyz={rz_status} | "
        f"pytest={pt_passed} passed ({pt_sec}s) | "
        f"Main125 F1={bm_metrics.get('main125_strict_f1')} OOD80 F1={bm_metrics.get('ood80_strict_f1')} "
        f"P95={bm_metrics.get('ood80_strict_p95_ms')}ms -> {out_path}"
    )
    if not audit["all_clean_zip_checks_passed"]:
        raise SystemExit("FAIL: Clean-room ZIP reproducibility verification failed!")
    return audit


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--zip", type=Path, default=DEFAULT_ZIP)
    parser.add_argument("--output", type=Path, default=OUT_AUDIT)
    args = parser.parse_args()
    run_clean_zip_repro(args.zip, args.output)


if __name__ == "__main__":
    main()
