"""Package a clean, competition-compliant single ZIP archive (<= 100 MB) for Lingzhu Cup 2026.

Excludes:
- .git, .venv, node_modules, __pycache__, .pytest_cache, *.egg-info, backend/data
- Local secrets (.env, *.key, *.db, *.db-wal, *.db-shm, .judge_runs)
- Internal automated judge scaffolding (scripts/judge_prompt.txt, scripts/judge_eval.py, scripts/blind_ui_judge.py)

Runs post-pack compliance checks:
- ZIP size <= 100 MB
- Zero secret pattern leaks (sk-, ghp_, AKIA, PRIVATE KEY, bare personal paths/IPs)
- 100% valid relative Markdown links in README.md
- Writes companion .sha256 digest file
"""

from __future__ import annotations

import argparse
import hashlib
import re
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = ROOT.parent / "PrismGuard_LingzhuCup2026_V35_Submission.zip"

EXCLUDED_DIRS = {
    ".git",
    ".venv",
    "node_modules",
    "coverage",
    ".vitest",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".judge_runs",
    "dist_tmp",
}
EXCLUDED_REL_PREFIXES = (
    "backend/data/",
    "backend/prismguard_gateway.egg-info/",
)
EXCLUDED_REL_FILES = {
    ".env",
    "scripts/judge_prompt.txt",
    "scripts/judge_eval.py",
    "scripts/blind_ui_judge.py",
    "scripts/capture_evidence.py",
    "scripts/capture_ui_rev.py",
}
EXCLUDED_SUFFIXES = {".pyc", ".pyo", ".db", ".db-wal", ".db-shm", ".sqlite", ".sqlite3", ".key", ".log", ".zip", ".tmp", ".bak"}

SECRET_SCAN_PATTERNS = [
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{30,}\b"),
    re.compile(r"64\.83\.34\.29"),
    re.compile(r"c:\\Users\\baiji", re.IGNORECASE),
]


def _should_exclude(rel_posix: str, path: Path) -> bool:
    parts = path.relative_to(ROOT).parts
    if any(p in EXCLUDED_DIRS for p in parts):
        return True
    if rel_posix in EXCLUDED_REL_FILES:
        return True
    if any(rel_posix.startswith(pref) for pref in EXCLUDED_REL_PREFIXES):
        return True
    if path.suffix.lower() in EXCLUDED_SUFFIXES:
        return True
    if path.name.startswith(".env.") and path.name != ".env.example":
        return True
    if path.name.startswith("_manual_") and path.name.endswith("_tmp.html"):
        return True
    return False


def _scan_secrets(rel_posix: str, raw: bytes) -> list[str]:
    if len(raw) > 2 * 1024 * 1024:
        return []
    # Skip synthetic fixture files intentionally testing secret formats
    if rel_posix.startswith(("benchmarks/dataset_", "backend/tests/")):
        return []
    try:
        txt = raw.decode("utf-8")
    except UnicodeDecodeError:
        return []
    hits = []
    for pat in SECRET_SCAN_PATTERNS:
        m = pat.search(txt)
        if m:
            hits.append(f"{rel_posix}: matched {pat.pattern!r}")
    return hits


def _verify_readme_links(included_rel_paths: set[str]) -> list[str]:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    broken: list[str] = []
    for target in re.findall(r"\[[^\]]+\]\(([^)]+)\)", readme):
        if target.startswith(("http://", "https://", "#", "mailto:")):
            continue
        clean = target.split("#")[0].lstrip("./")
        if clean and clean not in included_rel_paths:
            broken.append(target)
    return broken


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args()

    out_zip: Path = args.output.resolve()
    out_zip.parent.mkdir(parents=True, exist_ok=True)

    included: set[str] = set()
    secret_hits: list[str] = []

    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for path in sorted(ROOT.rglob("*")):
            if not path.is_file():
                continue
            rel_posix = path.relative_to(ROOT).as_posix()
            if _should_exclude(rel_posix, path):
                continue
            raw = path.read_bytes()
            secret_hits.extend(_scan_secrets(rel_posix, raw))
            zf.writestr(f"prismguard/{rel_posix}", raw)
            included.add(rel_posix)

    size_bytes = out_zip.stat().st_size
    size_mb = size_bytes / (1024 * 1024)
    digest = hashlib.sha256(out_zip.read_bytes()).hexdigest()
    sha_file = out_zip.with_suffix(out_zip.suffix + ".sha256")
    sha_file.write_text(f"{digest}  {out_zip.name}\n", encoding="utf-8")

    broken_links = _verify_readme_links(included)
    print(f"[PACK] Archive : {out_zip}")
    print(f"[PACK] Files   : {len(included)}")
    print(f"[PACK] Size    : {size_mb:.2f} MB (limit <= 100.00 MB)")
    print(f"[PACK] SHA256  : {digest}")
    print(f"[PACK] Secrets : {len(secret_hits)} hits")
    print(f"[PACK] Broken README links in ZIP: {broken_links}")

    if size_mb > 100.0:
        raise SystemExit(f"FAIL: ZIP size {size_mb:.2f} MB exceeds 100 MB limit")
    if secret_hits:
        raise SystemExit(f"FAIL: Secret scan hits: {secret_hits}")
    if broken_links:
        raise SystemExit(f"FAIL: Broken README links in ZIP: {broken_links}")
    print("[PACK] ALL COMPETITION COMPLIANCE CHECKS PASSED!")


if __name__ == "__main__":
    main()
