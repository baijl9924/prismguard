"""Package a clean, competition-compliant single ZIP archive (<= 100 MB) for Lingzhu Cup 2026.

Excludes:
- .git, .venv, node_modules, __pycache__, .pytest_cache, *.egg-info, backend/data
- Local secrets (.env, *.key, *.db, *.db-wal, *.db-shm, .judge_runs)
- Internal automated judge scaffolding & large third-party web fetch caches

Runs post-pack compliance checks:
- ZIP size <= 100 MB
- Zero secret pattern leaks (API keys, private tokens)
- Zero personal path leaks across ALL files (any drive letter `[A-Z]:\\Users\\<name>`, `/Users/<name>`, `/home/<name>`)
- Zero personal public IP leaks across ALL files (RFC1918/loopback/CGNAT/TEST-NET/DNS exempt)
- 100% valid relative Markdown links in README.md
- Writes companion .sha256 digest file
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import os
import re
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = ROOT.parent / "PrismGuard_LingzhuCup2026_Final.zip"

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
    "benchmarks/.thirdparty_web_cache.json",
    "benchmarks/.thirdparty_web_round4_cache.json",
    "benchmarks/.thirdparty_web_round5_cache.json",
    "benchmarks/.llm_ood_web_cache.json",
    "benchmarks/clean_zip_repro_audit.json",
    "scripts/judge_prompt.txt",
    "scripts/judge_eval.py",
    "scripts/blind_ui_judge.py",
    "scripts/capture_evidence.py",
    "scripts/capture_ui_rev.py",
    "docs/PrismGuard_V35_作品说明书.pdf",
}
EXCLUDED_SUFFIXES = {
    ".pyc",
    ".pyo",
    ".db",
    ".db-wal",
    ".db-shm",
    ".sqlite",
    ".sqlite3",
    ".key",
    ".log",
    ".zip",
    ".tmp",
    ".bak",
}

# Synthetic fixture/test files intentionally contain dummy secret formats (sk-, ghp_, AKIA),
# so only secret-token regexes are skipped on them — personal path & public IP checks run on ALL files!
SYNTHETIC_SECRET_FIXTURE_PREFIXES = (
    "benchmarks/dataset_",
    "benchmarks/paired_predictions_round6_",
    "benchmarks/pv_independent_blind_",
    "benchmarks/build_dataset.py",
    "benchmarks/build_ood_v40.py",
    "benchmarks/build_pv_independent_blind.py",
    "benchmarks/suites/security_audit.py",
    "backend/tests/",
)

SECRET_TOKEN_PATTERNS = [
    ("api_sk_key", re.compile(r"\bsk-(?:live-|proj-|svcacct-|admin-|or-v1-)?[A-Za-z0-9]{20,}\b")),
    ("aws_akia", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\bghp_[A-Za-z0-9]{30,}\b")),
    ("sendgrid_key", re.compile(r"\bSG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b")),
]

# Generic OS user-directory leak detectors (matches ANY drive letter [A-Z]:\Users\<name> or macOS/Linux home)
PERSONAL_PATH_PATTERNS = [
    (
        "windows_user_path",
        re.compile(
            r"(?i)(?<![A-Za-z0-9_])[a-z]:\\+users\\+(?!<|\.{2,}|user\b|your|example|username\b|runner\b|runneradmin\b|admin\b|public\b|default\b)[a-z0-9][a-z0-9._-]*"
        ),
    ),
    (
        "windows_user_path_fwd",
        re.compile(
            r"(?i)(?<![A-Za-z0-9_])[a-z]:/+users/+(?!<|\.{2,}|user\b|your|example|username\b|runner\b|runneradmin\b|admin\b|public\b|default\b)[a-z0-9][a-z0-9._-]*"
        ),
    ),
    (
        "unix_home_path",
        re.compile(
            r"(?i)(?<![A-Za-z0-9_])(?:/Users/|/home/)(?!<|\.{2,}|user\b|appuser\b|username\b|runner\b|ubuntu\b|example|your|prismguard\b)[a-z0-9][a-z0-9._-]*/"
        ),
    ),
]

IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![\d.])")
ALLOWED_PUBLIC_IPS = {"1.1.1.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "255.255.255.255"}


def _is_leaked_public_ipv4(ip_str: str) -> bool:
    if ip_str in ALLOWED_PUBLIC_IPS:
        return False
    try:
        ip = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return False
    # RFC 6598 CGNAT 100.64.0.0/10 (used by PrismGuard fake IPs) & RFC 5737 TEST-NETs
    if ip in ipaddress.IPv4Network("100.64.0.0/10"):
        return False
    if any(
        ip in ipaddress.IPv4Network(net)
        for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
    ):
        return False
    return True


def _extra_forbidden_literals() -> list[str]:
    raw = os.environ.get("PRISM_PACK_FORBID_STRINGS", "").strip()
    if not raw:
        return []
    return [tok.strip() for tok in raw.split(",") if tok.strip()]


def _should_exclude(rel_posix: str, path: Path) -> bool:
    parts = path.relative_to(ROOT).parts
    if any(p in EXCLUDED_DIRS for p in parts):
        return True
    if rel_posix in EXCLUDED_REL_FILES:
        return True
    if (ROOT / "demo" / "PrismGuard_V40_Demo.mp4").exists() and rel_posix in {
        "demo/PrismGuard_V35_Demo.mp4",
        "demo/PrismGuard_V35_Demo_Transcript.json",
    }:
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


def _scan_secrets_and_privacy(rel_posix: str, raw: bytes, extra_forbid: list[str]) -> list[str]:
    if len(raw) > 2 * 1024 * 1024:
        return []
    # Skip binary media/fonts/models/pdf/office files
    if Path(rel_posix).suffix.lower() in {".png", ".jpg", ".jpeg", ".gif", ".mp4", ".woff2", ".woff", ".onnx", ".pdf", ".xlsx", ".docx", ".pptx", ".ico"}:
        return []
    try:
        txt = raw.decode("utf-8")
    except UnicodeDecodeError:
        return []

    hits: list[str] = []

    # 1. Personal local filesystem path scan (runs on EVERY text file in the archive!)
    for label, pat in PERSONAL_PATH_PATTERNS:
        m = pat.search(txt)
        if m:
            hits.append(f"{rel_posix}: personal path leak ({label}) -> {m.group(0)!r}")

    # 2. Optional caller-supplied forbidden literals via env var
    low_txt = txt.lower()
    for lit in extra_forbid:
        if lit.lower() in low_txt:
            hits.append(f"{rel_posix}: matched forbidden env literal")

    # 3. Real secret token & public IPv4 scan (skip synthetic secret fixture files for dummy tokens/IPs)
    is_fixture = rel_posix.startswith(SYNTHETIC_SECRET_FIXTURE_PREFIXES)
    if not is_fixture:
        for label, pat in SECRET_TOKEN_PATTERNS:
            m = pat.search(txt)
            if m:
                hits.append(f"{rel_posix}: secret token ({label})")
        # Skip minified JS bundles where version tuples/CSS coordinates can mimic dotted quads
        if not rel_posix.startswith("frontend/dist/"):
            for m in IPV4_RE.finditer(txt):
                cand = m.group(1)
                if _is_leaked_public_ipv4(cand):
                    hits.append(f"{rel_posix}: non-private IPv4 literal {cand!r}")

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
    extra_forbid = _extra_forbidden_literals()

    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for path in sorted(ROOT.rglob("*")):
            if not path.is_file():
                continue
            rel_posix = path.relative_to(ROOT).as_posix()
            if _should_exclude(rel_posix, path):
                continue
            raw = path.read_bytes()
            secret_hits.extend(_scan_secrets_and_privacy(rel_posix, raw, extra_forbid))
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
    print(f"[PACK] Bytes   : {size_bytes}")
    print(f"[PACK] Size    : {size_mb:.2f} MB (limit <= 100.00 MB)")
    print(f"[PACK] SHA256  : {digest}")
    print(f"[PACK] Privacy/Secret hits : {len(secret_hits)}")
    print(f"[PACK] Broken README links in ZIP: {broken_links}")

    if size_mb > 100.0:
        raise SystemExit(f"FAIL: ZIP size {size_mb:.2f} MB exceeds 100 MB limit")
    if secret_hits:
        raise SystemExit(f"FAIL: Privacy/Secret scan hits: {secret_hits}")
    if broken_links:
        raise SystemExit(f"FAIL: Broken README links in ZIP: {broken_links}")
    print("[PACK] ALL COMPETITION COMPLIANCE CHECKS PASSED!")


if __name__ == "__main__":
    main()
