"""Static MCP tool/resource catalog and TOCTOU-resistant safe workspace file reader."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Any

from app.config import DATA_DIR, REPO_ROOT, settings


MCP_PROTOCOL_VERSION = "2025-03-26"
MCP_SUPPORTED_VERSIONS = {"2025-03-26", "2024-11-05"}
MAX_SAFE_FILE_BYTES = 60_000
MAX_STDIO_BATCH_SIZE = 20

# Strict allowlist of readable text file extensions
ALLOWED_SAFE_EXTENSIONS = {
    ".txt",
    ".md",
    ".csv",
    ".json",
    ".py",
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".yaml",
    ".yml",
    ".toml",
    ".sql",
    ".log",
    ".xml",
    ".html",
    ".css",
}
DENIED_SUBSTRINGS = (
    "secret",
    "private_key",
    "credential",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "authorized_keys",
    "passwd",
    "shadow",
    "token.json",
    "auth.json",
    "api_key",
    "apikey",
    "kubeconfig",
    "docker-compose",
    "dotenv",
    "netrc",
    "pgpass",
    "oauth",
    "jwt",
    "cert",
    "tfvars",
)
DENIED_MULTI_SUFFIXES = {
    ".bak",
    ".old",
    ".orig",
    ".swp",
    ".tmp",
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".env",
    ".db",
    ".sqlite",
    ".sqlite3",
}
_UNIFIED_SAFE_FILE_ERROR = "L0硬锁阻断：目标路径不可访问、命中安全策略白名单/黑名单限制或超出安全上限，外发 0 字节"


MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "prism_inspect",
        "description": (
            "Inspect text locally through PrismGuard L0/L1 + Open-Source NER + L2 int8 + "
            "Monotonic Skeleton Arbiter (<100ms). Returns PASS/CLOAK/BLOCK decision and sanitized telemetry "
            "without echoing raw secrets or sending data externally."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "minLength": 1, "description": "Input text to inspect locally."},
                "mode": {"type": "string", "enum": ["shadow", "smart_cloak", "strict"]},
                "arbiter_mode": {"type": "string", "enum": ["off", "deterministic_local"]},
            },
            "required": ["text"],
        },
    },
    {
        "name": "prism_cloak",
        "description": (
            "Conformally cloak sensitive enterprise entities & linear financial numbers locally. "
            "Hard-blocks irreversible recipes/credentials (0 bytes leaked). "
            "Returns ONLY cloaked_text and session_id (raw values stay strictly in local vault)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "minLength": 1, "description": "Raw sensitive text to sanitize locally."},
                "session_id": {"type": "string"},
                "restore_token": {"type": "string", "description": "Required when reusing an existing session_id."},
                "mode": {"type": "string", "enum": ["shadow", "smart_cloak", "strict"]},
                "numeric_profile": {
                    "type": "string",
                    "enum": ["auto_intent", "same_magnitude", "tier_symbolic", "wide_anonymous"],
                    "description": "V3.1 numeric cloaking profile (default: policy auto_intent).",
                },
            },
            "required": ["text"],
        },
    },
    {
        "name": "prism_restore",
        "description": (
            "Locally inverse-restore a cloud AI reply using session_id + restore_token from prism_cloak or "
            "prism_safe_read_file (disabled by default over MCP to prevent cloud LLM tool_result leakage; "
            "enable via PRISM_MCP_ALLOW_RESTORE_TOOL=true only for local-only harnesses, or use POST /api/v1/restore)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "minLength": 1},
                "session_id": {"type": "string", "minLength": 1},
                "restore_token": {"type": "string", "minLength": 1},
            },
            "required": ["text", "session_id", "restore_token"],
        },
    },
    {
        "name": "prism_safe_read_file",
        "description": (
            "Safely read a whitelisted workspace text file (.txt/.md/.csv/.json/.py/.ts/.yaml/.sql/.log) "
            "inside authorized roots (hidden dot-paths, .git, .env, secrets dirs, keys, backups, symlinks blocked), "
            "run PrismGuard locally, block secrets/recipes with 0 bytes returned, and conformally cloak business data."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "minLength": 1},
                "session_id": {"type": "string"},
                "restore_token": {"type": "string", "description": "Required when reusing an existing session_id."},
                "mode": {"type": "string", "enum": ["shadow", "smart_cloak", "strict"]},
                "numeric_profile": {
                    "type": "string",
                    "enum": ["auto_intent", "same_magnitude", "tier_symbolic", "wide_anonymous"],
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "prism_safe_ask",
        "description": (
            "End-to-end zero-leak LLM call: inspect prompt & system_prompt -> block recipes/keys -> "
            "conformally cloak -> call upstream LLM -> returns conformally cloaked answer plus session_id "
            "for local restoration via POST /api/v1/restore (restore_token is omitted from MCP output by default; "
            "set PRISM_MCP_ALLOW_SAFE_ASK_RESTORE=true only in strictly local harnesses to restore inside MCP output)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "prompt": {"type": "string", "minLength": 1},
                "session_id": {"type": "string"},
                "restore_token": {"type": "string", "description": "Required when reusing an existing session_id."},
                "mode": {"type": "string", "enum": ["shadow", "smart_cloak", "strict"]},
                "numeric_profile": {
                    "type": "string",
                    "enum": ["auto_intent", "same_magnitude", "tier_symbolic", "wide_anonymous"],
                },
                "system_prompt": {"type": "string"},
            },
            "required": ["prompt"],
        },
    },
]

MCP_RESOURCES: list[dict[str, Any]] = [
    {
        "uri": "prismguard://policy",
        "name": "PrismGuard Live Security Policy & Engine Status",
        "mimeType": "application/json",
        "description": "Current runtime mode, L1/L2/OSS-NER/Skeleton Arbiter settings and availability.",
    },
    {
        "uri": "prismguard://audit/recent",
        "name": "Recent Audit Telemetry Summary (Zero-Content)",
        "mimeType": "application/json",
        "description": "Latest 20 gateway/MCP telemetry rows (metadata only; zero prompt or payload previews).",
    },
]


def _resolve_allowed_workspace_path(raw: Path) -> tuple[Path | None, Path | None]:
    candidates: list[Path] = [raw] if raw.is_absolute() else [root / raw for root in settings.mcp_allowed_roots]
    for cand in candidates:
        try:
            r = cand.resolve(strict=True)
        except Exception:
            continue
        for root in settings.mcp_allowed_roots:
            try:
                r.relative_to(root)
                return r, root
            except ValueError:
                continue
    return None, None


def _is_path_policy_allowed(resolved: Path, matched_root: Path) -> bool:
    rel_parts = resolved.relative_to(matched_root).parts
    if any(part.startswith(".") for part in rel_parts):
        return False
    if any(sub in seg.lower() for seg in rel_parts for sub in DENIED_SUBSTRINGS):
        return False
    for blocked_dir in (DATA_DIR.resolve(), (REPO_ROOT / "backend" / "app").resolve()):
        try:
            resolved.relative_to(blocked_dir)
            return False
        except ValueError:
            pass
    name_lower = resolved.name.lower()
    suffixes_lower = [s.lower() for s in resolved.suffixes]
    if (
        any(sub in name_lower for sub in DENIED_SUBSTRINGS)
        or any(sfx in DENIED_MULTI_SUFFIXES for sfx in suffixes_lower)
        or resolved.suffix.lower() not in ALLOWED_SAFE_EXTENSIONS
    ):
        return False
    return True


def _safe_open_and_read_file(raw_path: str) -> tuple[str | None, str, str]:
    """TOCTOU-resistant safe workspace reader with unified non-oracle denial messages.
    Returns (file_name, content, error_message). On error, file_name is None.
    """
    if not raw_path or "\x00" in raw_path:
        return None, "", _UNIFIED_SAFE_FILE_ERROR

    raw = Path(raw_path)
    if any(part.startswith(".") and part not in {".", ".."} for part in raw.parts):
        return None, "", _UNIFIED_SAFE_FILE_ERROR

    resolved, matched_root = _resolve_allowed_workspace_path(raw)
    if resolved is None or matched_root is None or not _is_path_policy_allowed(resolved, matched_root):
        return None, "", _UNIFIED_SAFE_FILE_ERROR

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(resolved), flags)
    except OSError:
        return None, "", _UNIFIED_SAFE_FILE_ERROR

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_SAFE_FILE_BYTES:
            return None, "", _UNIFIED_SAFE_FILE_ERROR
        chunks: list[bytes] = []
        total = 0
        while total <= MAX_SAFE_FILE_BYTES:
            chunk = os.read(fd, 8192)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > MAX_SAFE_FILE_BYTES:
            return None, "", _UNIFIED_SAFE_FILE_ERROR
        raw_bytes = b"".join(chunks)
    finally:
        os.close(fd)

    if b"\x00" in raw_bytes:
        return None, "", _UNIFIED_SAFE_FILE_ERROR

    return resolved.name, raw_bytes.decode("utf-8", errors="replace"), ""
