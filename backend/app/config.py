"""PrismGuard runtime configuration and multi-worker SQLite-backed copy-on-write policy state."""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
import threading
import time
from contextlib import closing
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field


APP_VERSION = "3.5.0"


def _resolve_build_sha(repo_root: Path) -> str:
    env_sha = os.environ.get("PRISM_BUILD_SHA", "").strip()
    if env_sha:
        return env_sha[:12]
    try:
        head_file = repo_root / ".git" / "HEAD"
        if head_file.is_file():
            head = head_file.read_text(encoding="utf-8").strip()
            if head.startswith("ref: "):
                ref_file = repo_root / ".git" / head[5:].strip()
                if ref_file.is_file():
                    return ref_file.read_text(encoding="utf-8").strip()[:12]
            elif len(head) >= 7:
                return head[:12]
    except OSError:
        pass
    return f"v{APP_VERSION}"


def _resolve_repo_root() -> Path:
    env_root = os.environ.get("PRISM_ROOT", "").strip()
    if env_root:
        return Path(env_root).resolve()
    cand = Path(__file__).resolve().parent.parent.parent
    if (cand / "models").exists() or (cand / "backend").exists():
        return cand
    cwd = Path.cwd().resolve()
    if (cwd / "models").exists() or (cwd / "backend").exists():
        return cwd
    return cand


REPO_ROOT = _resolve_repo_root()
BUILD_SHA = _resolve_build_sha(REPO_ROOT)
MODEL_DIR = REPO_ROOT / "models" / "bge-small-zh-v1.5-int8"
GLINER_MODEL_DIR = REPO_ROOT / "models" / "gliner-multi-pii-onnx"
DATA_DIR = REPO_ROOT / "backend" / "data"
BENCHMARKS_DIR = REPO_ROOT / "benchmarks"
FRONTEND_DIST_DIR = REPO_ROOT / "frontend" / "dist"
DEMO_DIR = REPO_ROOT / "demo"


def _load_dotenv(env_path: Path) -> None:
    if not env_path.exists():
        return
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip())


_load_dotenv(REPO_ROOT / ".env")


PolicyMode = Literal["shadow", "strict", "smart_cloak"]
OssNerBackend = Literal["off", "builtin_zero_shot", "presidio", "gliner_onnx"]
ArbiterMode = Literal["off", "deterministic_local", "llm_skeleton"]
NumericCloakProfile = Literal["auto_intent", "wide_anonymous", "same_magnitude", "tier_symbolic"]
MultimodalImageGuard = Literal["audit", "block", "allow"]


def _default_policy_mode() -> PolicyMode:
    val = os.environ.get("PRISM_DEFAULT_MODE", "smart_cloak").strip().lower()
    if val in {"shadow", "strict", "smart_cloak"}:
        return val  # type: ignore[return-value]
    return "smart_cloak"


def _load_or_create_session_hmac_secret(data_dir: Path) -> bytes:
    env_secret = os.environ.get("PRISM_SESSION_SECRET", "").strip()
    if env_secret:
        return env_secret.encode("utf-8")
    key_file = data_dir / "prismguard_session.key"
    try:
        data_dir.mkdir(parents=True, exist_ok=True)
        if key_file.is_file():
            raw = key_file.read_bytes().strip()
            if len(raw) >= 16:
                return raw
        generated = secrets.token_bytes(32)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        try:
            fd = os.open(str(key_file), flags, 0o600)
            try:
                os.write(fd, generated.hex().encode("ascii"))
            finally:
                os.close(fd)
            return generated.hex().encode("ascii")
        except FileExistsError:
            raw = key_file.read_bytes().strip()
            if len(raw) >= 16:
                return raw
    except OSError:
        pass
    return secrets.token_bytes(32)


class RuntimePolicy(BaseModel):
    mode: PolicyMode = Field(default_factory=_default_policy_mode)
    upstream_mode: Literal["live", "mock"] = Field(
        default="live" if os.environ.get("UPSTREAM_API_KEY", "").strip() else "mock"
    )
    upstream_base_url: str = Field(
        default=os.environ.get("UPSTREAM_BASE_URL", "https://opencode.ai/inference/go/openai/v1")
    )
    upstream_model: str = Field(
        default=os.environ.get("UPSTREAM_MODEL", "deepseek-v4.1-flash")
    )
    # L2 semantic detection thresholds (calibrated Gen 2)
    l2_enabled: bool = True
    l2_block_sim_threshold: float = 0.56
    l2_block_margin_threshold: float = 0.04
    l2_cloak_sim_threshold: float = 0.54
    l2_cloak_margin_threshold: float = 0.02
    l2_public_alpha: float = 1.0
    l2_public_override_sim: float = 0.76
    # V3.0 Pluggable Open-Source Detection & Monotonic Fail-Closed Skeleton Arbiter
    oss_ner_backend: OssNerBackend = Field(
        default=os.environ.get("PRISM_OSS_NER_BACKEND", "builtin_zero_shot")  # type: ignore[arg-type]
    )
    entropy_secret_guard: bool = True
    arbiter_mode: ArbiterMode = Field(
        default=os.environ.get("PRISM_ARBITER_MODE", "deterministic_local")  # type: ignore[arg-type]
    )
    # V3.1 Semantic-Preserving Financial Cloaking Profile (prevents executive order-of-magnitude drift)
    numeric_cloak_profile: NumericCloakProfile = Field(
        default=os.environ.get("PRISM_NUMERIC_PROFILE", "auto_intent")  # type: ignore[arg-type]
    )
    # V3.2 Multimodal Screenshot / Image Bypass Guard (audit by default; block enforces Fail-Closed 403)
    multimodal_image_guard: MultimodalImageGuard = Field(
        default=os.environ.get("PRISM_MULTIMODAL_IMAGE_GUARD", "audit")  # type: ignore[arg-type]
    )


class Settings:
    _POLICY_SYNC_INTERVAL_SEC = 0.25

    def __init__(self, *, policy_db_path: Path | None = None) -> None:
        self._lock = threading.RLock()
        self.host: str = os.environ.get("PRISM_HOST", "127.0.0.1")
        self.port: int = int(os.environ.get("PRISM_PORT", "8080"))
        self.upstream_api_key: str = os.environ.get("UPSTREAM_API_KEY", "").strip()
        self.upstream_anthropic_base_url: str = os.environ.get("UPSTREAM_ANTHROPIC_BASE_URL", "").strip()
        self.upstream_anthropic_api_key: str = os.environ.get("UPSTREAM_ANTHROPIC_API_KEY", "").strip()
        self.admin_token: str = os.environ.get("PRISM_ADMIN_TOKEN", "").strip()
        self.allow_insecure_public_admin: bool = os.environ.get(
            "PRISM_ALLOW_INSECURE_PUBLIC_ADMIN", "false"
        ).strip().lower() in {"1", "true", "yes"}
        try:
            self.rate_limit_rpm: int = max(0, int(os.environ.get("PRISM_RATE_LIMIT_RPM", "0").strip() or "0"))
        except ValueError:
            self.rate_limit_rpm = 0
        raw_headers = os.environ.get("UPSTREAM_EXTRA_HEADERS", '{"x-opencode-session":"ses_prismguard_live"}')
        try:
            self.upstream_extra_headers: dict[str, str] = json.loads(raw_headers)
        except json.JSONDecodeError:
            self.upstream_extra_headers = {"x-opencode-session": "ses_prismguard_live"}

        raw_origins = os.environ.get("PRISM_ALLOWED_ORIGINS", "").strip()
        self.allowed_origins: list[str] = [
            o.strip().rstrip("/") for o in raw_origins.split(",") if o.strip()
        ]

        # V3.5 Trusted reverse proxy CIDRs / IPs (default empty: never trust forged XFF!)
        raw_trusted = os.environ.get("PRISM_TRUSTED_PROXIES", "").strip()
        self.trusted_proxies: list[str] = [
            item.strip() for item in raw_trusted.split(",") if item.strip()
        ]

        # V3.5 Optional client API keys protecting /v1/*, /mcp, /api/v1/*
        raw_client_keys = os.environ.get("PRISM_CLIENT_KEYS", "").strip()
        self.client_keys: list[str] = [
            k.strip() for k in raw_client_keys.split(",") if k.strip()
        ]

        raw_roots = os.environ.get("PRISM_MCP_ALLOWED_ROOTS", "").strip()
        if raw_roots:
            self.mcp_allowed_roots: list[Path] = [
                Path(p.strip()).resolve() for p in raw_roots.split(os.pathsep) if p.strip()
            ]
        else:
            self.mcp_allowed_roots = [REPO_ROOT.resolve()]

        # P0-2 Zero-Leak Default: MCP tool_result goes back into cloud LLM context in Cursor/Claude Desktop.
        # Keep prism_restore disabled by default over MCP (use local POST /api/v1/restore or explicitly opt in).
        self.mcp_allow_restore_tool: bool = os.environ.get("PRISM_MCP_ALLOW_RESTORE_TOOL", "false").lower() in {
            "1",
            "true",
            "yes",
        }
        self.mcp_allow_safe_ask_restore: bool = os.environ.get("PRISM_MCP_ALLOW_SAFE_ASK_RESTORE", "false").lower() in {
            "1",
            "true",
            "yes",
        }

        self.session_hmac_secret: bytes = _load_or_create_session_hmac_secret(DATA_DIR)

        env_pol_db = os.environ.get("PRISM_POLICY_DB_PATH", "").strip()
        self._policy_db_path: Path | None = (
            policy_db_path
            if policy_db_path is not None
            else (Path(env_pol_db) if env_pol_db else (DATA_DIR / "prismguard_policy.db"))
        )
        self._policy_version: int = 0
        self._last_policy_sync: float = 0.0
        self._policy = RuntimePolicy()
        self._init_policy_store()

    def _connect_policy_db(self) -> sqlite3.Connection:
        assert self._policy_db_path is not None
        conn = sqlite3.connect(str(self._policy_db_path), timeout=5.0)
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _init_policy_store(self) -> None:
        """Initialize SQLite WAL policy_meta table for multi-worker atomic sync & restart persistence."""
        if self._policy_db_path is None:
            return
        try:
            self._policy_db_path.parent.mkdir(parents=True, exist_ok=True)
            with closing(self._connect_policy_db()) as conn:
                cur_jm = conn.execute("PRAGMA journal_mode;").fetchone()
                if not cur_jm or str(cur_jm[0]).lower() != "wal":
                    conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("PRAGMA synchronous=NORMAL;")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS policy_meta (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                        version INTEGER NOT NULL,
                        policy_json TEXT NOT NULL,
                        updated_at REAL NOT NULL
                    )
                    """
                )
                row = conn.execute("SELECT version, policy_json FROM policy_meta WHERE id = 1").fetchone()
                if row is not None:
                    db_ver, pol_json = int(row[0]), str(row[1])
                    try:
                        loaded = RuntimePolicy.model_validate_json(pol_json)
                        self._policy = loaded
                        self._policy_version = db_ver
                    except Exception:
                        self._policy_version = db_ver
                else:
                    now = time.time()
                    conn.execute(
                        "INSERT OR IGNORE INTO policy_meta (id, version, policy_json, updated_at) VALUES (1, 1, ?, ?)",
                        (self._policy.model_dump_json(), now),
                    )
                    conn.commit()
                    row2 = conn.execute("SELECT version, policy_json FROM policy_meta WHERE id = 1").fetchone()
                    if row2 is not None:
                        self._policy_version = int(row2[0])
                        try:
                            self._policy = RuntimePolicy.model_validate_json(str(row2[1]))
                        except Exception:
                            pass
                self._last_policy_sync = time.monotonic()
        except Exception:
            # Fail gracefully in read-only test/sandbox setups without breaking startup
            self._policy_db_path = None

    def sync_policy_from_db(self, *, force: bool = False) -> None:
        """Reload RuntimePolicy ONLY if another worker committed a newer atomic version in SQLite."""
        if self._policy_db_path is None:
            return
        now = time.monotonic()
        if not force and (now - self._last_policy_sync) < self._POLICY_SYNC_INTERVAL_SEC:
            return
        with self._lock:
            now = time.monotonic()
            if not force and (now - self._last_policy_sync) < self._POLICY_SYNC_INTERVAL_SEC:
                return
            self._last_policy_sync = now
            try:
                with closing(self._connect_policy_db()) as conn:
                    row = conn.execute("SELECT version, policy_json FROM policy_meta WHERE id = 1").fetchone()
                if row is not None:
                    db_ver = int(row[0])
                    if db_ver > self._policy_version:
                        loaded = RuntimePolicy.model_validate_json(str(row[1]))
                        self._policy = loaded
                        self._policy_version = db_ver
            except Exception:
                pass

    def _persist_policy_locked(self, pol: RuntimePolicy) -> None:
        if self._policy_db_path is None:
            return
        try:
            pol_json = pol.model_dump_json()
            now = time.time()
            with closing(self._connect_policy_db()) as conn:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute("SELECT version FROM policy_meta WHERE id = 1").fetchone()
                next_ver = (int(row[0]) + 1) if row is not None else max(1, self._policy_version + 1)
                conn.execute(
                    """
                    INSERT INTO policy_meta (id, version, policy_json, updated_at)
                    VALUES (1, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        version = excluded.version,
                        policy_json = excluded.policy_json,
                        updated_at = excluded.updated_at
                    """,
                    (next_ver, pol_json, now),
                )
                conn.commit()
            self._policy_version = next_ver
            self._last_policy_sync = time.monotonic()
        except Exception:
            pass

    @property
    def policy(self) -> RuntimePolicy:
        with self._lock:
            return self._policy

    @policy.setter
    def policy(self, value: RuntimePolicy) -> None:
        with self._lock:
            self._policy = value

    def get_policy_snapshot(self) -> RuntimePolicy:
        """Return an immutable snapshot synced across workers so requests never see stale or torn policy."""
        self.sync_policy_from_db()
        with self._lock:
            return self._policy.model_copy()

    def update_policy(self, updates: dict[str, Any]) -> RuntimePolicy:
        self.sync_policy_from_db(force=True)
        with self._lock:
            self._policy = self._policy.model_copy(update=updates)
            self._persist_policy_locked(self._policy)
            return self._policy

    def public_policy_view(self) -> dict[str, Any]:
        snap = self.get_policy_snapshot()
        data = snap.model_dump()
        data["has_live_api_key"] = bool(self.upstream_api_key)
        data["policy_version"] = self._policy_version
        return data


settings = Settings()
