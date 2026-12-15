"""PrismGuard V4.0 runtime configuration and multi-worker SQLite-backed copy-on-write policy state."""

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
from urllib.parse import urlparse

from pydantic import BaseModel, Field, field_validator


APP_VERSION = "4.0.0"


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


def _strip_matching_quotes(val: str) -> str:
    v = val.strip()
    if len(v) >= 2 and ((v[0] == '"' and v[-1] == '"') or (v[0] == "'" and v[-1] == "'")):
        return v[1:-1]
    return v


def _load_dotenv(env_path: Path) -> None:
    if not env_path.exists():
        return
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        key = k.strip()
        if not key:
            continue
        os.environ.setdefault(key, _strip_matching_quotes(v))


_load_dotenv(REPO_ROOT / ".env")


PolicyMode = Literal["shadow", "strict", "smart_cloak"]
OssNerBackend = Literal["off", "builtin_zero_shot", "presidio", "gliner_onnx"]
ArbiterMode = Literal["off", "deterministic_local", "llm_skeleton"]
NumericCloakProfile = Literal["auto_intent", "wide_anonymous", "same_magnitude", "tier_symbolic"]
MultimodalImageGuard = Literal["audit", "block", "allow"]


def validate_upstream_base_url(url: str) -> str:
    cleaned = (url or "").strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"Invalid upstream_base_url (expected http(s)://host...): {url!r}")
    return cleaned


def _default_policy_mode() -> PolicyMode:
    val = os.environ.get("PRISM_DEFAULT_MODE", "smart_cloak").strip().lower()
    if val in {"shadow", "strict", "smart_cloak"}:
        return val  # type: ignore[return-value]
    return "smart_cloak"


def _default_upstream_base_url() -> str:
    env_url = os.environ.get("UPSTREAM_BASE_URL", "").strip()
    if env_url:
        try:
            return validate_upstream_base_url(env_url)
        except ValueError:
            return "https://api.openai.com/v1"
    return "https://api.openai.com/v1"


def _default_upstream_model() -> str:
    return os.environ.get("UPSTREAM_MODEL", "").strip() or "gpt-4o-mini"


def _default_upstream_mode() -> Literal["live", "mock"]:
    return "live" if os.environ.get("UPSTREAM_API_KEY", "").strip() else "mock"


def _load_or_create_session_hmac_secret(data_dir: Path) -> bytes:
    """Load or atomically create a persistent 32-byte HMAC secret shared across workers.

    Writes full bytes to a private temporary file, fsyncs, and atomically installs via
    hardlink (first-writer-wins) with `os.replace` fallback so concurrent cold-start workers
    never read a 0-byte partially written key file.
    """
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

        generated_hex = secrets.token_bytes(32).hex().encode("ascii")
        tmp_path = data_dir / f".prismguard_session.key.{os.getpid()}.{secrets.token_hex(6)}.tmp"
        try:
            fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd, generated_hex)
                os.fsync(fd)
            finally:
                os.close(fd)
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass

            if not key_file.exists():
                try:
                    os.link(str(tmp_path), str(key_file))
                    return generated_hex
                except FileExistsError:
                    raw = key_file.read_bytes().strip()
                    if len(raw) >= 16:
                        return raw
                except OSError:
                    # Filesystem without hardlink support -> atomic os.replace
                    os.replace(str(tmp_path), str(key_file))
                    return generated_hex

            # Re-read if another worker won; replace only if file is corrupted (<16B)
            if key_file.is_file():
                raw = key_file.read_bytes().strip()
                if len(raw) >= 16:
                    return raw
            os.replace(str(tmp_path), str(key_file))
            return generated_hex
        finally:
            try:
                if tmp_path.exists():
                    tmp_path.unlink()
            except OSError:
                pass
    except OSError:
        pass
    return secrets.token_bytes(32)


def _safe_env_float(name: str, default: float, lo: float, hi: float) -> float:
    try:
        val = float(os.environ.get(name, str(default)).strip())
        return min(max(val, lo), hi)
    except ValueError:
        return default


def _safe_env_int(name: str, default: int, lo: int, hi: int) -> int:
    try:
        val = int(os.environ.get(name, str(default)).strip())
        return min(max(val, lo), hi)
    except ValueError:
        return default


class RuntimePolicy(BaseModel):
    mode: PolicyMode = Field(default_factory=_default_policy_mode)
    upstream_mode: Literal["live", "mock"] = Field(default_factory=_default_upstream_mode)
    upstream_base_url: str = Field(default_factory=_default_upstream_base_url)
    upstream_model: str = Field(default_factory=_default_upstream_model)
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
        default_factory=lambda: os.environ.get("PRISM_OSS_NER_BACKEND", "builtin_zero_shot").strip() or "builtin_zero_shot"  # type: ignore[arg-type,return-value]
    )
    entropy_secret_guard: bool = True
    arbiter_mode: ArbiterMode = Field(
        default_factory=lambda: os.environ.get("PRISM_ARBITER_MODE", "deterministic_local").strip() or "deterministic_local"  # type: ignore[arg-type,return-value]
    )
    # V3.1 Semantic-Preserving Financial Cloaking Profile (prevents executive order-of-magnitude drift)
    numeric_cloak_profile: NumericCloakProfile = Field(
        default_factory=lambda: os.environ.get("PRISM_NUMERIC_PROFILE", "auto_intent").strip() or "auto_intent"  # type: ignore[arg-type,return-value]
    )
    # V3.2 Multimodal Screenshot / Image Bypass Guard (audit by default; block enforces Fail-Closed 403)
    multimodal_image_guard: MultimodalImageGuard = Field(
        default_factory=lambda: os.environ.get("PRISM_MULTIMODAL_IMAGE_GUARD", "audit").strip() or "audit"  # type: ignore[arg-type,return-value]
    )
    # V4.0 Conformal Selective Risk Control (ACL/SCoRE) + RootGuard Cross-Session Budget + Prϵϵmpt FPE
    conformal_risk_alpha: float = Field(
        default_factory=lambda: _safe_env_float("PRISM_CONFORMAL_ALPHA", 0.05, 0.005, 0.25),
        ge=0.005,
        le=0.25,
    )
    cross_session_budget_limit: int = Field(
        default_factory=lambda: _safe_env_int("PRISM_CROSS_SESSION_BUDGET_LIMIT", 3, 0, 50),
        ge=0,
        le=50,
    )
    fpe_enabled: bool = Field(
        default_factory=lambda: os.environ.get("PRISM_FPE_ENABLED", "true").strip().lower() not in {"0", "false", "no"}
    )

    @field_validator("upstream_base_url")
    @classmethod
    def _validate_upstream_url(cls, v: str) -> str:
        return validate_upstream_base_url(v)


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

        # Default empty extra headers (proprietary x-opencode-session is added dynamically only for *.opencode.ai)
        raw_headers = os.environ.get("UPSTREAM_EXTRA_HEADERS", "{}").strip() or "{}"
        try:
            parsed_hdrs = json.loads(raw_headers)
            self.upstream_extra_headers: dict[str, str] = (
                {str(k): str(v) for k, v in parsed_hdrs.items()} if isinstance(parsed_hdrs, dict) else {}
            )
        except json.JSONDecodeError:
            self.upstream_extra_headers = {}

        raw_origins = os.environ.get("PRISM_ALLOWED_ORIGINS", "").strip()
        self.allowed_origins: list[str] = [
            o.strip().rstrip("/") for o in raw_origins.split(",") if o.strip()
        ]

        # V3.5 Trusted reverse proxy CIDRs / IPs (default empty: never trust forged XFF!)
        raw_trusted = os.environ.get("PRISM_TRUSTED_PROXIES", "").strip()
        self.trusted_proxies: list[str] = [
            item.strip() for item in raw_trusted.split(",") if item.strip()
        ]

        # V3.5 Optional client API keys protecting /v1/*, /mcp, /api/v1/*, /api/console/stream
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

        # Zero-Leak Default: MCP tool_result goes back into cloud LLM context in Cursor/Claude Desktop.
        # Keep prism_restore, safe_ask restore, and restore_token emission disabled by default over MCP!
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
        self.mcp_emit_restore_token: bool = os.environ.get("PRISM_MCP_EMIT_RESTORE_TOKEN", "false").lower() in {
            "1",
            "true",
            "yes",
        }

        # V4.0 Request body size limits (prevents JSON OOM before request.json())
        self.max_json_body_bytes: int = _safe_env_int(
            "PRISM_MAX_JSON_BODY_BYTES", 2 * 1024 * 1024, 64 * 1024, 64 * 1024 * 1024
        )
        self.max_upload_body_bytes: int = _safe_env_int(
            "PRISM_MAX_UPLOAD_BODY_BYTES", 16 * 1024 * 1024, 1024 * 1024, 128 * 1024 * 1024
        )
        self.openai_strict_schema: bool = os.environ.get("PRISM_OPENAI_STRICT_SCHEMA", "false").strip().lower() in {
            "1",
            "true",
            "yes",
        }

        self.session_hmac_secret: bytes = _load_or_create_session_hmac_secret(DATA_DIR)
        self.env_overrides: list[str] = []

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

    def _connect_policy_db(self, *, isolation_level: str | None = "") -> sqlite3.Connection:
        assert self._policy_db_path is not None
        conn = sqlite3.connect(str(self._policy_db_path), timeout=5.0, isolation_level=isolation_level)
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _apply_explicit_env_overrides(self, loaded: RuntimePolicy) -> tuple[RuntimePolicy, list[str]]:
        """Ensure explicitly set env vars (UPSTREAM_BASE_URL / UPSTREAM_MODEL / PRISM_DEFAULT_MODE)
        are never silently shadowed by stale SQLite policy_meta rows on restart."""
        updates: dict[str, Any] = {}
        overrides: list[str] = []

        env_url = os.environ.get("UPSTREAM_BASE_URL", "").strip()
        if env_url:
            try:
                valid_url = validate_upstream_base_url(env_url)
                if loaded.upstream_base_url != valid_url:
                    updates["upstream_base_url"] = valid_url
                    overrides.append("upstream_base_url")
            except ValueError:
                pass

        env_model = os.environ.get("UPSTREAM_MODEL", "").strip()
        if env_model and loaded.upstream_model != env_model:
            updates["upstream_model"] = env_model
            overrides.append("upstream_model")

        env_mode = os.environ.get("PRISM_DEFAULT_MODE", "").strip().lower()
        if env_mode in {"shadow", "strict", "smart_cloak"} and loaded.mode != env_mode:
            updates["mode"] = env_mode
            overrides.append("mode")

        if updates:
            return loaded.model_copy(update=updates), overrides
        return loaded, overrides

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
                        merged, overrides = self._apply_explicit_env_overrides(loaded)
                        self._policy = merged
                        self.env_overrides = overrides
                        self._policy_version = db_ver
                        if overrides:
                            next_ver = db_ver + 1
                            conn.execute(
                                "UPDATE policy_meta SET version = ?, policy_json = ?, updated_at = ? WHERE id = 1",
                                (next_ver, merged.model_dump_json(), time.time()),
                            )
                            conn.commit()
                            self._policy_version = next_ver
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
                            loaded2 = RuntimePolicy.model_validate_json(str(row2[1]))
                            merged2, overrides2 = self._apply_explicit_env_overrides(loaded2)
                            self._policy = merged2
                            self.env_overrides = overrides2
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
        """Atomically read-modify-write policy updates inside SQLite `BEGIN IMMEDIATE` (zero cross-worker race)."""
        with self._lock:
            if self._policy_db_path is not None:
                try:
                    now = time.time()
                    with closing(self._connect_policy_db(isolation_level=None)) as conn:
                        conn.execute("BEGIN IMMEDIATE")
                        try:
                            row = conn.execute(
                                "SELECT version, policy_json FROM policy_meta WHERE id = 1"
                            ).fetchone()
                            if row is not None:
                                db_ver = int(row[0])
                                try:
                                    base_pol = RuntimePolicy.model_validate_json(str(row[1]))
                                except Exception:
                                    base_pol = self._policy
                                next_ver = db_ver + 1
                            else:
                                base_pol = self._policy
                                next_ver = max(1, self._policy_version + 1)

                            merged_dict = base_pol.model_dump()
                            merged_dict.update(updates)
                            merged = RuntimePolicy.model_validate(merged_dict)
                            pol_json = merged.model_dump_json()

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
                            conn.execute("COMMIT")
                            self._policy = merged
                            self._policy_version = next_ver
                            self._last_policy_sync = time.monotonic()
                            return self._policy
                        except Exception:
                            if conn.in_transaction:
                                conn.execute("ROLLBACK")
                            raise
                except ValueError:
                    # Re-raise validation errors immediately
                    raise
                except Exception:
                    pass

            merged_dict = self._policy.model_dump()
            merged_dict.update(updates)
            self._policy = RuntimePolicy.model_validate(merged_dict)
            return self._policy

    def public_policy_view(self) -> dict[str, Any]:
        snap = self.get_policy_snapshot()
        data = snap.model_dump()
        data["has_live_api_key"] = bool(self.upstream_api_key)
        data["policy_version"] = self._policy_version
        data["env_overrides"] = list(self.env_overrides)
        return data

    def export_policy_document(self) -> dict[str, Any]:
        """Export Policy-as-Code JSON bundle (excluding secrets)."""
        snap = self.get_policy_snapshot()
        return {
            "schema": "prismguard.policy.v4",
            "version": APP_VERSION,
            "policy_version": self._policy_version,
            "policy": snap.model_dump(),
        }


settings = Settings()
