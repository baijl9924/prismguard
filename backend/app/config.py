"""PrismGuard runtime configuration and thread-safe copy-on-write policy state."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field


APP_VERSION = "3.4.0"

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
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


OssNerBackend = Literal["off", "builtin_zero_shot", "presidio", "gliner_onnx"]
ArbiterMode = Literal["off", "deterministic_local", "llm_skeleton"]
NumericCloakProfile = Literal["auto_intent", "wide_anonymous", "same_magnitude", "tier_symbolic"]
MultimodalImageGuard = Literal["audit", "block", "allow"]


class RuntimePolicy(BaseModel):
    mode: Literal["strict", "smart_cloak"] = Field(
        default=os.environ.get("PRISM_DEFAULT_MODE", "smart_cloak")  # type: ignore[arg-type]
    )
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
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.host: str = os.environ.get("PRISM_HOST", "127.0.0.1")
        self.port: int = int(os.environ.get("PRISM_PORT", "8080"))
        self.upstream_api_key: str = os.environ.get("UPSTREAM_API_KEY", "").strip()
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
        self._policy = RuntimePolicy()

    @property
    def policy(self) -> RuntimePolicy:
        with self._lock:
            return self._policy

    @policy.setter
    def policy(self, value: RuntimePolicy) -> None:
        with self._lock:
            self._policy = value

    def get_policy_snapshot(self) -> RuntimePolicy:
        """Return an immutable snapshot so one request never observes torn policy fields."""
        with self._lock:
            return self._policy.model_copy()

    def update_policy(self, updates: dict[str, Any]) -> RuntimePolicy:
        with self._lock:
            self._policy = self._policy.model_copy(update=updates)
            return self._policy

    def public_policy_view(self) -> dict[str, Any]:
        snap = self.get_policy_snapshot()
        data = snap.model_dump()
        data["has_live_api_key"] = bool(self.upstream_api_key)
        return data


settings = Settings()
