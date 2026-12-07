"""Modular FastAPI route package for PrismGuard Gateway."""

from app.routes import (
    admin_api,
    anthropic_proxy,
    console_api,
    files_api,
    mcp_http,
    openai_proxy,
    proxy_helpers,
    security,
)

__all__ = [
    "admin_api",
    "anthropic_proxy",
    "console_api",
    "files_api",
    "mcp_http",
    "openai_proxy",
    "proxy_helpers",
    "security",
]
