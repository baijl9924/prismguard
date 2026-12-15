"""Modular FastAPI route package for PrismGuard Gateway."""

from app.routes import (
    admin_api,
    anthropic_proxy,
    console_api,
    files_api,
    mcp_http,
    openai_proxy,
    proxy_helpers,
    responses_proxy,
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
    "responses_proxy",
    "security",
]
