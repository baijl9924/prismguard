"""Modular FastAPI route package for PrismGuard Gateway.

Uses PEP 562 lazy submodule loading so importing `app.routes.proxy_helpers` or `app.routes.security`
does not eagerly import every route module (preventing import-order cycles when `app.runtime` or
`app.mcp_server` is imported standalone).
"""

from __future__ import annotations

import importlib
from typing import Any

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

_EXPORTED = frozenset(__all__)


def __getattr__(name: str) -> Any:
    if name in _EXPORTED:
        mod = importlib.import_module(f"{__name__}.{name}")
        globals()[name] = mod
        return mod
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
