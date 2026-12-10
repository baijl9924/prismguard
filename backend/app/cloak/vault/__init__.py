"""Session-Isolated Conformal Vault package (deep module with clean internal seams)."""

from __future__ import annotations

from app.cloak.vault.crypto import (
    VAULT_ENC_PREFIX,
    VAULT_ENC_V2_PREFIX,
)
from app.cloak.vault.manager import VaultManager
from app.cloak.vault.scales import (
    CNY_MAGNITUDE_TIERS,
    CUSTOMER_PSEUDONYM_POOL,
    FORBIDDEN_SIMPLE_FACTORS,
    PROJECT_PSEUDONYM_POOL,
    PSEUDONYM_PATTERN_RE,
    REPORTING_INTENT_RE,
    UNIT_PRICE_FAMILIES,
    USD_MAGNITUDE_TIERS,
    _FINANCE_TRIGGER_NEUTRAL_MAP,
    _SAME_MAG_POOL,
    _WIDE_SCALE_POOL,
    classify_magnitude_tier,
    detect_reporting_intent,
    generate_same_magnitude_scale_factor,
    generate_secure_scale_factor,
)
from app.cloak.vault.session import (
    MAX_DERIVED_ANCHORS,
    MAX_DERIVED_USER_PCTS,
    NumericAnchor,
    SessionVault,
)

__all__ = [
    "CNY_MAGNITUDE_TIERS",
    "CUSTOMER_PSEUDONYM_POOL",
    "FORBIDDEN_SIMPLE_FACTORS",
    "MAX_DERIVED_ANCHORS",
    "MAX_DERIVED_USER_PCTS",
    "PROJECT_PSEUDONYM_POOL",
    "PSEUDONYM_PATTERN_RE",
    "REPORTING_INTENT_RE",
    "UNIT_PRICE_FAMILIES",
    "USD_MAGNITUDE_TIERS",
    "VAULT_ENC_PREFIX",
    "VAULT_ENC_V2_PREFIX",
    "NumericAnchor",
    "SessionVault",
    "VaultManager",
    "classify_magnitude_tier",
    "detect_reporting_intent",
    "generate_same_magnitude_scale_factor",
    "generate_secure_scale_factor",
]
