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
    EUR_MAGNITUDE_TIERS,
    FORBIDDEN_SIMPLE_FACTORS,
    FX_TO_CNY_APPROX,
    HKD_MAGNITUDE_TIERS,
    PROJECT_PSEUDONYM_POOL,
    PSEUDONYM_PATTERN_RE,
    REPORTING_INTENT_RE,
    UNIT_PRICE_FAMILIES,
    USD_MAGNITUDE_TIERS,
    _FINANCE_TRIGGER_NEUTRAL_MAP as _FINANCE_TRIGGER_NEUTRAL_MAP,
    _REAL_COMPANY_STEM_BLOCKLIST as _REAL_COMPANY_STEM_BLOCKLIST,
    _SAME_MAG_POOL as _SAME_MAG_POOL,
    _WIDE_SCALE_POOL as _WIDE_SCALE_POOL,
    classify_magnitude_tier,
    detect_reporting_intent,
    generate_same_magnitude_scale_factor,
    generate_secure_scale_factor,
    total_restoration_error_bound,
)
from app.cloak.vault.session import (
    MAX_DERIVED_ANCHORS,
    MAX_DERIVED_USER_PCTS,
    MAX_NUMERIC_ANCHORS,
    NumericAnchor,
    SessionVault,
    apply_alias_remaps_to_mappings,
    apply_alias_remaps_to_payload,
    apply_alias_remaps_to_text,
)

__all__ = [
    "CNY_MAGNITUDE_TIERS",
    "CUSTOMER_PSEUDONYM_POOL",
    "EUR_MAGNITUDE_TIERS",
    "FORBIDDEN_SIMPLE_FACTORS",
    "FX_TO_CNY_APPROX",
    "HKD_MAGNITUDE_TIERS",
    "MAX_DERIVED_ANCHORS",
    "MAX_DERIVED_USER_PCTS",
    "MAX_NUMERIC_ANCHORS",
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
    "apply_alias_remaps_to_mappings",
    "apply_alias_remaps_to_payload",
    "apply_alias_remaps_to_text",
    "classify_magnitude_tier",
    "detect_reporting_intent",
    "generate_same_magnitude_scale_factor",
    "generate_secure_scale_factor",
    "total_restoration_error_bound",
]
