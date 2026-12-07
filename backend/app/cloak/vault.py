"""Session-Isolated Conformal Vault (TTL + LRU + Anti-Differential Scaling Factor)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from collections import OrderedDict
from contextlib import closing
from dataclasses import asdict, dataclass, field
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


VAULT_ENC_PREFIX = "enc:v1:"

# Industry-neutral natural commercial pseudonyms (carefully chosen so none is a prefix/substring of another)
CUSTOMER_PSEUDONYM_POOL: list[str] = [
    "海岳实业集团",
    "辰光信息科技",
    "澄明精密制造",
    "景行商业控股",
    "云杉产业集团",
    "青岚数字科技",
    "致远供应链股份",
    "鸿鹄国际贸易",
    "沐阳企业管理",
    "瀚海投资控股",
    "星河综合实业",
    "东篱智造科技",
    "明朗资本管理",
    "柏林风华商贸",
    "南湾创投集团",
    "长风现代服务",
]

PROJECT_PSEUDONYM_POOL: list[str] = [
    "北辰拓展计划",
    "天枢示范项目",
    "启明二期工程",
    "揽月升级方案",
    "扶摇协同专案",
    "沧溟合作项目",
    "玉衡创新工程",
    "瑶光研发专班",
]

FORBIDDEN_SIMPLE_FACTORS = (0.5, 1.0, 1.5, 2.0, 2.5)

# V3.1 Business Magnitude Tiers (strictly word-based labels with ZERO Arabic digits
# so coarse tier annotations NEVER leak exact figures or collide with numeric regexes)
CNY_MAGNITUDE_TIERS: tuple[tuple[float, float, str, str], ...] = (
    (0.0, 1e6, "百万以内体量", "百万以内体量"),
    (1e6, 1e7, "数百万级盘面", "数百万级盘面（百万至千万档）"),
    (1e7, 1e8, "数千万级盘面", "数千万级盘面（千万至亿级档）"),
    (1e8, 1e9, "数亿级盘面", "数亿级盘面（一亿至十亿档）"),
    (1e9, 5e9, "数十亿成长盘面", "数十亿成长盘面（十亿至五十亿档）"),
    (5e9, 1e10, "准百亿中坚盘面", "准百亿中坚盘面（五十亿至百亿档）"),
    (1e10, 2e10, "百亿级规模盘面", "百亿级规模盘面（一百亿至两百亿档）"),
    (2e10, 5e10, "数百亿巨头盘面", "数百亿巨头盘面（两百亿至五百亿档）"),
    (5e10, 1e11, "超五百亿头部盘面", "超五百亿头部盘面（五百亿至千亿档）"),
    (1e11, float("inf"), "千亿级行业龙头盘面", "千亿级行业龙头盘面（千亿以上档）"),
)

USD_MAGNITUDE_TIERS: tuple[tuple[float, float, str, str], ...] = (
    (0.0, 1e5, "十万美元以内体量", "十万美元以内体量"),
    (1e5, 1e6, "数十万美元级盘面", "数十万美元级盘面"),
    (1e6, 1e7, "数百万美元级盘面", "数百万美元级盘面"),
    (1e7, 1e8, "数千万美元级盘面", "数千万美元级盘面"),
    (1e8, 5e8, "亿美元级规模盘面", "亿美元级规模盘面"),
    (5e8, 1e9, "准十亿美元中坚盘面", "准十亿美元中坚盘面"),
    (1e9, 5e9, "数十亿美元巨头盘面", "数十亿美元巨头盘面"),
    (5e9, float("inf"), "超五十亿美元龙头盘面", "超五十亿美元头部龙头盘面"),
)

UNIT_PRICE_FAMILIES = {"CNY_PER_W", "USD_PER_W"}

_ZW_STRIP_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff\u00ad]")
REPORTING_INTENT_RE = re.compile(
    r"(汇报要点|汇报|上报|大区总|总裁|董事长|高管|董事会|管理层|领导|"
    r"评价|点评|评判|研判|定性|战略建议|战略定位|战略|行业地位|竞争力|"
    r"体量|规模评估|述职|复盘|管理建议|经营评价|总结要点|"
    r"executive\s+summary|board\s+report|management\s+commentary|qualitative)",
    re.IGNORECASE,
)


def detect_reporting_intent(text: str) -> tuple[bool, list[str]]:
    """Detect whether the prompt requests executive reporting, qualitative evaluation,
    or strategic commentary where order-of-magnitude drift would distort advice."""
    clean = _ZW_STRIP_RE.sub("", text or "")
    matches = sorted({m.group(0) for m in REPORTING_INTENT_RE.finditer(clean)})
    return bool(matches), matches


def classify_magnitude_tier(family: str, abs_base_val: float) -> tuple[float, float, str, str]:
    """Return (low_inclusive, high_exclusive, short_label, full_label) for a financial quantity."""
    if family in UNIT_PRICE_FAMILIES:
        return (0.0, float("inf"), "单瓦报价档位", "组件单瓦报价档位（具体单价留存内网）")
    tiers = CNY_MAGNITUDE_TIERS if family == "CNY" else USD_MAGNITUDE_TIERS
    val = abs(abs_base_val)
    for lo, hi, short_lbl, full_lbl in tiers:
        if lo <= val < hi:
            return lo, hi, short_lbl, full_lbl
    return tiers[-1]


def generate_secure_scale_factor() -> float:
    """Generate a session-unique random factor in [0.35, 0.78] U [1.28, 2.65],
    using 2-decimal precision to preserve exact derived arithmetic without truncation drift,
    while avoiding trivial multiples (0.5, 1.0, 1.5, 2.0, 2.5) to resist differential probing.
    """
    candidates_low = [round(i / 100.0, 2) for i in range(35, 79)]
    candidates_high = [round(i / 100.0, 2) for i in range(128, 266)]
    pool = [
        v
        for v in (candidates_low + candidates_high)
        if all(abs(v - bad) >= 0.04 for bad in FORBIDDEN_SIMPLE_FACTORS)
    ]
    return secrets.choice(pool)


def generate_same_magnitude_scale_factor(
    family_values: list[tuple[str, float]] | None = None,
) -> float:
    """Generate a V3.1 Tier-Guarded Same-Magnitude scale factor in [0.78, 0.90] U [1.10, 1.24].

    Guarantees:
    1. Always perturbs by at least +-10% (|k - 1.0| >= 0.10) so exact private numbers NEVER leak.
    2. Strictly keeps macro financial amounts (CNY/USD/EUR) inside their original business
       magnitude tier (e.g. 48.6亿 stays in 10亿-50亿; 300亿 stays in 200亿-500亿; 100亿 stays in 100亿-200亿).
    3. If multiple amounts straddle a boundary, prioritizes keeping the largest primary anchor
       inside its tier while minimizing secondary boundary crossings.
    """
    candidates_low = [round(i / 100.0, 2) for i in range(78, 91)]
    candidates_high = [round(i / 100.0, 2) for i in range(110, 125)]
    pool = [
        v
        for v in (candidates_low + candidates_high)
        if all(abs(v - bad) >= 0.04 for bad in FORBIDDEN_SIMPLE_FACTORS)
    ]
    if not family_values:
        return secrets.choice(pool)

    macro_anchors = [
        (fam, abs(val))
        for fam, val in family_values
        if fam not in UNIT_PRICE_FAMILIES and abs(val) > 0.0
    ]
    if not macro_anchors:
        return secrets.choice(pool)

    anchor_tiers = [
        (val, classify_magnitude_tier(fam, val)[:2]) for fam, val in macro_anchors
    ]

    # 1. Strict pass: EVERY macro anchor remains strictly inside its original magnitude tier
    strict_valid = [
        k
        for k in pool
        if all(lo <= val * k < hi for val, (lo, hi) in anchor_tiers)
    ]
    if strict_valid:
        return secrets.choice(strict_valid)

    # 2. Primary-anchor priority pass: keep largest magnitude anchor in its tier & minimize crossings
    primary_val, (p_lo, p_hi) = max(anchor_tiers, key=lambda item: item[0])
    primary_valid = [k for k in pool if p_lo <= primary_val * k < p_hi]
    search_space = primary_valid if primary_valid else pool

    def _crossing_count(k: float) -> int:
        return sum(0 if (lo <= val * k < hi) else 1 for val, (lo, hi) in anchor_tiers)

    min_cross = min(_crossing_count(k) for k in search_space)
    best_pool = [k for k in search_space if _crossing_count(k) == min_cross]
    return secrets.choice(best_pool)


@dataclass
class NumericAnchor:
    family: str  # e.g., "CNY", "CNY_PER_W", "USD", "USD_PER_W", "EUR"
    orig_base: float
    scaled_base: float
    orig_decimals: int
    orig_text: str
    orig_display: float = 0.0
    scaled_display: float = 0.0
    unit: str = ""
    orig_use_commas: bool = False


@dataclass
class SessionVault:
    session_id: str
    scale_factor: float
    created_at: float = field(default_factory=time.time)
    last_used_at: float = field(default_factory=time.time)
    entity_to_alias: dict[str, str] = field(default_factory=dict)
    alias_to_entity: dict[str, str] = field(default_factory=dict)
    active_families: set[str] = field(default_factory=set)
    numeric_anchors: list[NumericAnchor] = field(default_factory=list)
    numeric_profile: str = "wide_anonymous"
    factor_locked: bool = False
    magnitude_tier: str = ""
    symbolic_slots: dict[str, str] = field(default_factory=dict)
    user_pct_hints: list[float] = field(default_factory=list)
    restore_token: str = field(default_factory=lambda: secrets.token_urlsafe(16))
    channel: str = "proxy"
    _cust_pool: list[str] = field(
        default_factory=lambda: secrets.SystemRandom().sample(
            CUSTOMER_PSEUDONYM_POOL, len(CUSTOMER_PSEUDONYM_POOL)
        )
    )
    _proj_pool: list[str] = field(
        default_factory=lambda: secrets.SystemRandom().sample(
            PROJECT_PSEUDONYM_POOL, len(PROJECT_PSEUDONYM_POOL)
        )
    )
    _cust_idx: int = 0
    _proj_idx: int = 0
    _pii_idx: int = 0
    _sym_idx: int = 0
    _db_version: int = 0
    _lock: threading.RLock = field(default_factory=threading.RLock, repr=False, compare=False)

    def touch(self) -> None:
        self.last_used_at = time.time()

    def allocate_symbolic_slot(self, real_text: str, prefix: str = "FIN") -> str:
        """Allocate or reuse a deterministic symbolic placeholder (e.g. [[FIN_1]]) for PAPILLON delegation."""
        with self._lock:
            self.touch()
            for existing_slot, existing_val in self.symbolic_slots.items():
                if existing_slot.startswith(f"[[{prefix}_") and existing_val == real_text:
                    # Only reuse numeric index slots like [[FIN_1]], not derived slots like [[FIN_DIFF]]
                    suffix = existing_slot[len(prefix) + 3 : -2]
                    if suffix.isdigit():
                        return existing_slot
            self._sym_idx += 1
            slot = f"[[{prefix}_{self._sym_idx}]]"
            while slot in self.symbolic_slots:
                self._sym_idx += 1
                slot = f"[[{prefix}_{self._sym_idx}]]"
            self.symbolic_slots[slot] = real_text
            return slot

    def register_symbolic_slot(self, base_name: str, real_text: str) -> str:
        """Register a named locally pre-computed symbolic slot (e.g. [[FIN_DIFF]], [[FIN_INC10]])."""
        with self._lock:
            self.touch()
            cand = f"[[{base_name}]]"
            if cand not in self.symbolic_slots or self.symbolic_slots[cand] == real_text:
                self.symbolic_slots[cand] = real_text
                return cand
            idx = 2
            while True:
                cand_n = f"[[{base_name}_{idx}]]"
                if cand_n not in self.symbolic_slots or self.symbolic_slots[cand_n] == real_text:
                    self.symbolic_slots[cand_n] = real_text
                    return cand_n
                idx += 1

    def get_or_create_alias(self, original: str, category: str) -> str:
        with self._lock:
            self.touch()
            if original in self.entity_to_alias:
                return self.entity_to_alias[original]

            if category == "project_code":
                if self._proj_idx < len(self._proj_pool):
                    alias = self._proj_pool[self._proj_idx]
                else:
                    alias = f"星云专案{self._proj_idx + 1}号"
                self._proj_idx += 1
            elif category.startswith("pii_"):
                self._pii_idx += 1
                if "phone" in category:
                    rand_tail = secrets.randbelow(9000) + 1000
                    alias = f"1380000{rand_tail:04d}"
                elif "email" in category:
                    alias = f"contact{self._pii_idx}@example-partner.invalid"
                elif "bank_card" in category or "credit_card" in category:
                    alias = f"622202000000{self._pii_idx:04d}"
                elif "internal_ip" in category or "ip_address" in category or category == "pii_ip":
                    alias = f"10.255.0.{min(250, 10 + self._pii_idx)}"
                elif "ipv6" in category:
                    alias = f"2001:db8:0:0:0:0:0:{self._pii_idx:04x}"
                elif "id_cn" in category:
                    alias = f"11010119900101{self._pii_idx:04d}"
                elif "passport" in category:
                    alias = f"E0000{self._pii_idx:04d}"
                elif "license_plate" in category:
                    alias = f"京A00{self._pii_idx:03d}"
                elif "address" in category:
                    alias = f"示例市示例区示例路{self._pii_idx}号"
                elif "ssn" in category:
                    alias = f"900-00-{self._pii_idx:04d}"
                elif "sensitive_id" in category:
                    alias = f"REF-MASK-{self._pii_idx:04d}"
                else:
                    alias = f"联系人编号P{self._pii_idx:02d}"
            else:
                if self._cust_idx < len(self._cust_pool):
                    alias = self._cust_pool[self._cust_idx]
                else:
                    alias = f"星辰商业伙伴{self._cust_idx + 1}号"
                self._cust_idx += 1

            # Avoid accidental collision with existing aliases
            while alias in self.alias_to_entity:
                alias = f"{alias}甲"

            self.entity_to_alias[original] = alias
            self.alias_to_entity[alias] = original
            return alias

    def record_numeric_anchor(
        self,
        family: str,
        orig_base: float,
        scaled_base: float,
        orig_decimals: int,
        orig_text: str,
        orig_display: float = 0.0,
        scaled_display: float = 0.0,
        unit: str = "",
    ) -> None:
        with self._lock:
            self.touch()
            self.active_families.add(family)
            # P2-4: Deduplicate repeated anchors across multi-turn replays
            for existing in self.numeric_anchors:
                if (
                    existing.family == family
                    and existing.orig_text == orig_text
                    and abs(existing.orig_base - orig_base) < 1e-9
                    and existing.unit == unit
                ):
                    return
            self.numeric_anchors.append(
                NumericAnchor(
                    family=family,
                    orig_base=orig_base,
                    scaled_base=scaled_base,
                    orig_decimals=orig_decimals,
                    orig_text=orig_text,
                    orig_display=orig_display,
                    scaled_display=scaled_display,
                    unit=unit,
                    orig_use_commas="," in orig_text,
                )
            )

    def match_scaled_surface(self, candidate_val: float, tolerance: float = 0.005) -> NumericAnchor | None:
        """Match a unit-less scaled number in a formula (e.g. '256' in '256 - 204.80 = 51.20亿元')
        back to its original display-unit anchor ('100').
        """
        with self._lock:
            best: NumericAnchor | None = None
            best_rel = tolerance
            for anc in self.numeric_anchors:
                if anc.scaled_display == 0.0:
                    continue
                denom = max(abs(anc.scaled_display), 1e-9)
                rel = abs(candidate_val - anc.scaled_display) / denom
                if rel < best_rel:
                    best_rel = rel
                    best = anc
            return best

    def snap_to_anchor(self, family: str, candidate_real_base: float, tolerance: float = 0.005) -> NumericAnchor | None:
        """If inverse-scaled value is within 0.5% of an original input anchor, snap to exact value."""
        with self._lock:
            best: NumericAnchor | None = None
            best_rel = tolerance
            for anc in self.numeric_anchors:
                if anc.family != family:
                    continue
                denom = max(abs(anc.orig_base), 1e-9)
                rel = abs(candidate_real_base - anc.orig_base) / denom
                if rel < best_rel:
                    best_rel = rel
                    best = anc
            return best

    def record_pct_hint(self, pct_fraction: float) -> None:
        """Record a user-mentioned percentage fraction (e.g. 0.07 for 7%, 0.135 for 13.5%)."""
        if not (0.0 < pct_fraction <= 10.0):
            return
        with self._lock:
            self.touch()
            if any(abs(existing - pct_fraction) < 1e-6 for existing in self.user_pct_hints):
                return
            if len(self.user_pct_hints) < 32:
                self.user_pct_hints.append(round(pct_fraction, 6))

    def _enumerate_derived_candidates(self, family: str) -> list[tuple[float, str]]:
        """Enumerate deterministic linear derivations of input anchors in `family`."""
        with self._lock:
            vals = [anc.orig_base for anc in self.numeric_anchors if anc.family == family and abs(anc.orig_base) > 1e-12]
            extra_pcts = list(self.user_pct_hints)
        if not vals:
            return []

        cands: list[tuple[float, str]] = []
        pct_steps: list[float] = [0.05, 0.08, 0.10, 0.12, 0.15, 0.20, 0.25, 0.30, 0.40, 0.50]
        for p in extra_pcts:
            if 0.0 < p <= 10.0 and all(abs(p - existing) >= 1e-6 for existing in pct_steps):
                pct_steps.append(p)

        def _pct_lbl(p: float) -> str:
            v = round(p * 100.0, 4)
            return str(int(round(v))) if abs(v - round(v)) < 1e-6 else f"{v:g}"

        # 1. Total sum of anchors (+ user/common percentage derivations on total sum)
        if len(vals) >= 2:
            total_sum = sum(vals)
            cands.append((total_sum, "anchor_sum"))
            if len(vals) >= 3 and abs(total_sum) > 1e-12:
                for p in pct_steps:
                    pl = _pct_lbl(p)
                    cands.append((total_sum * p, f"sum_pct_{pl}"))
                    cands.append((total_sum * (1.0 + p), f"sum_inc_{pl}"))
                    cands.append((total_sum * (1.0 - p), f"sum_dec_{pl}"))

        # 2. Pairwise sum, difference, average + percentage/temporal steps on pairwise diff
        for i in range(len(vals)):
            for j in range(i + 1, len(vals)):
                a, b = vals[i], vals[j]
                diff = abs(a - b)
                cands.append((a + b, "pairwise_sum"))
                cands.append((diff, "pairwise_diff"))
                cands.append(((a + b) / 2.0, "pairwise_mean"))
                if diff > 1e-12:
                    cands.append((diff * 0.25, "diff_quarter"))
                    cands.append((diff / 12.0, "diff_monthly"))
                    for p in pct_steps:
                        pl = _pct_lbl(p)
                        cands.append((diff * p, f"diff_pct_{pl}"))
                        cands.append((diff * (1.0 + p), f"diff_inc_{pl}"))
                        cands.append((diff * (1.0 - p), f"diff_dec_{pl}"))

        # 3. Single-anchor temporal splits / multiples & common + dynamic percentage projections
        multipliers = (
            (0.25, "quarter_split"),
            (1.0 / 12.0, "monthly_split"),
            (0.5, "half_split"),
            (1.0 / 3.0, "third_split"),
            (2.0, "2x_multiple"),
            (3.0, "3x_multiple"),
            (4.0, "annualized_4x"),
            (12.0, "annualized_12x"),
        )
        for v in vals:
            for m, label in multipliers:
                cands.append((v * m, label))
            for p in pct_steps:
                pl = _pct_lbl(p)
                cands.append((v * p, f"pct_{pl}"))
                cands.append((v * (1.0 + p), f"inc_{pl}"))
                cands.append((v * (1.0 - p), f"dec_{pl}"))

        return cands

    def snap_derived_provenance(
        self,
        family: str,
        llm_display_val: float,
        k: float,
        llm_decimals: int,
        unit_mult: float,
    ) -> tuple[float | None, str, float]:
        """Precision-propagated forward-rounding snapping for LLM-derived financial numbers.

        Computes the exact half-ULP rounding error bound delta_real = (0.5 * 10^-d) / k induced
        when an LLM formats a scaled derivation to `d` decimals. If a UNIQUE local mathematical
        derivation falls strictly inside [real_val - delta_real, real_val + delta_real] AND
        reproduces the exact observed `llm_display_val` when re-scaled by `k` and rounded to `d`
        decimals, returns `(snapped_base, provenance_label, delta_real)`. Otherwise returns
        `(None, "", delta_real)` so the caller can honestly report the ±delta_real precision bound.
        """
        abs_k = max(abs(k), 1e-9)
        half_ulp = 0.5 * (10.0 ** (-llm_decimals)) if llm_decimals > 0 else 0.5
        prop_err = half_ulp / abs_k
        real_display = llm_display_val / k
        sign_mult = -1.0 if llm_display_val < 0 else 1.0
        abs_llm = abs(llm_display_val)
        abs_real = abs(real_display)
        ulp_tol = 10.0 ** (-(llm_decimals + 1))

        matches: list[tuple[float, float, str]] = []
        for cand_base, label in self._enumerate_derived_candidates(family):
            cand_disp = cand_base / unit_mult
            err = abs(cand_disp - abs_real)
            if err > prop_err * 1.15 + 1e-9:
                continue
            # Forward-rounding consistency: scaling cand_disp * k and rounding to llm_decimals
            # (accepting both IEEE round-half-to-even and standard LLM decimal round-half-up at exact midpoints!)
            scaled_exact = cand_disp * abs_k
            fwd_even = round(scaled_exact, llm_decimals)
            if abs(fwd_even - abs_llm) <= ulp_tol or abs(scaled_exact - abs_llm) <= half_ulp + 1e-9:
                matches.append((err, cand_base * sign_mult, label))

        if not matches:
            return None, "", prop_err

        # Deduplicate mathematically identical candidate values (within 1e-6 relative)
        matches.sort(key=lambda x: x[0])
        distinct: list[tuple[float, float, str]] = [matches[0]]
        for item in matches[1:]:
            if all(abs(item[1] - d[1]) / max(abs(d[1]), 1e-9) > 1e-4 for d in distinct):
                distinct.append(item)

        if len(distinct) == 1:
            return distinct[0][1], distinct[0][2], prop_err
        return None, "", prop_err

    def verify_arithmetic_provenance(
        self, family: str, candidate_real_base: float, tolerance: float = 0.015
    ) -> tuple[bool, str]:
        """Check whether an inverse-scaled number is mathematically traceable to input anchors in `family`."""
        for cand_base, label in self._enumerate_derived_candidates(family):
            denom = max(abs(cand_base), 1e-9)
            if abs(abs(candidate_real_base) - cand_base) / denom <= tolerance:
                return True, label
        return False, ""


def _derive_vault_key_bytes(raw: str) -> bytes:
    """Derive a 32-byte AES-256 key from hex, base64, or arbitrary passphrase via SHA-256."""
    s = raw.strip()
    if re.fullmatch(r"[0-9a-fA-F]{64}", s):
        return bytes.fromhex(s)
    try:
        decoded = base64.b64decode(s.encode("ascii"), validate=True)
        if len(decoded) == 32:
            return decoded
    except Exception:
        pass
    if re.fullmatch(r"[A-Za-z0-9_-]{43,44}=*", s):
        try:
            padded = s + ("=" * ((4 - len(s) % 4) % 4))
            decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
            if len(decoded) == 32:
                return decoded
        except Exception:
            pass
    return hashlib.sha256(s.encode("utf-8")).digest()


def _load_or_create_vault_key(db_path: Path) -> bytes:
    """Resolve 32-byte AES-256-GCM key from PRISM_VAULT_KEY or race-safe 0o600 sibling .key file."""
    env_key = os.getenv("PRISM_VAULT_KEY", "").strip()
    if env_key:
        return _derive_vault_key_bytes(env_key)

    key_path = db_path.with_suffix(".key")
    key_path.parent.mkdir(parents=True, exist_ok=True)
    new_key = os.urandom(32)
    try:
        fd = os.open(str(key_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            written = 0
            while written < len(new_key):
                written += os.write(fd, new_key[written:])
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass
        return new_key
    except FileExistsError:
        for _ in range(50):
            try:
                raw = key_path.read_bytes()
            except OSError:
                time.sleep(0.01)
                continue
            if len(raw) == 32:
                try:
                    os.chmod(key_path, 0o600)
                except OSError:
                    pass
                return raw
            if len(raw) > 32:
                txt = raw.decode("utf-8", errors="ignore").strip()
                return _derive_vault_key_bytes(txt) if txt else raw[:32]
            time.sleep(0.01)
        raise RuntimeError(f"Vault key file {key_path} exists but could not be read cleanly")


def _is_sqlite_lock_error(exc: sqlite3.OperationalError) -> bool:
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg


class VaultManager:
    """Session-isolated Vault manager supporting both in-memory TTL/LRU mode and
    optional AES-256-GCM encrypted SQLite WAL shared-state mode for multi-replica deployments.
    """

    def __init__(
        self,
        ttl_seconds: int = 1800,
        max_sessions: int = 2048,
        shared_db_path: Path | None = None,
    ) -> None:
        self._ttl = ttl_seconds
        self._max_sessions = max_sessions
        self._lock = threading.RLock()
        self._vaults: OrderedDict[str, SessionVault] = OrderedDict()
        self._shared_db = shared_db_path
        self._aesgcm: AESGCM | None = None
        if self._shared_db is not None:
            self._shared_db.parent.mkdir(parents=True, exist_ok=True)
            self._aesgcm = AESGCM(_load_or_create_vault_key(self._shared_db))
            self._init_shared_db()

    def _init_shared_db(self) -> None:
        assert self._shared_db is not None
        max_attempts = 8
        for attempt in range(max_attempts):
            try:
                with closing(sqlite3.connect(str(self._shared_db), timeout=10.0)) as conn:
                    conn.execute("PRAGMA busy_timeout=10000;")
                    cur_jm = conn.execute("PRAGMA journal_mode;").fetchone()
                    if not cur_jm or str(cur_jm[0]).lower() != "wal":
                        conn.execute("PRAGMA journal_mode=WAL;")
                    conn.execute("PRAGMA synchronous=NORMAL;")
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS shared_vaults (
                            session_id TEXT PRIMARY KEY,
                            payload_json TEXT NOT NULL,
                            expires_at REAL NOT NULL,
                            version INTEGER NOT NULL DEFAULT 1
                        )
                        """
                    )
                    # Backward-compatible schema migration for existing DBs without version column
                    cols = {row[1] for row in conn.execute("PRAGMA table_info(shared_vaults)").fetchall()}
                    if "version" not in cols:
                        try:
                            conn.execute("ALTER TABLE shared_vaults ADD COLUMN version INTEGER NOT NULL DEFAULT 1")
                        except sqlite3.OperationalError as alter_exc:
                            if "duplicate column" not in str(alter_exc).lower():
                                raise
                    conn.commit()
                break
            except sqlite3.OperationalError as exc:
                if _is_sqlite_lock_error(exc) and attempt < max_attempts - 1:
                    backoff = min(0.5, 0.03 * (1.6 ** attempt)) + (secrets.randbelow(20) / 1000.0)
                    time.sleep(backoff)
                    continue
                raise
        for suffix in ("", "-wal", "-shm"):
            p = Path(str(self._shared_db) + suffix)
            if p.exists():
                try:
                    os.chmod(p, 0o600)
                except OSError:
                    pass

    def _encrypt_payload(self, plaintext_json: str) -> str:
        if self._aesgcm is None:
            return plaintext_json
        nonce = os.urandom(12)
        ciphertext = self._aesgcm.encrypt(nonce, plaintext_json.encode("utf-8"), None)
        return VAULT_ENC_PREFIX + base64.b64encode(nonce + ciphertext).decode("ascii")

    def _decrypt_payload(self, stored: str) -> str:
        if stored.startswith(VAULT_ENC_PREFIX):
            if self._aesgcm is None:
                raise ValueError("Encrypted vault payload encountered without an active AES-256-GCM key")
            blob = base64.b64decode(stored[len(VAULT_ENC_PREFIX) :].encode("ascii"))
            if len(blob) < 28:
                raise ValueError("Corrupted encrypted vault payload")
            nonce, ciphertext = blob[:12], blob[12:]
            return self._aesgcm.decrypt(nonce, ciphertext, None).decode("utf-8")
        # Legacy unencrypted JSON row fallback
        return stored

    def _serialize_vault(self, v: SessionVault) -> str:
        with v._lock:
            return json.dumps(
                {
                    "session_id": v.session_id,
                    "scale_factor": v.scale_factor,
                    "created_at": v.created_at,
                    "last_used_at": v.last_used_at,
                    "entity_to_alias": v.entity_to_alias,
                    "alias_to_entity": v.alias_to_entity,
                    "active_families": sorted(v.active_families),
                    "numeric_anchors": [asdict(a) for a in v.numeric_anchors],
                    "numeric_profile": v.numeric_profile,
                    "factor_locked": v.factor_locked,
                    "magnitude_tier": v.magnitude_tier,
                    "symbolic_slots": v.symbolic_slots,
                    "user_pct_hints": list(v.user_pct_hints),
                    "restore_token": v.restore_token,
                    "channel": v.channel,
                    "_cust_pool": v._cust_pool,
                    "_proj_pool": v._proj_pool,
                    "_cust_idx": v._cust_idx,
                    "_proj_idx": v._proj_idx,
                    "_pii_idx": v._pii_idx,
                    "_sym_idx": v._sym_idx,
                },
                ensure_ascii=False,
            )

    def _deserialize_vault(self, raw: str, db_version: int = 0) -> SessionVault:
        d = json.loads(self._decrypt_payload(raw))
        return SessionVault(
            session_id=d["session_id"],
            scale_factor=d["scale_factor"],
            created_at=d["created_at"],
            last_used_at=d["last_used_at"],
            entity_to_alias=d["entity_to_alias"],
            alias_to_entity=d["alias_to_entity"],
            active_families=set(d["active_families"]),
            numeric_anchors=[
                NumericAnchor(**{**a, "orig_use_commas": a.get("orig_use_commas", "," in a.get("orig_text", ""))})
                for a in d["numeric_anchors"]
            ],
            numeric_profile=d.get("numeric_profile", "wide_anonymous"),
            factor_locked=bool(d.get("factor_locked", False)),
            magnitude_tier=str(d.get("magnitude_tier", "")),
            symbolic_slots=dict(d.get("symbolic_slots") or {}),
            user_pct_hints=[float(p) for p in (d.get("user_pct_hints") or [])],
            restore_token=d.get("restore_token") or secrets.token_urlsafe(16),
            channel=d.get("channel") or ("mcp" if str(d["session_id"]).startswith("mcp_") else "proxy"),
            _cust_pool=d["_cust_pool"],
            _proj_pool=d["_proj_pool"],
            _cust_idx=d["_cust_idx"],
            _proj_idx=d["_proj_idx"],
            _pii_idx=d["_pii_idx"],
            _sym_idx=int(d.get("_sym_idx", 0)),
            _db_version=db_version,
        )

    def _merge_vault_state(self, base: SessionVault, incoming: SessionVault) -> None:
        """Merge mappings/anchors from another process if scale_factor matches."""
        with base._lock, incoming._lock:
            if abs(base.scale_factor - incoming.scale_factor) > 1e-6:
                return
            for orig, alias in incoming.entity_to_alias.items():
                if orig not in base.entity_to_alias and alias not in base.alias_to_entity:
                    base.entity_to_alias[orig] = alias
                    base.alias_to_entity[alias] = orig
            base.active_families.update(incoming.active_families)
            for slot, real_val in incoming.symbolic_slots.items():
                base.symbolic_slots.setdefault(slot, real_val)
            for p in incoming.user_pct_hints:
                base.record_pct_hint(p)
            if incoming.factor_locked and not base.factor_locked:
                base.factor_locked = True
                base.numeric_profile = incoming.numeric_profile
            if incoming.magnitude_tier and not base.magnitude_tier:
                base.magnitude_tier = incoming.magnitude_tier
            for anc in incoming.numeric_anchors:
                base.record_numeric_anchor(
                    family=anc.family,
                    orig_base=anc.orig_base,
                    scaled_base=anc.scaled_base,
                    orig_decimals=anc.orig_decimals,
                    orig_text=anc.orig_text,
                    orig_display=anc.orig_display,
                    scaled_display=anc.scaled_display,
                    unit=anc.unit,
                )
            base._cust_idx = max(base._cust_idx, incoming._cust_idx)
            base._proj_idx = max(base._proj_idx, incoming._proj_idx)
            base._pii_idx = max(base._pii_idx, incoming._pii_idx)
            base._sym_idx = max(base._sym_idx, incoming._sym_idx)

    def persist(self, vault: SessionVault) -> None:
        if self._shared_db is None:
            return
        max_attempts = 6
        with self._lock:
            for attempt in range(max_attempts):
                now = time.time()
                try:
                    with closing(
                        sqlite3.connect(str(self._shared_db), timeout=10.0, isolation_level=None)
                    ) as conn:
                        conn.execute("PRAGMA busy_timeout=10000;")
                        conn.execute("BEGIN IMMEDIATE")
                        try:
                            row = conn.execute(
                                "SELECT payload_json, version FROM shared_vaults WHERE session_id = ? AND expires_at >= ?",
                                (vault.session_id, now),
                            ).fetchone()
                            next_ver = 1
                            if row is not None:
                                db_ver = int(row[1])
                                if db_ver > vault._db_version:
                                    remote = self._deserialize_vault(row[0], db_version=db_ver)
                                    self._merge_vault_state(vault, remote)
                                next_ver = max(db_ver, vault._db_version) + 1
                            else:
                                next_ver = vault._db_version + 1

                            encrypted_payload = self._encrypt_payload(self._serialize_vault(vault))
                            conn.execute(
                                "INSERT OR REPLACE INTO shared_vaults (session_id, payload_json, expires_at, version) VALUES (?, ?, ?, ?)",
                                (vault.session_id, encrypted_payload, now + self._ttl, next_ver),
                            )
                            # Lazy expiry pruning on write path only (never on read path)
                            conn.execute("DELETE FROM shared_vaults WHERE expires_at < ?", (now,))
                            conn.execute("COMMIT")
                            vault._db_version = next_ver
                            return
                        except Exception:
                            if conn.in_transaction:
                                conn.execute("ROLLBACK")
                            raise
                except sqlite3.OperationalError as exc:
                    if _is_sqlite_lock_error(exc) and attempt < max_attempts - 1:
                        backoff = min(0.4, 0.03 * (1.6 ** attempt)) + (secrets.randbelow(20) / 1000.0)
                        time.sleep(backoff)
                        continue
                    raise

    def _load_shared(self, session_id: str, min_version: int = -1) -> SessionVault | None:
        if self._shared_db is None:
            return None
        max_attempts = 6
        row = None
        for attempt in range(max_attempts):
            now = time.time()
            try:
                with closing(sqlite3.connect(str(self._shared_db), timeout=10.0)) as conn:
                    conn.execute("PRAGMA busy_timeout=10000;")
                    row = conn.execute(
                        "SELECT payload_json, version FROM shared_vaults WHERE session_id = ? AND expires_at >= ?",
                        (session_id, now),
                    ).fetchone()
                break
            except sqlite3.OperationalError as exc:
                if _is_sqlite_lock_error(exc) and attempt < max_attempts - 1:
                    backoff = min(0.4, 0.03 * (1.6 ** attempt)) + (secrets.randbelow(20) / 1000.0)
                    time.sleep(backoff)
                    continue
                raise
        if not row:
            return None
        db_ver = int(row[1])
        if min_version >= 0 and db_ver <= min_version:
            return None
        return self._deserialize_vault(row[0], db_version=db_ver)

    def _evict_expired(self) -> None:
        now = time.time()
        expired = [
            sid for sid, v in self._vaults.items() if (now - v.last_used_at) > self._ttl
        ]
        for sid in expired:
            self._vaults.pop(sid, None)
        while len(self._vaults) > self._max_sessions:
            self._vaults.popitem(last=False)

    def get_or_create(
        self,
        session_id: str,
        force_new_factor: bool = False,
        channel: str = "proxy",
    ) -> SessionVault:
        with self._lock:
            self._evict_expired()
            if not force_new_factor:
                cached = self._vaults.get(session_id)
                if cached is not None:
                    # P1-5: Read-through version check so HTTP & stdio processes never see stale vault state
                    newer = self._load_shared(session_id, min_version=cached._db_version)
                    if newer is not None:
                        self._vaults[session_id] = newer
                        cached = newer
                    # P2-1: Enforce strict channel isolation so MCP/API cannot hijack proxy session vaults!
                    if cached.channel != channel:
                        raise ValueError(
                            f"Cross-channel session_id collision blocked ({cached.channel} != {channel})"
                        )
                    cached.touch()
                    self._vaults.move_to_end(session_id)
                    return cached
                shared = self._load_shared(session_id)
                if shared is not None:
                    if shared.channel != channel:
                        raise ValueError(
                            f"Cross-channel session_id collision blocked ({shared.channel} != {channel})"
                        )
                    shared.touch()
                    self._vaults[session_id] = shared
                    return shared
            vault = SessionVault(
                session_id=session_id,
                scale_factor=generate_secure_scale_factor(),
                channel=channel,
            )
            self._vaults[session_id] = vault
            self.persist(vault)
            return vault

    def get(self, session_id: str) -> SessionVault | None:
        with self._lock:
            self._evict_expired()
            v = self._vaults.get(session_id)
            if v is not None:
                newer = self._load_shared(session_id, min_version=v._db_version)
                if newer is not None:
                    self._vaults[session_id] = newer
                    v = newer
            else:
                v = self._load_shared(session_id)
                if v is not None:
                    self._vaults[session_id] = v
            if v:
                v.touch()
            return v

    def active_count(self) -> int:
        with self._lock:
            self._evict_expired()
            return len(self._vaults)
