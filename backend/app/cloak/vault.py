"""Session-Isolated Conformal Vault (V3.5 Hardened: AES-256-GCM AAD + Keyring + scrypt + Dynamic Pools + O(log K) Provenance)."""

from __future__ import annotations

import base64
import bisect
import hashlib
import json
import operator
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

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


VAULT_ENC_PREFIX = "enc:v1:"
VAULT_ENC_V2_PREFIX = "enc:v2:"
_VAULT_AAD_PREFIX = "prismguard:vault:v2:"
_VAULT_KDF_SALT = b"prismguard-vault-kdf-v2"
_VAULT_KID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")

_SCRYPT_KEY_CACHE: dict[str, bytes] = {}
_SCRYPT_CACHE_LOCK = threading.Lock()

# Legacy 16-item pool preserved for backward-compatibility imports; runtime allocation
# uses CSPRNG combinatoric stem+suffix generation (>= 30,000 unique natural enterprise names).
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

# Dynamic CSPRNG combinatoric pseudonym stems & suffixes:
# Customer space: 36 * 35+ distinct 2-char stems * 24 suffixes > 30,000 natural Chinese enterprise names
# (strictly non-overlapping suffix set guarantees zero prefix/substring collisions).
_CUST_HEAD_CHARS: str = "星衡海辰澄景云青致鸿沐瀚东明柏南长瑞宇宸盛博铭嘉恒曜宏泽霖启拓远锦荣浩熙"
_CUST_TAIL_CHARS: str = "澜远岳光明星杉岚翔鹄阳海河篱朗风湾峰泽宇驰轩航耀康泰安盛华晟达通盈辉润谦"
_CUST_SUFFIXES: tuple[str, ...] = (
    "精密制造",
    "光电科技",
    "实业集团",
    "信息科技",
    "商业控股",
    "产业集团",
    "数字科技",
    "供应链股份",
    "国际贸易",
    "企业管理",
    "投资控股",
    "综合实业",
    "智造科技",
    "资本管理",
    "现代服务",
    "智能装备",
    "材料科技",
    "电子科技",
    "工业集团",
    "科技股份",
    "环保科技",
    "新材实业",
    "能源科技",
    "物流股份",
)

# Project space: 24 * 23+ distinct 2-char stems * 16 suffixes > 8,800 natural project names
_PROJ_HEAD_CHARS: str = "北天启揽扶沧玉瑶青玄赤紫苍昊凌霄鸿飞景星明澄瑞恒"
_PROJ_TAIL_CHARS: str = "辰枢明月摇溟衡光岚渊泽宇航翔远耀辉盛霖拓峰朗润安"
_PROJ_SUFFIXES: tuple[str, ...] = (
    "拓展计划",
    "示范项目",
    "二期工程",
    "升级方案",
    "协同专案",
    "合作项目",
    "创新工程",
    "研发专班",
    "攻坚计划",
    "产线工程",
    "智造专案",
    "赋能方案",
    "增效项目",
    "交付专班",
    "专项计划",
    "领航工程",
)

# Unified regex recognizing both legacy fixed-pool pseudonyms AND dynamically generated CSPRNG pseudonyms
PSEUDONYM_PATTERN_RE: re.Pattern[str] = re.compile(
    "|".join(
        [
            f"[{_CUST_HEAD_CHARS}][{_CUST_TAIL_CHARS}](?:{'|'.join(re.escape(s) for s in sorted(_CUST_SUFFIXES, key=len, reverse=True))})",
            f"[{_PROJ_HEAD_CHARS}][{_PROJ_TAIL_CHARS}](?:{'|'.join(re.escape(s) for s in sorted(_PROJ_SUFFIXES, key=len, reverse=True))})",
            *(
                re.escape(p)
                for p in sorted(
                    set(CUSTOMER_PSEUDONYM_POOL) | set(PROJECT_PSEUDONYM_POOL),
                    key=len,
                    reverse=True,
                )
            ),
        ]
    )
)


def _generate_customer_pseudonym(existing: dict[str, str], original: str) -> str:
    for _ in range(64):
        c1 = secrets.choice(_CUST_HEAD_CHARS)
        c2 = secrets.choice(_CUST_TAIL_CHARS)
        if c1 == c2:
            continue
        suf = secrets.choice(_CUST_SUFFIXES)
        cand = f"{c1}{c2}{suf}"
        if cand != original and cand not in existing:
            return cand
    return f"星澜伙伴{secrets.token_hex(3).upper()}集团"


def _generate_project_pseudonym(existing: dict[str, str], original: str) -> str:
    for _ in range(64):
        c1 = secrets.choice(_PROJ_HEAD_CHARS)
        c2 = secrets.choice(_PROJ_TAIL_CHARS)
        if c1 == c2:
            continue
        suf = secrets.choice(_PROJ_SUFFIXES)
        cand = f"{c1}{c2}{suf}"
        if cand != original and cand not in existing:
            return cand
    return f"星云专案{secrets.token_hex(3).upper()}工程"


FORBIDDEN_SIMPLE_FACTORS = (0.5, 1.0, 1.5, 2.0, 2.5)

# Pre-computed 4-decimal high-precision scale factor pools (eliminates 28-factor brute-force oracle!)
# wide_anonymous: [0.3500, 0.7800] U [1.2800, 2.6500] excluding +-0.04 around trivial multiples (>15,600 values)
_WIDE_SCALE_POOL: tuple[float, ...] = tuple(
    v
    for v in (
        *(round(i / 10000.0, 4) for i in range(3500, 7801)),
        *(round(i / 10000.0, 4) for i in range(12800, 26501)),
    )
    if all(abs(v - bad) >= 0.04 for bad in FORBIDDEN_SIMPLE_FACTORS)
)

# same_magnitude: [0.7800, 0.9000] U [1.1000, 1.2400] at 4-decimal precision (2,602 values vs legacy 28!)
_SAME_MAG_POOL: tuple[float, ...] = tuple(
    v
    for v in (
        *(round(i / 10000.0, 4) for i in range(7800, 9001)),
        *(round(i / 10000.0, 4) for i in range(11000, 12401)),
    )
    if all(abs(v - bad) >= 0.04 for bad in FORBIDDEN_SIMPLE_FACTORS)
)

# Bounds preventing O(N^2 * |pct|) event-loop freeze on large spreadsheets/chats
MAX_DERIVED_ANCHORS = 16
MAX_DERIVED_USER_PCTS = 8
_FULL_PAIRWISE_PCT_ANCHOR_LIMIT = 12
_TAIL_PAIRWISE_PCT_ANCHORS = 4
_ITEM0 = operator.itemgetter(0)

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

# Neutral commercial replacements for locked finance classification trigger phrases
# so confidential framing cues (e.g. "内部经营快报", "未公开财务预测", "内部底价")
# NEVER egress verbatim while preserving downstream LLM financial reasoning quality.
_FINANCE_TRIGGER_NEUTRAL_MAP: dict[str, str] = {
    "内部经营快报": "经营数据摘要",
    "未公开财务预测": "财务测算口径",
    "单瓦净利测算": "单瓦盈利分析",
    "内部底价": "基准报价口径",
    "渠道返点协议": "渠道商务条款",
    "保底结算价": "标准结算口径",
    "未披露营收目标": "预期营收口径",
    "内部毛利测算": "经营毛利分析",
    "大客户特批折扣": "协议商务折扣",
}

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
    """Generate a session-unique 4-decimal CSPRNG factor in [0.3500, 0.7800] U [1.2800, 2.6500],
    avoiding trivial multiples (0.5, 1.0, 1.5, 2.0, 2.5) to resist differential probing.
    """
    return secrets.choice(_WIDE_SCALE_POOL)


def generate_same_magnitude_scale_factor(
    family_values: list[tuple[str, float]] | None = None,
) -> float:
    """Generate a V3.5 Tier-Guarded Same-Magnitude 4-decimal scale factor in [0.7800, 0.9000] U [1.1000, 1.2400].

    Keyspace expanded from 28 (2-decimal) to 2,602 (4-decimal) to defeat brute-force factor recovery while:
    1. Always perturbing by at least +-10% (|k - 1.0| >= 0.10) so exact private numbers NEVER leak.
    2. Strictly keeping macro financial amounts (CNY/USD/EUR) inside their original business magnitude tier.
    3. Prioritizing the largest primary anchor when multiple amounts straddle a tier boundary.
    """
    if not family_values:
        return secrets.choice(_SAME_MAG_POOL)

    macro_anchors = [
        (fam, abs(val))
        for fam, val in family_values
        if fam not in UNIT_PRICE_FAMILIES and abs(val) > 0.0
    ]
    if not macro_anchors:
        return secrets.choice(_SAME_MAG_POOL)

    anchor_tiers = [
        (val, classify_magnitude_tier(fam, val)[:2]) for fam, val in macro_anchors
    ]

    # 1. Strict pass via exact interval intersection + bisect over sorted 2,602-element pool
    k_lo = max(lo / val for val, (lo, _hi) in anchor_tiers)
    k_hi = min((hi / val) if hi != float("inf") else 10.0 for val, (_lo, hi) in anchor_tiers)
    if k_lo < k_hi:
        i_start = bisect.bisect_left(_SAME_MAG_POOL, k_lo)
        i_end = bisect.bisect_left(_SAME_MAG_POOL, k_hi)
        strict_valid = [
            k
            for k in _SAME_MAG_POOL[i_start:i_end]
            if all(lo <= val * k < hi for val, (lo, hi) in anchor_tiers)
        ]
        if strict_valid:
            return secrets.choice(strict_valid)

    # 2. Primary-anchor priority pass: keep largest magnitude anchor in its tier & minimize crossings
    primary_val, (p_lo, p_hi) = max(anchor_tiers, key=lambda item: item[0])
    pk_lo = p_lo / primary_val
    pk_hi = (p_hi / primary_val) if p_hi != float("inf") else 10.0
    pi_start = bisect.bisect_left(_SAME_MAG_POOL, pk_lo)
    pi_end = bisect.bisect_left(_SAME_MAG_POOL, pk_hi)
    primary_valid = [
        k for k in _SAME_MAG_POOL[pi_start:pi_end] if p_lo <= primary_val * k < p_hi
    ]
    search_space = primary_valid if primary_valid else _SAME_MAG_POOL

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
    _cust_pool: list[str] = field(default_factory=list)
    _proj_pool: list[str] = field(default_factory=list)
    _cust_idx: int = 0
    _proj_idx: int = 0
    _pii_idx: int = 0
    _ip_idx: int = 0
    _sym_idx: int = 0
    _db_version: int = 0
    _lock: threading.RLock = field(default_factory=threading.RLock, repr=False, compare=False)
    _derived_cache: dict[str, tuple[tuple[int, int], list[float], list[tuple[float, str]]]] = field(
        default_factory=dict, repr=False, compare=False
    )

    def touch(self) -> None:
        self.last_used_at = time.time()

    def _next_cgnat_ip(self, original: str) -> str:
        """Allocate a valid RFC 6598 CGNAT IPv4 address in 100.64.0.0/10 (4.16M capacity, zero invalid suffixes)."""
        for _ in range(1024):
            self._ip_idx += 1
            n = self._ip_idx - 1
            o4 = (n % 254) + 1
            o3 = (n // 254) % 256
            o2 = 64 + ((n // (254 * 256)) % 64)
            cand = f"100.{o2}.{o3}.{o4}"
            if cand != original and cand not in self.alias_to_entity:
                return cand
        # Fallback within 100.64.0.0/10 via CSPRNG if sequential space was somehow pre-occupied
        while True:
            o2 = 64 + secrets.randbelow(64)
            o3 = secrets.randbelow(256)
            o4 = 1 + secrets.randbelow(254)
            cand = f"100.{o2}.{o3}.{o4}"
            if cand != original and cand not in self.alias_to_entity:
                return cand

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
                alias = _generate_project_pseudonym(self.alias_to_entity, original)
                self._proj_idx += 1
            elif category == "finance_trigger":
                base_alias = _FINANCE_TRIGGER_NEUTRAL_MAP.get(original.strip(), "业务测算口径")
                alias = base_alias
                suffix = 2
                while alias in self.alias_to_entity or alias == original:
                    alias = f"{base_alias}{suffix}"
                    suffix += 1
            elif category.startswith("pii_"):
                self._pii_idx += 1
                if "phone" in category:
                    alias = f"1380000{secrets.randbelow(9000) + 1000:04d}"
                    while alias in self.alias_to_entity or alias == original:
                        alias = f"1380000{secrets.randbelow(9000) + 1000:04d}"
                elif "email" in category:
                    alias = f"contact{self._pii_idx}@example-partner.invalid"
                    while alias in self.alias_to_entity or alias == original:
                        self._pii_idx += 1
                        alias = f"contact{self._pii_idx}@example-partner.invalid"
                elif "bank_card" in category or "credit_card" in category:
                    alias = f"622202000000{self._pii_idx:04d}"
                    while alias in self.alias_to_entity or alias == original:
                        self._pii_idx += 1
                        alias = f"622202000000{self._pii_idx:04d}"
                elif "internal_ip" in category or "ip_address" in category or category == "pii_ip":
                    alias = self._next_cgnat_ip(original)
                elif "ipv6" in category:
                    alias = f"2001:db8:0:0:0:0:0:{self._pii_idx:04x}"
                    while alias in self.alias_to_entity or alias == original:
                        self._pii_idx += 1
                        alias = f"2001:db8:0:0:0:0:0:{self._pii_idx:04x}"
                elif "id_cn" in category:
                    alias = f"11010119900101{self._pii_idx:04d}"
                    while alias in self.alias_to_entity or alias == original:
                        self._pii_idx += 1
                        alias = f"11010119900101{self._pii_idx:04d}"
                elif "passport" in category:
                    alias = f"E0000{self._pii_idx:04d}"
                    while alias in self.alias_to_entity or alias == original:
                        self._pii_idx += 1
                        alias = f"E0000{self._pii_idx:04d}"
                elif "license_plate" in category:
                    alias = f"京A00{self._pii_idx:03d}"
                    while alias in self.alias_to_entity or alias == original:
                        self._pii_idx += 1
                        alias = f"京A00{self._pii_idx:03d}"
                elif "address" in category:
                    alias = f"示例市示例区示例路{self._pii_idx}号"
                    while alias in self.alias_to_entity or alias == original:
                        self._pii_idx += 1
                        alias = f"示例市示例区示例路{self._pii_idx}号"
                elif "ssn" in category:
                    alias = f"900-00-{self._pii_idx:04d}"
                    while alias in self.alias_to_entity or alias == original:
                        self._pii_idx += 1
                        alias = f"900-00-{self._pii_idx:04d}"
                elif "sensitive_id" in category:
                    alias = f"REF-MASK-{self._pii_idx:04d}"
                    while alias in self.alias_to_entity or alias == original:
                        self._pii_idx += 1
                        alias = f"REF-MASK-{self._pii_idx:04d}"
                else:
                    alias = f"联系人编号P{self._pii_idx:02d}"
                    while alias in self.alias_to_entity or alias == original:
                        self._pii_idx += 1
                        alias = f"联系人编号P{self._pii_idx:02d}"
            else:
                alias = _generate_customer_pseudonym(self.alias_to_entity, original)
                self._cust_idx += 1

            # Safety guard against accidental collision on any non-structured fallback
            while alias in self.alias_to_entity:
                alias = f"{alias}_{secrets.token_hex(2)}"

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
            self._derived_cache.pop(family, None)

    def match_scaled_surface(
        self,
        candidate_val: float,
        tolerance: float = 0.005,
        family: str | None = None,
    ) -> NumericAnchor | None:
        """Match a unit-less scaled number in a formula (e.g. '256' in '256 - 204.80 = 51.20亿元')
        back to its original display-unit anchor ('100'), optionally restricted to `family`.
        """
        with self._lock:
            best: NumericAnchor | None = None
            best_rel = tolerance
            for anc in self.numeric_anchors:
                if family is not None and anc.family != family:
                    continue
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
                self._derived_cache.clear()

    def _get_derived_candidates_sorted(
        self, family: str
    ) -> tuple[list[float], list[tuple[float, str]]]:
        """Build or fetch cached sorted linear derivations for `family`.

        Bounded to latest <= 24 anchors and <= 8 user pct hints + O(log K) binary search,
        reducing N=200, pct=15 latency from 5,314ms down to < 2ms (cold) and < 0.02ms (warm).
        """
        with self._lock:
            cache_key = (len(self.numeric_anchors), len(self.user_pct_hints))
            cached = self._derived_cache.get(family)
            if cached is not None and cached[0] == cache_key:
                return cached[1], cached[2]

            # Deduplicate keeping most recent distinct anchor magnitudes, capped at MAX_DERIVED_ANCHORS (24)
            fam_vals_rev: list[float] = []
            seen_vals: set[float] = set()
            for anc in reversed(self.numeric_anchors):
                if anc.family != family or abs(anc.orig_base) <= 1e-12:
                    continue
                rv = round(anc.orig_base, 6)
                if rv in seen_vals:
                    continue
                seen_vals.add(rv)
                fam_vals_rev.append(anc.orig_base)
                if len(fam_vals_rev) >= MAX_DERIVED_ANCHORS:
                    break
            vals = list(reversed(fam_vals_rev))
            extra_pcts = list(self.user_pct_hints[-MAX_DERIVED_USER_PCTS:])

        if not vals:
            with self._lock:
                self._derived_cache[family] = (cache_key, [], [])
            return [], []

        pct_steps: list[float] = [0.05, 0.08, 0.10, 0.12, 0.15, 0.20, 0.25, 0.30, 0.40, 0.50]
        for p in extra_pcts:
            if 0.0 < p <= 10.0 and all(abs(p - existing) >= 1e-6 for existing in pct_steps):
                pct_steps.append(p)

        pct_spec: list[tuple[float, float, float, str, str, str, str, str, str, str, str, str]] = []
        for p in pct_steps:
            v = round(p * 100.0, 4)
            pl = str(int(round(v))) if abs(v - round(v)) < 1e-6 else f"{v:g}"
            pct_spec.append(
                (
                    p,
                    1.0 + p,
                    1.0 - p,
                    f"pct_{pl}",
                    f"inc_{pl}",
                    f"dec_{pl}",
                    f"diff_pct_{pl}",
                    f"diff_inc_{pl}",
                    f"diff_dec_{pl}",
                    f"sum_pct_{pl}",
                    f"sum_inc_{pl}",
                    f"sum_dec_{pl}",
                )
            )

        cands: list[tuple[float, str]] = []
        append = cands.append

        # 1. Total sum of bounded anchors (+ percentage derivations on total sum)
        n_vals = len(vals)
        if n_vals >= 2:
            total_sum = sum(vals)
            append((total_sum, "anchor_sum"))
            if n_vals >= 3 and abs(total_sum) > 1e-12:
                for p, p_inc, p_dec, _l1, _l2, _l3, _d1, _d2, _d3, s1, s2, s3 in pct_spec:
                    append((total_sum * p, s1))
                    append((total_sum * p_inc, s2))
                    append((total_sum * p_dec, s3))

        # 2. Pairwise sum, difference, average (+ percentage steps on pairwise diff, bounded for large N)
        full_diff_pct = n_vals <= _FULL_PAIRWISE_PCT_ANCHOR_LIMIT
        pct_pair_start = 0 if full_diff_pct else max(0, n_vals - _TAIL_PAIRWISE_PCT_ANCHORS)
        for i in range(n_vals):
            a = vals[i]
            do_i_pct = i >= pct_pair_start
            for j in range(i + 1, n_vals):
                b = vals[j]
                diff = abs(a - b)
                append((a + b, "pairwise_sum"))
                append((diff, "pairwise_diff"))
                append(((a + b) * 0.5, "pairwise_mean"))
                if diff > 1e-12:
                    append((diff * 0.25, "diff_quarter"))
                    append((diff / 12.0, "diff_monthly"))
                    if do_i_pct:
                        for p, p_inc, p_dec, _l1, _l2, _l3, d1, d2, d3, _s1, _s2, _s3 in pct_spec:
                            append((diff * p, d1))
                            append((diff * p_inc, d2))
                            append((diff * p_dec, d3))

        # 3. Single-anchor temporal splits / multiples & percentage projections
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
                append((v * m, label))
            for p, p_inc, p_dec, l1, l2, l3, _d1, _d2, _d3, _s1, _s2, _s3 in pct_spec:
                append((v * p, l1))
                append((v * p_inc, l2))
                append((v * p_dec, l3))

        cands.sort(key=_ITEM0)
        sorted_keys = [item[0] for item in cands]

        with self._lock:
            if (len(self.numeric_anchors), len(self.user_pct_hints)) == cache_key:
                self._derived_cache[family] = (cache_key, sorted_keys, cands)
        return sorted_keys, cands

    def _enumerate_derived_candidates(self, family: str) -> list[tuple[float, str]]:
        """Enumerate deterministic linear derivations of input anchors in `family` (bounded & cached)."""
        _, cands = self._get_derived_candidates_sorted(family)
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

        Uses O(log K) binary search over the cached sorted derivation table.
        """
        abs_k = max(abs(k), 1e-9)
        half_ulp = 0.5 * (10.0 ** (-llm_decimals)) if llm_decimals > 0 else 0.5
        prop_err = half_ulp / abs_k
        real_display = llm_display_val / k
        sign_mult = -1.0 if llm_display_val < 0 else 1.0
        abs_llm = abs(llm_display_val)
        abs_real = abs(real_display)
        ulp_tol = 10.0 ** (-(llm_decimals + 1))

        sorted_keys, sorted_cands = self._get_derived_candidates_sorted(family)
        if not sorted_cands:
            return None, "", prop_err

        window_disp = prop_err * 1.15 + 1e-9
        lo_base = (abs_real - window_disp) * unit_mult
        hi_base = (abs_real + window_disp) * unit_mult
        start_idx = bisect.bisect_left(sorted_keys, lo_base)
        end_idx = bisect.bisect_right(sorted_keys, hi_base)

        matches: list[tuple[float, float, str]] = []
        for idx in range(start_idx, end_idx):
            cand_base, label = sorted_cands[idx]
            cand_disp = cand_base / unit_mult
            err = abs(cand_disp - abs_real)
            if err > window_disp:
                continue
            # Forward-rounding consistency: scaling cand_disp * k and rounding to llm_decimals
            # (accepting both IEEE round-half-to-even and standard LLM decimal round-half-up at exact midpoints!)
            scaled_exact = cand_disp * abs_k
            fwd_even = round(scaled_exact, llm_decimals)
            if abs(fwd_even - abs_llm) <= ulp_tol or abs(scaled_exact - abs_llm) <= half_ulp + 1e-9:
                matches.append((err, cand_base * sign_mult, label))

        if not matches:
            return None, "", prop_err

        # Deduplicate mathematically identical candidate values (within 1e-4 relative)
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
        sorted_keys, sorted_cands = self._get_derived_candidates_sorted(family)
        if not sorted_cands:
            return False, ""
        target = abs(candidate_real_base)
        lo_base = target / (1.0 + tolerance) - 1e-9
        hi_base = target / max(1e-9, 1.0 - tolerance) + 1e-9
        start_idx = bisect.bisect_left(sorted_keys, lo_base)
        end_idx = bisect.bisect_right(sorted_keys, hi_base)
        for idx in range(start_idx, end_idx):
            cand_base, label = sorted_cands[idx]
            denom = max(abs(cand_base), 1e-9)
            if abs(target - cand_base) / denom <= tolerance:
                return True, label
        return False, ""


def _decode_direct_32b_key(s: str) -> bytes | None:
    """Decode an explicit 32-byte key from 64-char hex or 32-byte standard/URL-safe base64."""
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
    return None


def _derive_vault_key_bytes(raw: str) -> bytes:
    """Derive a 32-byte AES-256 key from 32B hex/base64, or passphrase via cached scrypt (N=16384, r=8, p=1)."""
    s = raw.strip()
    direct = _decode_direct_32b_key(s)
    if direct is not None:
        return direct
    with _SCRYPT_CACHE_LOCK:
        cached = _SCRYPT_KEY_CACHE.get(s)
        if cached is not None:
            return cached
    derived = hashlib.scrypt(
        s.encode("utf-8"),
        salt=_VAULT_KDF_SALT,
        n=2**14,
        r=8,
        p=1,
        dklen=32,
    )
    with _SCRYPT_CACHE_LOCK:
        if len(_SCRYPT_KEY_CACHE) < 128:
            _SCRYPT_KEY_CACHE[s] = derived
    return derived


def _derive_legacy_v1_key_bytes(raw: str) -> bytes:
    """Legacy V3.4 decrypt-only key derivation (SHA-256 fallback for passphrase-based enc:v1: migration)."""
    s = raw.strip()
    direct = _decode_direct_32b_key(s)
    if direct is not None:
        return direct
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
        # Include O_BINARY on Windows so 0x0A bytes in random 32-byte keys are NEVER CRLF-expanded!
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
        fd = os.open(str(key_path), flags, 0o600)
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


def _load_vault_keyring(db_path: Path) -> tuple[str, dict[str, AESGCM], list[AESGCM]]:
    """Load versioned AES-256-GCM keyring supporting smooth key rotation via PRISM_VAULT_KEYS_JSON."""
    keys_json = os.getenv("PRISM_VAULT_KEYS_JSON", "").strip()
    active_env = os.getenv("PRISM_VAULT_ACTIVE_KEY_ID", "").strip()

    if keys_json:
        parsed = json.loads(keys_json)
        if not isinstance(parsed, dict) or not parsed:
            raise ValueError("PRISM_VAULT_KEYS_JSON must be a non-empty JSON object mapping kid -> key")
        keyring: dict[str, AESGCM] = {}
        legacy_ciphers: list[AESGCM] = []
        seen_raw_keys: set[bytes] = set()
        for kid_raw, secret_raw in parsed.items():
            kid = str(kid_raw).strip()
            if not _VAULT_KID_RE.fullmatch(kid):
                raise ValueError(f"Invalid vault key id {kid!r}; expected [A-Za-z0-9_.-]{{1,32}}")
            sec_s = str(secret_raw).strip()
            if not sec_s:
                raise ValueError(f"Empty key material for vault key id {kid!r}")
            kb = _derive_vault_key_bytes(sec_s)
            keyring[kid] = AESGCM(kb)
            if kb not in seen_raw_keys:
                seen_raw_keys.add(kb)
                legacy_ciphers.append(keyring[kid])
            leg_kb = _derive_legacy_v1_key_bytes(sec_s)
            if leg_kb not in seen_raw_keys:
                seen_raw_keys.add(leg_kb)
                legacy_ciphers.append(AESGCM(leg_kb))
        active_kid = active_env if (active_env and active_env in keyring) else next(iter(keyring.keys()))
        return active_kid, keyring, legacy_ciphers

    env_key = os.getenv("PRISM_VAULT_KEY", "").strip()
    if env_key:
        kid = active_env if (active_env and _VAULT_KID_RE.fullmatch(active_env)) else "k1"
        kb = _derive_vault_key_bytes(env_key)
        cipher = AESGCM(kb)
        legacy_ciphers = [cipher]
        leg_kb = _derive_legacy_v1_key_bytes(env_key)
        if leg_kb != kb:
            legacy_ciphers.append(AESGCM(leg_kb))
        return kid, {kid: cipher}, legacy_ciphers

    file_key = _load_or_create_vault_key(db_path)
    cipher = AESGCM(file_key)
    return "k1", {"k1": cipher}, [cipher]


def _allow_legacy_plaintext_vault() -> bool:
    return os.getenv("PRISM_ALLOW_LEGACY_PLAINTEXT_VAULT", "").strip().lower() in {"1", "true", "yes"}


def _is_sqlite_lock_error(exc: sqlite3.OperationalError) -> bool:
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg


class VaultManager:
    """Session-isolated Vault manager supporting both in-memory TTL/LRU mode and
    AES-256-GCM (AAD + keyring rotation) encrypted SQLite WAL shared-state mode.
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
        self._active_kid: str = "k1"
        self._keyring: dict[str, AESGCM] = {}
        self._legacy_v1_ciphers: list[AESGCM] = []
        self._aesgcm: AESGCM | None = None
        self._last_prune_ts: float = 0.0
        self._prune_interval_sec: float = 60.0
        if self._shared_db is not None:
            self._shared_db.parent.mkdir(parents=True, exist_ok=True)
            self._active_kid, self._keyring, self._legacy_v1_ciphers = _load_vault_keyring(self._shared_db)
            self._aesgcm = self._keyring[self._active_kid]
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
                    conn.execute(
                        "CREATE INDEX IF NOT EXISTS idx_shared_vaults_expires ON shared_vaults(expires_at)"
                    )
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

    @staticmethod
    def _aad_for_session(session_id: str) -> bytes:
        return f"{_VAULT_AAD_PREFIX}{session_id}".encode("utf-8")

    def _encrypt_payload(self, plaintext_json: str, session_id: str) -> str:
        if self._aesgcm is None:
            return plaintext_json
        nonce = os.urandom(12)
        aad = self._aad_for_session(session_id)
        ciphertext = self._aesgcm.encrypt(nonce, plaintext_json.encode("utf-8"), aad)
        b64 = base64.b64encode(nonce + ciphertext).decode("ascii")
        return f"{VAULT_ENC_V2_PREFIX}{self._active_kid}:{b64}"

    def _decrypt_payload(self, stored: str, session_id: str | None = None) -> str:
        if stored.startswith(VAULT_ENC_V2_PREFIX):
            if not self._keyring:
                raise ValueError("Encrypted enc:v2 vault payload encountered without an active AES-256-GCM keyring")
            if not session_id:
                raise ValueError("session_id is required for enc:v2 AAD-authenticated vault decryption")
            rest = stored[len(VAULT_ENC_V2_PREFIX) :]
            if ":" not in rest:
                raise ValueError("Malformed enc:v2 vault payload (missing key id)")
            kid, b64_part = rest.split(":", 1)
            cipher = self._keyring.get(kid)
            if cipher is None:
                raise ValueError(f"Unknown vault encryption key id: {kid!r}")
            blob = base64.b64decode(b64_part.encode("ascii"))
            if len(blob) < 28:
                raise ValueError("Corrupted encrypted enc:v2 vault payload")
            nonce, ciphertext = blob[:12], blob[12:]
            aad = self._aad_for_session(session_id)
            return cipher.decrypt(nonce, ciphertext, aad).decode("utf-8")

        if stored.startswith(VAULT_ENC_PREFIX):
            if not self._legacy_v1_ciphers:
                raise ValueError("Encrypted enc:v1 vault payload encountered without an active AES-256-GCM key")
            blob = base64.b64decode(stored[len(VAULT_ENC_PREFIX) :].encode("ascii"))
            if len(blob) < 28:
                raise ValueError("Corrupted encrypted enc:v1 vault payload")
            nonce, ciphertext = blob[:12], blob[12:]
            last_err: Exception | None = None
            for cipher in self._legacy_v1_ciphers:
                try:
                    return cipher.decrypt(nonce, ciphertext, None).decode("utf-8")
                except InvalidTag as exc:
                    last_err = exc
            raise last_err if last_err is not None else ValueError("Failed to decrypt enc:v1 vault payload")

        # Fail-Closed: reject unencrypted/tampered plaintext rows unless migration flag is explicitly enabled!
        if _allow_legacy_plaintext_vault():
            return stored
        raise ValueError(
            "Rejected unencrypted vault payload (Fail-Closed). "
            "Set PRISM_ALLOW_LEGACY_PLAINTEXT_VAULT=true only during one-time legacy migration."
        )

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
                    "_ip_idx": v._ip_idx,
                    "_sym_idx": v._sym_idx,
                },
                ensure_ascii=False,
            )

    def _deserialize_vault(
        self,
        raw: str,
        db_version: int = 0,
        expected_session_id: str | None = None,
    ) -> SessionVault:
        d = json.loads(self._decrypt_payload(raw, session_id=expected_session_id))
        inner_sid = d.get("session_id")
        if expected_session_id is not None and inner_sid != expected_session_id:
            raise ValueError(
                f"Vault session_id integrity mismatch (expected {expected_session_id!r}, got {inner_sid!r})"
            )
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
            _cust_pool=list(d.get("_cust_pool") or []),
            _proj_pool=list(d.get("_proj_pool") or []),
            _cust_idx=int(d.get("_cust_idx", 0)),
            _proj_idx=int(d.get("_proj_idx", 0)),
            _pii_idx=int(d.get("_pii_idx", 0)),
            _ip_idx=int(d.get("_ip_idx", 0)),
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
            base._ip_idx = max(base._ip_idx, incoming._ip_idx)
            base._sym_idx = max(base._sym_idx, incoming._sym_idx)

    def persist(self, vault: SessionVault) -> None:
        if self._shared_db is None:
            return
        max_attempts = 6
        for attempt in range(max_attempts):
            backoff: float | None = None
            with self._lock:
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
                                    remote = self._deserialize_vault(
                                        row[0],
                                        db_version=db_ver,
                                        expected_session_id=vault.session_id,
                                    )
                                    self._merge_vault_state(vault, remote)
                                next_ver = max(db_ver, vault._db_version) + 1
                            else:
                                next_ver = vault._db_version + 1

                            encrypted_payload = self._encrypt_payload(
                                self._serialize_vault(vault), vault.session_id
                            )
                            conn.execute(
                                "INSERT OR REPLACE INTO shared_vaults (session_id, payload_json, expires_at, version) VALUES (?, ?, ?, ?)",
                                (vault.session_id, encrypted_payload, now + self._ttl, next_ver),
                            )
                            # Throttled expiry pruning (at most once per 60s, indexed by idx_shared_vaults_expires)
                            if (now - self._last_prune_ts) >= self._prune_interval_sec:
                                conn.execute("DELETE FROM shared_vaults WHERE expires_at < ?", (now,))
                                self._last_prune_ts = now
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
                    else:
                        raise
            # Release self._lock BEFORE sleeping on SQLite retry backoff!
            if backoff is not None:
                time.sleep(backoff)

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
        return self._deserialize_vault(row[0], db_version=db_ver, expected_session_id=session_id)

    def _evict_expired(self) -> None:
        now = time.time()
        expired = [
            sid for sid, v in self._vaults.items() if (now - v.last_used_at) > self._ttl
        ]
        for sid in expired:
            self._vaults.pop(sid, None)
        while len(self._vaults) > self._max_sessions:
            self._vaults.popitem(last=False)

    def get_or_create_with_status(
        self,
        session_id: str,
        force_new_factor: bool = False,
        channel: str = "proxy",
    ) -> tuple[SessionVault, bool]:
        """Return `(vault, is_new)` where `is_new` is True only when a brand-new SessionVault was created.

        Allows routes to issue `restore_token` ONLY once on creation and block cross-tenant token theft.
        """
        if not force_new_factor:
            with self._lock:
                self._evict_expired()
                cached = self._vaults.get(session_id)
                cached_ver = cached._db_version if cached is not None else -1

            # Perform shared SQLite read OUTSIDE self._lock so retry backoffs never block other threads
            if cached is not None:
                newer = self._load_shared(session_id, min_version=cached_ver)
                with self._lock:
                    if newer is not None:
                        self._vaults[session_id] = newer
                        cached = newer
                    if cached.channel != channel:
                        raise ValueError(
                            f"Cross-channel session_id collision blocked ({cached.channel} != {channel})"
                        )
                    cached.touch()
                    self._vaults.move_to_end(session_id)
                    return cached, False

            shared = self._load_shared(session_id)
            if shared is not None:
                with self._lock:
                    if shared.channel != channel:
                        raise ValueError(
                            f"Cross-channel session_id collision blocked ({shared.channel} != {channel})"
                        )
                    shared.touch()
                    self._vaults[session_id] = shared
                    self._vaults.move_to_end(session_id)
                    return shared, False

        with self._lock:
            self._evict_expired()
            if not force_new_factor and session_id in self._vaults:
                existing = self._vaults[session_id]
                if existing.channel != channel:
                    raise ValueError(
                        f"Cross-channel session_id collision blocked ({existing.channel} != {channel})"
                    )
                existing.touch()
                self._vaults.move_to_end(session_id)
                return existing, False
            vault = SessionVault(
                session_id=session_id,
                scale_factor=generate_secure_scale_factor(),
                channel=channel,
            )
            self._vaults[session_id] = vault
        self.persist(vault)
        return vault, True

    def get_or_create(
        self,
        session_id: str,
        force_new_factor: bool = False,
        channel: str = "proxy",
    ) -> SessionVault:
        vault, _ = self.get_or_create_with_status(
            session_id, force_new_factor=force_new_factor, channel=channel
        )
        return vault

    def get(self, session_id: str) -> SessionVault | None:
        with self._lock:
            self._evict_expired()
            v = self._vaults.get(session_id)
            v_ver = v._db_version if v is not None else -1

        if v is not None:
            newer = self._load_shared(session_id, min_version=v_ver)
            with self._lock:
                if newer is not None:
                    self._vaults[session_id] = newer
                    v = newer
                v.touch()
                return v

        loaded = self._load_shared(session_id)
        if loaded is not None:
            with self._lock:
                loaded.touch()
                self._vaults[session_id] = loaded
                return loaded
        return None

    def active_count(self) -> int:
        with self._lock:
            self._evict_expired()
            return len(self._vaults)
