"""In-memory per-session conformal state, FPE & alias bijection, and O(log K) signed arithmetic provenance."""

from __future__ import annotations

import bisect
import operator
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from app.cloak.fpe import derive_session_fpe_key, fpe_encrypt_token, is_fpe_eligible
from app.cloak.vault.scales import (
    _FINANCE_TRIGGER_NEUTRAL_MAP,
    _generate_customer_pseudonym,
    _generate_project_pseudonym,
)


# Bounds preventing O(N^2 * |pct|) event-loop freeze & unbounded memory growth on large spreadsheets/chats
MAX_NUMERIC_ANCHORS = 512
MAX_DERIVED_ANCHORS = 16
MAX_DERIVED_USER_PCTS = 8
_FULL_PAIRWISE_PCT_ANCHOR_LIMIT = 12
_TAIL_PAIRWISE_PCT_ANCHORS = 4
_ITEM0 = operator.itemgetter(0)


@dataclass
class NumericAnchor:
    family: str  # e.g., "CNY", "CNY_PER_W", "USD", "USD_PER_W", "EUR", "HKD"
    orig_base: float
    scaled_base: float
    orig_decimals: int
    orig_text: str
    orig_display: float = 0.0
    scaled_display: float = 0.0
    unit: str = ""
    orig_use_commas: bool = False
    from_external_cue: bool = False


@dataclass
class SessionVault:
    session_id: str
    scale_factor: float
    created_at: float = field(default_factory=time.time)
    last_used_at: float = field(default_factory=time.time)
    entity_to_alias: dict[str, str] = field(default_factory=dict)
    alias_to_entity: dict[str, str] = field(default_factory=dict)
    fpe_aliases: set[str] = field(default_factory=set)
    fpe_token_categories: dict[str, str] = field(default_factory=dict)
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
    _dirty: bool = field(default=False, repr=False, compare=False)
    _fpe_master_key: bytes | None = field(default=None, repr=False, compare=False)
    _budget_accountant: Any = field(default=None, repr=False, compare=False)
    _privacy_budget_active: bool = field(default=False, repr=False, compare=False)
    _lock: threading.RLock = field(default_factory=threading.RLock, repr=False, compare=False)
    _derived_cache: dict[str, tuple[tuple[int, int, int], list[float], list[tuple[float, str]]]] = field(
        default_factory=dict, repr=False, compare=False
    )
    _anchor_epoch: int = field(default=0, repr=False, compare=False)

    def touch(self) -> None:
        self.last_used_at = time.time()

    def configure_runtime(
        self,
        *,
        fpe_master_key: bytes,
        budget_accountant: Any,
        privacy_budget_active: bool,
    ) -> None:
        """Bind runtime FPE key and RootGuard privacy budget accountant cleanly via public method."""
        self._fpe_master_key = fpe_master_key
        self._budget_accountant = budget_accountant
        self._privacy_budget_active = privacy_budget_active

    def _resolve_fpe_session_key(self) -> bytes:
        master = self._fpe_master_key
        if not master:
            try:
                from app.config import settings

                master = settings.session_hmac_secret
            except Exception:
                master = b"prismguard-ephemeral-fpe-master-key"
        return derive_session_fpe_key(master, self.session_id)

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
                    suffix = existing_slot[len(prefix) + 3 : -2]
                    if suffix.isdigit():
                        return existing_slot
            self._sym_idx += 1
            slot = f"[[{prefix}_{self._sym_idx}]]"
            while slot in self.symbolic_slots:
                self._sym_idx += 1
                slot = f"[[{prefix}_{self._sym_idx}]]"
            self.symbolic_slots[slot] = real_text
            self._dirty = True
            return slot

    def register_symbolic_slot(self, base_name: str, real_text: str) -> str:
        """Register a named locally pre-computed symbolic slot (e.g. [[FIN_DIFF]], [[FIN_INC10]])."""
        with self._lock:
            self.touch()
            cand = f"[[{base_name}]]"
            if cand not in self.symbolic_slots or self.symbolic_slots[cand] == real_text:
                self.symbolic_slots[cand] = real_text
                self._dirty = True
                return cand
            idx = 2
            while True:
                cand_n = f"[[{base_name}_{idx}]]"
                if cand_n not in self.symbolic_slots or self.symbolic_slots[cand_n] == real_text:
                    self.symbolic_slots[cand_n] = real_text
                    self._dirty = True
                    return cand_n
                idx += 1

    def get_or_create_fpe_alias(self, original: str, category: str) -> tuple[str, bool]:
        """Cloak format-dependent identifiers with Prϵϵmpt 6-round Feistel FPE when eligible.

        Returns `(alias, used_fpe)`. Strictly bijective and deterministically invertible locally.
        """
        with self._lock:
            self.touch()
            if original in self.entity_to_alias:
                existing = self.entity_to_alias[original]
                return existing, (existing in self.fpe_aliases)

            if not is_fpe_eligible(original, category):
                return self.get_or_create_alias(original, category), False

            skey = self._resolve_fpe_session_key()
            cand = fpe_encrypt_token(original, category, skey)
            attempt = 1
            while (cand == original or cand in self.alias_to_entity) and attempt <= 16:
                cand = fpe_encrypt_token(original, category, skey, tweak_extra=f":{attempt}".encode("ascii"))
                attempt += 1

            if cand == original or cand in self.alias_to_entity:
                return self.get_or_create_alias(original, category), False

            self.entity_to_alias[original] = cand
            self.alias_to_entity[cand] = original
            self.fpe_aliases.add(cand)
            self.fpe_token_categories[cand] = category
            self._dirty = True
            return cand, True

    def register_derived_short_alias(self, short_original: str, preferred_short_alias: str, category: str) -> str:
        """Register a consistent shortened alias (e.g. '华光光伏' -> '东澜光电') linked to a full company alias."""
        with self._lock:
            self.touch()
            if short_original in self.entity_to_alias:
                return self.entity_to_alias[short_original]
            if (
                preferred_short_alias
                and preferred_short_alias != short_original
                and preferred_short_alias not in self.alias_to_entity
                and preferred_short_alias not in self.entity_to_alias
            ):
                self.entity_to_alias[short_original] = preferred_short_alias
                self.alias_to_entity[preferred_short_alias] = short_original
                self._dirty = True
                return preferred_short_alias
            return self.get_or_create_alias(short_original, category)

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

            while alias in self.alias_to_entity:
                alias = f"{alias}_{secrets.token_hex(2)}"

            self.entity_to_alias[original] = alias
            self.alias_to_entity[alias] = original
            self._dirty = True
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
        from_external_cue: bool = False,
    ) -> None:
        with self._lock:
            self.touch()
            self.active_families.add(family)
            for idx, existing in enumerate(self.numeric_anchors):
                if (
                    existing.family == family
                    and existing.orig_text == orig_text
                    and abs(existing.orig_base - orig_base) < 1e-9
                    and existing.unit == unit
                ):
                    if from_external_cue and not existing.from_external_cue:
                        existing.from_external_cue = True
                        self._dirty = True
                    # Refresh LRU recency
                    if idx != len(self.numeric_anchors) - 1:
                        self.numeric_anchors.append(self.numeric_anchors.pop(idx))
                    return
            if len(self.numeric_anchors) >= MAX_NUMERIC_ANCHORS:
                del self.numeric_anchors[0]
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
                    from_external_cue=from_external_cue,
                )
            )
            self._anchor_epoch += 1
            self._derived_cache.pop(family, None)
            self._dirty = True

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
            if best is not None:
                return best
            # Signed-magnitude fallback (e.g. negative anchor -3.2 echoed positively after '亏损')
            abs_cand = abs(candidate_val)
            best_rel = tolerance
            for anc in self.numeric_anchors:
                if family is not None and anc.family != family:
                    continue
                if anc.scaled_display == 0.0:
                    continue
                denom = max(abs(anc.scaled_display), 1e-9)
                rel = abs(abs_cand - abs(anc.scaled_display)) / denom
                if rel < best_rel:
                    best_rel = rel
                    best = anc
            return best

    def snap_to_anchor(
        self,
        family: str,
        candidate_real_base: float,
        tolerance: float = 0.005,
        *,
        allow_abs_fallback: bool = True,
    ) -> NumericAnchor | None:
        """If inverse-scaled value is within 0.5% of an original input anchor, snap to exact value.

        Tries exact signed match first, then falls back to magnitude match (handles '亏损5.22亿元' <-> '-3.2亿元').
        """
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
            if best is not None or not allow_abs_fallback:
                return best
            abs_cand = abs(candidate_real_base)
            best_rel = tolerance
            for anc in self.numeric_anchors:
                if anc.family != family:
                    continue
                denom = max(abs(anc.orig_base), 1e-9)
                rel = abs(abs_cand - abs(anc.orig_base)) / denom
                if rel < best_rel:
                    best_rel = rel
                    best = anc
            return best

    def record_pct_hint(self, pct_fraction: float) -> None:
        """Record a user-mentioned percentage fraction (e.g. 0.07 for 7%, 0.135 for 13.5%)."""
        mag = abs(float(pct_fraction))
        if not (0.0 < mag <= 10.0):
            return
        with self._lock:
            self.touch()
            if any(abs(existing - mag) < 1e-6 for existing in self.user_pct_hints):
                return
            if len(self.user_pct_hints) < 32:
                self.user_pct_hints.append(round(mag, 6))
                self._derived_cache.clear()
                self._dirty = True

    def _get_derived_candidates_sorted(
        self, family: str
    ) -> tuple[list[float], list[tuple[float, str]]]:
        """Build or fetch cached sorted linear derivations for `family` (signed + abs-safe).

        Bounded to latest <= 16 anchors and <= 8 user pct hints + O(log K) binary search,
        keeping N=200, pct=15 latency < 2ms (cold) and < 0.02ms (warm).
        """
        with self._lock:
            cache_key = (len(self.numeric_anchors), len(self.user_pct_hints), self._anchor_epoch)
            cached = self._derived_cache.get(family)
            if cached is not None and cached[0] == cache_key:
                return cached[1], cached[2]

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
                signed_diff = a - b
                append((a + b, "pairwise_sum"))
                append((diff, "pairwise_diff"))
                if signed_diff < -1e-12:
                    append((signed_diff, "pairwise_diff"))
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
            if (len(self.numeric_anchors), len(self.user_pct_hints), self._anchor_epoch) == cache_key:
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

        Queries BOTH signed and abs-magnitude keys in O(log K) binary search so negative anchors
        (e.g. '-3.2亿元' -> '-0.8亿元' or '亏损0.8亿元') snap accurately.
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
        # Query BOTH positive (+abs_real) and negative (-abs_real) windows in sorted_keys!
        query_ranges = [
            ((abs_real - window_disp) * unit_mult, (abs_real + window_disp) * unit_mult),
            ((-abs_real - window_disp) * unit_mult, (-abs_real + window_disp) * unit_mult),
        ]

        matches: list[tuple[float, float, str]] = []
        seen_idx: set[int] = set()
        for lo_base, hi_base in query_ranges:
            start_idx = bisect.bisect_left(sorted_keys, lo_base)
            end_idx = bisect.bisect_right(sorted_keys, hi_base)
            for idx in range(start_idx, end_idx):
                if idx in seen_idx:
                    continue
                seen_idx.add(idx)
                cand_base, label = sorted_cands[idx]
                cand_abs_disp = abs(cand_base) / unit_mult
                err = abs(cand_abs_disp - abs_real)
                if err > window_disp:
                    continue
                scaled_exact = cand_abs_disp * abs_k
                fwd_even = round(scaled_exact, llm_decimals)
                if abs(fwd_even - abs_llm) <= ulp_tol or abs(scaled_exact - abs_llm) <= half_ulp + 1e-9:
                    matches.append((err, abs(cand_base) * sign_mult, label))

        if not matches:
            return None, "", prop_err

        matches.sort(key=lambda x: x[0])
        distinct: list[tuple[float, float, str]] = [matches[0]]
        for item in matches[1:]:
            if all(abs(item[1] - d[1]) / max(abs(d[1]), 1e-9) > 1e-4 for d in distinct):
                distinct.append(item)

        if len(distinct) == 1:
            return distinct[0][1], distinct[0][2], prop_err

        # Disambiguate ties using explicitly user-mentioned percentages (`user_pct_hints`),
        # so e.g. user-requested `diff * 10%` beats an unmentioned speculative `cost * 15%`.
        with self._lock:
            hint_pcts = list(self.user_pct_hints[-MAX_DERIVED_USER_PCTS:])
        if hint_pcts:
            hint_suffixes: set[str] = set()
            for hp in hint_pcts:
                hv = round(hp * 100.0, 4)
                pl = str(int(round(hv))) if abs(hv - round(hv)) < 1e-6 else f"{hv:g}"
                hint_suffixes.add(f"_{pl}")
            user_matched = [
                item
                for item in distinct
                if any(item[2].endswith(suf) for suf in hint_suffixes)
            ]
            if len(user_matched) == 1:
                return user_matched[0][1], user_matched[0][2], prop_err
        return None, "", prop_err

    def verify_arithmetic_provenance(
        self, family: str, candidate_real_base: float, tolerance: float = 0.015
    ) -> tuple[bool, str]:
        """Check whether an inverse-scaled number (signed OR unsigned) is traceable to anchors in `family`."""
        sorted_keys, sorted_cands = self._get_derived_candidates_sorted(family)
        if not sorted_cands:
            return False, ""
        target = abs(candidate_real_base)
        lo_pos = target / (1.0 + tolerance) - 1e-9
        hi_pos = target / max(1e-9, 1.0 - tolerance) + 1e-9
        # Query both positive and negative keys in sorted_keys so negative anchors verify cleanly!
        for lo_base, hi_base in ((lo_pos, hi_pos), (-hi_pos, -lo_pos)):
            start_idx = bisect.bisect_left(sorted_keys, lo_base)
            end_idx = bisect.bisect_right(sorted_keys, hi_base)
            for idx in range(start_idx, end_idx):
                cand_base, label = sorted_cands[idx]
                cand_abs = abs(cand_base)
                denom = max(cand_abs, 1e-9)
                if abs(target - cand_abs) / denom <= tolerance:
                    return True, label
        return False, ""
