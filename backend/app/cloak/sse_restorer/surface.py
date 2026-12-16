"""Precision URL, Markdown code-segment, and JSON fenced-block restoration helpers for StreamRestorer."""

from __future__ import annotations

import math
import re

from typing import Any

from app.cloak.scaler import lookup_unit_spec
from app.cloak.sse_restorer.patterns import (
    RANGE_HYPHEN_BEFORE_RE,
    RESTORE_NUM_RE,
    _decimals_for_snapped_unit,
    _format_clean,
    _format_restored,
    _is_ip_literal,
    _sub_guarded,
    restore_json_bare_number,
    total_restoration_error_bound,
)
from app.cloak.vault import SessionVault
from app.schemas import RestoreTrace


_JSON_KV_NUM_RE = re.compile(
    r'"(?P<key>[^"\\\n]{1,80})"\s*:\s*(?P<num>-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)(?=\s*[,}\]\n]|$)'
)


class _SurfaceRestorationMixin:
    vault: SessionVault
    _alias_re: re.Pattern[str] | None
    _alias_lookup: dict[str, str]
    _seen_full_aliases: set[str]
    _sym_re: re.Pattern[str] | None
    _record_derived_surface: Any
    _restore_formula_unitless: Any
    def _restore_url(self, url: str) -> tuple[str, list[RestoreTrace]]:
        """Precision URL restorer:
        - Exempts protocol, normal domain names, ports, and raw numeric URL segments (e.g. /163元).
        - Restores exact fake IP hosts (e.g. http://100.64.0.1:8080/...) back to real internal IPs.
        - Restores aliases, FPE tokens, fake IPs, and PAPILLON symbolic slots inside URL path & query parameters.
        """
        traces: list[RestoreTrace] = []
        if not url:
            return "", traces

        scheme_sep = url.find("://")
        if scheme_sep == -1:
            return url, traces

        auth_start = scheme_sep + 3
        split_idx = len(url)
        for ch in ("/", "?", "#"):
            pos = url.find(ch, auth_start)
            if pos != -1 and pos < split_idx:
                split_idx = pos

        scheme = url[:auth_start]
        authority = url[auth_start:split_idx]
        rest = url[split_idx:]

        restored_authority = authority
        if authority and self.vault.alias_to_entity:
            userinfo = ""
            hostport = authority
            if "@" in authority:
                userinfo, hostport = authority.rsplit("@", 1)
                userinfo += "@"
            host = hostport
            port_part = ""
            if hostport.startswith("["):
                rb = hostport.find("]")
                if rb != -1:
                    host = hostport[1:rb]
                    port_part = hostport[rb + 1 :]
            elif ":" in hostport:
                host, p = hostport.rsplit(":", 1)
                port_part = f":{p}"
            if _is_ip_literal(host) and host in self.vault.alias_to_entity:
                real_ip = self.vault.alias_to_entity[host]
                traces.append(
                    RestoreTrace(
                        kind="entity",
                        cloaked_text=host,
                        restored_text=real_ip,
                        factor=None,
                        formula=f"URL主机假IP回填 {host} → {real_ip}",
                    )
                )
                wrapped = f"[{real_ip}]" if ":" in real_ip else real_ip
                restored_authority = f"{userinfo}{wrapped}{port_part}"

        restored_rest = rest
        protected: list[tuple[int, int]] = []
        if rest and self._alias_re is not None:
            def _rep_url_alias(match: re.Match[str]) -> tuple[str, bool]:
                alias = match.group(0)
                real = self._alias_lookup[alias]
                is_fpe = alias in self.vault.fpe_aliases
                traces.append(
                    RestoreTrace(
                        kind="fpe" if is_fpe else "entity",
                        cloaked_text=alias,
                        restored_text=real,
                        factor=None,
                        formula=(
                            f"URL路径FPE逆解密 {alias} → {real}"
                            if is_fpe
                            else f"URL路径/参数假名回填 {alias} → {real}"
                        ),
                    )
                )
                return real, True

            restored_rest, protected = _sub_guarded(restored_rest, self._alias_re, _rep_url_alias, protected)

        if restored_rest and self._sym_re is not None:
            def _rep_url_sym(match: re.Match[str]) -> tuple[str, bool]:
                slot = match.group(0)
                real_val = self.vault.symbolic_slots[slot]
                traces.append(
                    RestoreTrace(
                        kind="symbolic_slot",
                        cloaked_text=slot,
                        restored_text=real_val,
                        factor=None,
                        formula=f"URL路径/参数符号槽位回填 {slot} → {real_val}",
                    )
                )
                return real_val, True

            restored_rest, protected = _sub_guarded(restored_rest, self._sym_re, _rep_url_sym, protected)

        return f"{scheme}{restored_authority}{restored_rest}", traces

    def _restore_code_segment(
        self,
        segment: str,
        *,
        allow_numeric: bool = True,
        allow_formula: bool = False,
        allow_json_bare: bool = False,
    ) -> tuple[str, list[RestoreTrace]]:
        """Restore entity pseudonyms, FPE tokens, PAPILLON symbolic slots, unit-bearing financial figures,
        and (inside ```json blocks) financial-keyed unquoted JSON numeric values."""
        traces: list[RestoreTrace] = []
        if not segment:
            return "", traces

        result = segment
        protected: list[tuple[int, int]] = []

        # 1. Exact entity pseudonyms & FPE tokens (always restored inside code; spans protected from Pass 2/3)
        if self._alias_re is not None:
            def _rep_alias(match: re.Match[str]) -> tuple[str, bool]:
                alias = match.group(0)
                real = self._alias_lookup[alias]
                if len(alias) >= 4:
                    self._seen_full_aliases.add(alias[:2])
                is_fpe = alias in self.vault.fpe_aliases
                traces.append(
                    RestoreTrace(
                        kind="fpe" if is_fpe else "entity",
                        cloaked_text=alias,
                        restored_text=real,
                        factor=None,
                        formula=(
                            f"Prϵϵmpt FPE 逆解密(代码内回填) {alias} → {real}"
                            if is_fpe
                            else f"会话双射假名(代码内回填) {alias} → {real}"
                        ),
                    )
                )
                return real, True

            result, protected = _sub_guarded(result, self._alias_re, _rep_alias, protected)

        # 2. Exact anchor or derived-provenance unit-bearing scaled numbers
        if allow_numeric and self.vault.active_families:
            k = self.vault.scale_factor
            src_code = result

            def _rep_code_num(match: re.Match[str]) -> tuple[str, bool]:
                sign = match.group("sign") or ""
                range_hyphen_prefix = ""
                if sign == "-" and RANGE_HYPHEN_BEFORE_RE.search(src_code[max(0, match.start() - 12) : match.start()]):
                    range_hyphen_prefix = "-"
                    sign = ""

                raw_num = match.group("num")
                sep = match.group("sep") or ""
                unit = match.group("unit")
                spec = lookup_unit_spec(unit)
                if not spec:
                    return match.group(0), False
                family, mult = spec
                if family not in self.vault.active_families:
                    return match.group(0), False

                use_commas = "," in raw_num
                clean_num = raw_num.replace(",", "")
                decimals = len(clean_num.split(".")[1]) if "." in clean_num else 0
                llm_val = float(f"{sign}{clean_num}")
                real_val = llm_val / k
                real_base = real_val * mult

                # Exact input anchor snap (fixed _decimals_for_snapped_unit -> 5000万 -> 0.5亿元!)
                anchor = self.vault.snap_to_anchor(family, real_base, tolerance=0.005)
                if anchor is not None:
                    snapped_in_unit = math.copysign(abs(anchor.orig_base) / mult, llm_val) if llm_val != 0 else 0.0
                    out_dec = _decimals_for_snapped_unit(snapped_in_unit, anchor, unit, decimals)
                    out_commas = use_commas or (anchor.orig_use_commas and abs(snapped_in_unit) >= 1000.0)
                    formatted_num = _format_clean(snapped_in_unit, out_dec, out_commas)
                    restored = f"{range_hyphen_prefix}{formatted_num}{sep}{unit}"
                    self._record_derived_surface(llm_val, snapped_in_unit, out_dec, family)
                    traces.append(
                        RestoreTrace(
                            kind="exact_anchor",
                            cloaked_text=match.group(0),
                            restored_text=restored,
                            factor=k,
                            formula=f"代码内云端值 {match.group(0)} ÷ {k:.4g} → 锚点吸附 {restored}",
                        )
                    )
                    return restored, True

                # Exact derived arithmetic provenance snap
                snapped_base, snap_label, prop_err = self.vault.snap_derived_provenance(
                    family, llm_val, k, decimals, mult
                )
                if snapped_base is not None:
                    final_val = snapped_base / mult
                    out_dec = (
                        decimals
                        if decimals > 0
                        else (2 if abs(final_val) < 100 and abs(final_val - round(final_val)) >= 1e-4 else 0)
                    )
                    formatted_num = _format_clean(final_val, out_dec, use_commas)
                    restored = f"{range_hyphen_prefix}{formatted_num}{sep}{unit}"
                    self._record_derived_surface(llm_val, round(final_val, out_dec), out_dec, family)
                    eb = total_restoration_error_bound(k, decimals, out_dec)
                    traces.append(
                        RestoreTrace(
                            kind="derived_numeric",
                            cloaked_text=match.group(0),
                            restored_text=restored,
                            factor=k,
                            formula=(
                                f"代码内派生值 {match.group(0)} ÷ {k:.4g} → 精度传播吸附[{snap_label}, "
                                f"舍入半宽±{prop_err:.4f}, 总界±{eb:.4f}] → {restored}"
                            ),
                            error_bound=eb,
                        )
                    )
                    return restored, True

                prov_ok, prov_label = self.vault.verify_arithmetic_provenance(family, real_base)
                if prov_ok:
                    out_dec = decimals if decimals > 0 else (2 if abs(real_val) < 100 else 1)
                    if abs(real_val - round(real_val)) < 1e-4 and decimals == 0:
                        out_dec = 0
                    formatted_num = _format_restored(real_val, out_dec, use_commas)
                    restored = f"{range_hyphen_prefix}{formatted_num}{sep}{unit}"
                    self._record_derived_surface(llm_val, round(real_val, out_dec), out_dec, family)
                    eb = total_restoration_error_bound(k, decimals, out_dec)
                    traces.append(
                        RestoreTrace(
                            kind="derived_numeric",
                            cloaked_text=match.group(0),
                            restored_text=restored,
                            factor=k,
                            formula=f"代码内派生值 {match.group(0)} ÷ {k:.4g} → {restored} [算术溯源:{prov_label}, ±{eb:.4f}]",
                            error_bound=eb,
                        )
                    )
                    return restored, True

                return match.group(0), False

            result, protected = _sub_guarded(result, RESTORE_NUM_RE, _rep_code_num, protected)

            # 2.4 Inside ```json fenced blocks: restore unquoted financial JSON numeric values
            if allow_json_bare and ":" in result:
                def _rep_json_kv(match: re.Match[str]) -> tuple[str, bool]:
                    key = match.group("key")
                    num_s = match.group("num")
                    restored_num, changed = restore_json_bare_number(num_s, key, self.vault, traces)
                    if not changed:
                        return match.group(0), False
                    full = match.group(0)
                    num_rel_start = match.start("num") - match.start()
                    return full[:num_rel_start] + restored_num, True

                result, protected = _sub_guarded(result, _JSON_KV_NUM_RE, _rep_json_kv, protected)

            # 2.5 Inline code formula consistency: run guarded Pass 3 for non-assignment inline formulas
            if allow_formula:
                result, protected = self._restore_formula_unitless(result, traces, protected)

        # 3. PAPILLON symbolic slots (always restored inside code, skipping protected alias spans)
        if self._sym_re is not None:
            def _rep_sym(match: re.Match[str]) -> tuple[str, bool]:
                slot = match.group(0)
                real_val = self.vault.symbolic_slots[slot]
                traces.append(
                    RestoreTrace(
                        kind="symbolic_slot",
                        cloaked_text=slot,
                        restored_text=real_val,
                        factor=None,
                        formula=f"PAPILLON 本地预计算回填(代码内) {slot} → {real_val}",
                    )
                )
                return real_val, True

            result, protected = _sub_guarded(result, self._sym_re, _rep_sym, protected)

        return result, traces
