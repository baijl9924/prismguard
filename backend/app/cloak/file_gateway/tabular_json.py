"""Iterative JSON tree traversal/cloaking and CSV column-wise & row-wise P&L layout detection."""

from __future__ import annotations

from typing import Any

from app.cloak.file_gateway.common import (
    HEADER_SCAN_MAX_ROWS,
    MAX_JSON_DEPTH,
    MAX_VAULT_SHEET_ANCHORS,
    _PURE_NUMBER_RE,
    _fast_l1_oss_scan,
    _has_explicit_unit,
    _infer_banner_unit,
    _infer_header_unit,
    _infer_json_key_unit,
    _is_immune_header,
)
from app.cloak.scaler import UNIT_SPECS, ConformalScaler, lookup_unit_spec
from app.cloak.vault import SessionVault
from app.config import NumericCloakProfile, RuntimePolicy
from app.engine.decision import PolicyDecisionEngine
from app.engine.l1_scanner import L1ScanOutput
from app.schemas import CloakMappingItem


def _check_json_nesting_depth(raw_text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    """O(N) iterative nesting depth guard executed BEFORE json.loads() to prevent Python RecursionError."""
    depth = 0
    in_str = False
    esc = False
    for ch in raw_text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "{" or ch == "[":
                depth += 1
                if depth > max_depth:
                    raise ValueError(f"JSON 嵌套深度超过安全上限 ({max_depth} 层)，已拒绝解析")
            elif ch == "}" or ch == "]":
                depth = max(0, depth - 1)


def _extract_json_segments(
    obj: Any,
    out: list[str],
    family_values: list[tuple[str, float]],
    *,
    max_depth: int = MAX_JSON_DEPTH,
) -> None:
    """Iterative-stack extraction of JSON strings, sensitive keys, and financial-keyed numeric fields."""
    stack: list[tuple[Any, int]] = [(obj, 0)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"JSON 嵌套深度超过安全上限 ({max_depth} 层)，已拒绝解析")
        if isinstance(cur, str):
            if cur.strip():
                out.append(cur)
        elif isinstance(cur, list):
            for item in reversed(cur):
                stack.append((item, depth + 1))
        elif isinstance(cur, dict):
            children_to_push: list[tuple[Any, int]] = []
            for k, v in cur.items():
                k_str = str(k)
                k_stripped = k_str.strip()
                fin_unit = _infer_json_key_unit(k_stripped)
                has_non_ascii = any(ord(ch) > 127 for ch in k_stripped)

                if k_stripped and (has_non_ascii or len(k_stripped) >= 6):
                    out.append(k_stripped)

                if isinstance(v, (int, float)) and not isinstance(v, bool):
                    if fin_unit is not None and v != 0:
                        out.append(f"内部财务字段 {k_stripped}: {v}{fin_unit}")
                        fam, mult = lookup_unit_spec(fin_unit) or UNIT_SPECS.get(fin_unit, ("CNY", 1.0))
                        family_values.append((fam, abs(float(v)) * mult))
                    elif has_non_ascii:
                        out.append(f"{k_stripped}: {v}")
                        if isinstance(v, float) and v != 0:
                            family_values.append(("CNY", abs(float(v)) * 1e8))
                else:
                    children_to_push.append((v, depth + 1))
            for child in reversed(children_to_push):
                stack.append(child)


def _cloak_json_tree(
    obj: Any,
    vault: SessionVault,
    scaler: ConformalScaler,
    decision_engine: PolicyDecisionEngine,
    policy: RuntimePolicy,
    eff_profile: NumericCloakProfile,
    tier_label: str,
    mappings_out: list[CloakMappingItem],
    scan_cache: dict[str, L1ScanOutput],
    *,
    max_depth: int = MAX_JSON_DEPTH,
) -> Any:
    """Iterative-stack JSON cloaker for strings, sensitive dict keys, and financial/entity-keyed numbers."""
    cell_prof: NumericCloakProfile = "same_magnitude" if eff_profile == "tier_symbolic" else eff_profile

    def _cloak_scalar_str(s: str) -> str:
        if not s.strip():
            return s
        s_l1 = _fast_l1_oss_scan(s, decision_engine, policy, scan_cache)
        cr = scaler.cloak_text(
            s,
            s_l1,
            vault,
            numeric_profile=cell_prof,
            append_delegation_brief=False,
            policy=policy,
            cross_session_budget_limit=0,
        )
        mappings_out.extend(cr.mappings)
        return cr.cloaked_text

    def _scale_json_num(k_str: str, new_k: str, v: int | float, use_unit: str) -> Any:
        kf = vault.scale_factor
        orig_f = float(v)
        scaled_f = orig_f * kf
        orig_s = str(v)
        orig_dec = len(orig_s.split(".")[1]) if "." in orig_s else 0
        out_dec = min(4, max(2 if isinstance(v, float) else 1, orig_dec))
        new_v: Any = round(scaled_f, out_dec)
        fam, mult = lookup_unit_spec(use_unit) or UNIT_SPECS.get(use_unit, ("CNY", 1.0))
        vault.active_families.add(fam)
        if len(vault.numeric_anchors) < MAX_VAULT_SHEET_ANCHORS:
            vault.record_numeric_anchor(
                family=fam,
                orig_base=orig_f * mult,
                scaled_base=scaled_f * mult,
                orig_decimals=orig_dec,
                orig_text=f"{orig_s}{use_unit}",
                orig_display=orig_f,
                scaled_display=scaled_f,
                unit=use_unit,
            )
        mappings_out.append(
            CloakMappingItem(
                kind="numeric",
                original=f"{k_str}={v}",
                cloaked=f"{new_k}={new_v}",
                unit=use_unit,
                factor=round(kf, 4),
                category="json_numeric_field",
                tier_label=tier_label,
            )
        )
        return new_v

    root_holder: list[Any] = [None]
    stack: list[tuple[Any, int, Any]] = [(obj, 0, lambda val: root_holder.__setitem__(0, val))]

    while stack:
        cur, depth, assign = stack.pop()
        if depth > max_depth:
            raise ValueError(f"JSON 嵌套深度超过安全上限 ({max_depth} 层)，已拒绝解析")

        if isinstance(cur, str):
            assign(_cloak_scalar_str(cur))
        elif isinstance(cur, list):
            new_list: list[Any] = [None] * len(cur)
            assign(new_list)
            for idx in range(len(cur) - 1, -1, -1):
                stack.append((cur[idx], depth + 1, lambda val, lst=new_list, i=idx: lst.__setitem__(i, val)))
        elif isinstance(cur, dict):
            new_dict: dict[str, Any] = {}
            assign(new_dict)
            pending_children: list[tuple[Any, int, Any]] = []
            for k, v in cur.items():
                k_str = str(k)
                fin_unit = _infer_json_key_unit(k_str)
                new_k = k_str
                key_was_entity = False

                if k_str.strip():
                    k_l1 = _fast_l1_oss_scan(k_str, decision_engine, policy, scan_cache)
                    if k_l1.entity_hits or k_l1.pii_hits or k_l1.finance_num_hits:
                        key_was_entity = bool(k_l1.entity_hits)
                        cr_k = scaler.cloak_text(
                            k_str,
                            k_l1,
                            vault,
                            numeric_profile=cell_prof,
                            append_delegation_brief=False,
                            policy=policy,
                            cross_session_budget_limit=0,
                        )
                        new_k = cr_k.cloaked_text
                        mappings_out.extend(cr_k.mappings)

                cand_k = new_k
                dup_i = 2
                while cand_k in new_dict:
                    cand_k = f"{new_k}_{dup_i}"
                    dup_i += 1

                if isinstance(v, (int, float)) and not isinstance(v, bool):
                    should_scale = False
                    use_unit = fin_unit
                    if fin_unit is not None and v != 0:
                        should_scale = True
                    elif key_was_entity and v != 0 and (
                        isinstance(v, float) or (abs(v) >= 10 and not (1990 <= v <= 2099))
                    ):
                        should_scale = True
                        use_unit = "亿元" if abs(v) < 1000 else "万元"

                    if should_scale and use_unit is not None:
                        new_dict[cand_k] = _scale_json_num(k_str, new_k, v, use_unit)
                    else:
                        new_dict[cand_k] = v
                else:
                    new_dict[cand_k] = None
                    pending_children.append(
                        (v, depth + 1, lambda val, d=new_dict, key=cand_k: d.__setitem__(key, val))
                    )
            for frame in reversed(pending_children):
                stack.append(frame)
        else:
            assign(cur)

    return root_holder[0]


def _detect_csv_header_row(csv_rows: list[list[str]]) -> tuple[int, dict[int, str]]:
    """Detect the true CSV header row across Rows 0..29 (handles multi-line title banners above headers)."""
    best_score: tuple[int, int, int, int] | None = None
    best_idx = 0
    best_units: dict[int, str] = {}

    for ri, row in enumerate(csv_rows[:HEADER_SCAN_MAX_ROWS]):
        non_empty = [(ci, c) for ci, c in enumerate(row) if c.strip()]
        if not non_empty:
            continue
        cand_units: dict[int, str] = {}
        explicit_cnt = 0
        for ci, cell in non_empty:
            if _PURE_NUMBER_RE.match(cell):
                continue
            u = _infer_header_unit(cell)
            if u:
                cand_units[ci] = u
                if _has_explicit_unit(cell):
                    explicit_cnt += 1
        if not cand_units:
            continue
        score = (len(cand_units), 1 if len(non_empty) >= 2 else 0, explicit_cnt, -ri)
        if best_score is None or score > best_score:
            best_score = score
            best_idx = ri
            best_units = cand_units

    return best_idx, best_units


def _detect_csv_layout(
    csv_rows: list[list[str]],
) -> tuple[int, dict[int, str], dict[int, str], int, set[int]]:
    """Detect both column-wise AND row-wise P&L CSV layouts + immune columns (`%`/`率`/IDs).

    Returns `(header_row, col_units, row_units, label_col_idx, immune_cols)`.
    """
    hdr_row, col_units = _detect_csv_header_row(csv_rows)
    immune_cols: set[int] = set()
    if csv_rows and 0 <= hdr_row < len(csv_rows):
        for ci, cell in enumerate(csv_rows[hdr_row]):
            if _is_immune_header(cell):
                immune_cols.add(ci)

    # If >= 2 financial columns exist, standard column-wise CSV
    if len(col_units) >= 2:
        return hdr_row, col_units, {}, -1, immune_cols

    # Check banner unit across first 5 rows (e.g. `指标(亿元)` or `单位：万元`)
    banner_unit: str | None = None
    for ri, row in enumerate(csv_rows[:5]):
        for ci, cell in enumerate(row):
            if banner_unit is None:
                bu = _infer_banner_unit(cell)
                if bu:
                    banner_unit = bu
            if ri <= 1 and _is_immune_header(cell):
                immune_cols.add(ci)

    # Row-wise P&L detection: Column 0 (or 1) contains metric labels (`营业收入`, `净利润`, `成本`, `现金流`, ...)
    best_label_ci = -1
    best_row_units: dict[int, str] = {}
    for cand_ci in (0, 1):
        row_u: dict[int, str] = {}
        for ri, row in enumerate(csv_rows):
            if cand_ci >= len(row):
                continue
            label = row[cand_ci].strip()
            if not label or _PURE_NUMBER_RE.match(label) or _is_immune_header(label):
                continue
            has_num_right = any(_PURE_NUMBER_RE.match(c) for c in row[cand_ci + 1 :])
            if not has_num_right:
                continue
            inferred = _infer_header_unit(label)
            if inferred is not None:
                row_u[ri] = inferred if _has_explicit_unit(label) else (banner_unit or inferred)
        if len(row_u) > len(best_row_units):
            best_row_units = row_u
            best_label_ci = cand_ci

    return hdr_row, col_units, best_row_units, best_label_ci, immune_cols
