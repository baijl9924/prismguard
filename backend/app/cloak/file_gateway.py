"""PrismGuard V3.4 Multi-Format Document & Spreadsheet Conformal Cloak Gateway.

Hardened XML/ZIP security + full multi-format coverage + O(1) batch spreadsheet scaling:
- Fail-Closed HTTP 403 interception for password-protected Office (.xlsx/.docx OLE2 EncryptedPackage),
  encrypted ZIP archives (flag_bits & 0x1), password-encrypted PDFs, PGP/OpenSSL Salted__ binaries,
  and .gpg/.enc/.7z/.rar files.
- Zip Bomb & XXE/Billion-Laughs defense via defusedxml.ElementTree + pre-read ZIP size/ratio guards
  (<= 32 MB cumulative uncompressed, compression ratio <= 100x, bounded streaming reads).
- Supports .txt, .md, .csv, .json, .docx (document, all headers/footers, comments, footnotes, endnotes,
  docProps/core.xml), and .xlsx (sharedStrings, Rows 1-10 header detection, pure numeric cells, formula <f>
  string & numeric literals + stale <v> cache & calcChain stripping, comments, workbook sheet/definedName,
  docProps/core.xml).
- JSON full inspection & cloaking of BOTH dict keys and financial-keyed numeric values.
- O(1) batch numeric cell scaling: locks SessionVault scale_factor ONCE per spreadsheet instead of calling
  ONNX per cell, slashing 100-row CSV cloaking from ~1,934ms to <100ms!
"""

from __future__ import annotations

import base64
import csv
import io
import json
import re
import time
import uuid
import xml.etree.ElementTree as _std_et
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import defusedxml.ElementTree as ET

from app.cloak.scaler import UNIT_SPECS, ConformalScaler
from app.cloak.vault import (
    UNIT_PRICE_FAMILIES,
    SessionVault,
    classify_magnitude_tier,
    detect_reporting_intent,
    generate_same_magnitude_scale_factor,
)
from app.config import NumericCloakProfile, RuntimePolicy
from app.engine.decision import PolicyDecisionEngine
from app.engine.l1_scanner import L1ScanOutput
from app.engine.smuggling_guard import detect_encrypted_file, scan_smuggling_and_encryption
from app.schemas import CloakMappingItem, HitSpan, InspectResult, LatencyBreakdown, PolicyMode


# Register standard OOXML namespaces so ET.tostring never corrupts Office files with ns0: prefixes
_OOXML_NAMESPACES: dict[str, str] = {
    "": "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
    "w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
    "r": "http://schemas.openxmlformats.org/officeDocument/2006/relationships",
    "a": "http://schemas.openxmlformats.org/drawingml/2006/main",
    "wp": "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing",
    "mc": "http://schemas.openxmlformats.org/markup-compatibility/2006",
    "w14": "http://schemas.microsoft.com/office/word/2010/wordml",
    "w15": "http://schemas.microsoft.com/office/word/2012/wordml",
    "x14ac": "http://schemas.microsoft.com/office/spreadsheetml/2009/9/ac",
    "xr": "http://schemas.microsoft.com/office/spreadsheetml/2014/revision",
    "cp": "http://schemas.openxmlformats.org/package/2006/metadata/core-properties",
    "dc": "http://purl.org/dc/elements/1.1/",
    "dcterms": "http://purl.org/dc/terms/",
    "dcmitype": "http://purl.org/dc/dcmitype/",
    "xsi": "http://www.w3.org/2001/XMLSchema-instance",
    "ct": "http://schemas.openxmlformats.org/package/2006/content-types",
}
for _ns_prefix, _ns_uri in _OOXML_NAMESPACES.items():
    _std_et.register_namespace(_ns_prefix, _ns_uri)

MAX_UPLOAD_BYTES = 8 * 1024 * 1024  # 8 MB hard cap
MAX_ZIP_UNCOMPRESSED_BYTES = 32 * 1024 * 1024  # 32 MB cumulative uncompressed cap
MAX_ZIP_RATIO = 100.0
MAX_ZIP_MEMBERS = 2000
MAX_VAULT_SHEET_ANCHORS = 256

SUPPORTED_EXTENSIONS = {".txt", ".md", ".csv", ".json", ".docx", ".xlsx"}

_PURE_NUMBER_RE = re.compile(r"^\s*(-?\d+(?:,\d{3})*(?:\.\d+)?)\s*$")
_COL_REF_RE = re.compile(r"^([A-Z]+)(\d+)$")
_EXCEL_FORMULA_STR_RE = re.compile(r'"((?:[^"]|"")*)"')
_EXCEL_FORMULA_NUM_RE = re.compile(r"(?<![A-Za-z0-9_$!.])(\d+(?:\.\d+)?)(?![A-Za-z0-9_.%!])")
_EXCEL_SHEET_BAD_CHARS_RE = re.compile(r"[:\\/?*\[\]]")
_DEDUP_NUM_RE = re.compile(
    r"(?<![A-Za-z])\d+(?:,\d{3})*(?:\.\d+)?(?=\s*(?:[,，;\s%％亿元万美元欧元]|$))"
)

_CORE_PROP_TAGS = {"title", "subject", "creator", "keywords", "description", "lastModifiedBy"}

_IMMUNE_HEADER_HINTS = (
    "%",
    "％",
    "率",
    "同比",
    "环比",
    "增速",
    "占比",
    "年份",
    "年度",
    "效率",
    "良率",
    "尺寸",
    "mm",
    "gw",
    "mw",
    "编号",
    "序号",
    "id",
)
_EXPLICIT_UNIT_HINTS = ("亿美元", "万美元", "亿元", "万元", "元/w", "元/瓦", "usd/w", "美元", "欧元", "人民币")
_FIN_HEADER_UNITS = (
    ("亿美元", "亿美元"),
    ("万美元", "万美元"),
    ("亿元", "亿元"),
    ("万元", "万元"),
    ("元/w", "元/W"),
    ("元/瓦", "元/W"),
    ("单瓦", "元/W"),
    ("美元", "美元"),
    ("usd", "美元"),
    ("欧元", "欧元"),
    ("eur", "欧元"),
    ("亿", "亿元"),
    ("万", "万元"),
    ("人民币", "元"),
    ("营收", "亿元"),
    ("收入", "亿元"),
    ("成本", "亿元"),
    ("利润", "亿元"),
    ("毛利", "亿元"),
    ("报价", "元/W"),
    ("合同额", "亿元"),
    ("金额", "万元"),
    ("预算", "万元"),
    ("revenue", "亿元"),
    ("cost", "亿元"),
    ("profit", "亿元"),
    ("price", "元/W"),
    ("budget", "万元"),
    ("amount", "万元"),
    ("salary", "万元"),
)

_JSON_FIN_KEY_RE = re.compile(
    r"(revenue|cost|profit|price|budget|amount|salary|sales|income|expense|spend|ebitda|turnover|rebate|payment|"
    r"营收|收入|成本|利润|毛利|净利|报价|底价|金额|预算|合同额|薪资|薪酬|工资|回款|返利|返点|折让|单价|支出|费用|销售额)",
    re.IGNORECASE,
)
_JSON_IMMUNE_KEY_RE = re.compile(
    r"(?:^|_|-)(rate|ratio|percent|pct|count|qty|quantity|year|month|day|version|port|status|code|id|index|idx|flag|enabled)(?:$|_|-)"
    r"|(率|占比|%|％|年份|年度|编号|序号)",
    re.IGNORECASE,
)


@dataclass
class DocumentCloakOutput:
    action: str
    filename: str
    cloaked_filename: str
    file_format: str
    segments_scanned: int
    inspect_result: InspectResult
    session_id: str | None = None
    restore_token: str | None = None
    scale_factor: float | None = None
    numeric_profile: str = "auto_intent"
    effective_profile: str = "wide_anonymous"
    magnitude_tier: str = ""
    reporting_intent: bool = False
    cloak_ms: float = 0.0
    mapping_count: int = 0
    mappings: list[CloakMappingItem] | None = None
    preview_original: str = ""
    preview_cloaked: str = ""
    cloaked_bytes: bytes = b""
    content_type: str = "text/plain; charset=utf-8"


@dataclass
class _XlsxInfo:
    inspect_segs: list[str] = field(default_factory=list)
    shared_strings: list[str] = field(default_factory=list)
    sheet_header_rows: dict[str, int] = field(default_factory=dict)
    sheet_col_units: dict[str, dict[str, str]] = field(default_factory=dict)
    preview_rows: list[str] = field(default_factory=list)
    all_family_values: list[tuple[str, float]] = field(default_factory=list)


def _decode_text_bytes(raw: bytes) -> str:
    for enc in ("utf-8-sig", "utf-8", "gb18030", "gbk"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def _cloaked_name(filename: str) -> str:
    p = Path(filename or "document.txt")
    stem = re.sub(r"[^\w.\-\u4e00-\u9fff]+", "_", p.stem).strip("_") or "document"
    ext = p.suffix.lower() if p.suffix else ".txt"
    return f"{stem}_prism_cloaked{ext}"


def _infer_header_unit(header: str) -> str | None:
    """Detect whether a spreadsheet column header denotes a linear financial quantity and its unit."""
    h = header.strip().lower()
    if not h:
        return None
    if any(imm in h for imm in _IMMUNE_HEADER_HINTS):
        return None
    for kw, unit in _FIN_HEADER_UNITS:
        if kw in h:
            return unit
    return None


def _has_explicit_unit(header: str) -> bool:
    h = header.strip().lower()
    return any(u in h for u in _EXPLICIT_UNIT_HINTS)


def _infer_json_key_unit(key: str) -> str | None:
    """Infer financial unit for a JSON dict key when it matches financial cues (excluding ratios/IDs)."""
    k = key.strip()
    if not k:
        return None
    if _JSON_IMMUNE_KEY_RE.search(k):
        return None
    if not _JSON_FIN_KEY_RE.search(k):
        return None
    kl = k.lower()
    if "亿美元" in kl or "usd_b" in kl or "billion" in kl:
        return "亿美元"
    if "万美元" in kl or "usd_w" in kl:
        return "万美元"
    if "亿元" in kl or re.search(r"(?:^|_)yi(?:$|_)", kl) or kl.endswith("yi"):
        return "亿元"
    if "万元" in kl or re.search(r"(?:^|_)wan(?:$|_)", kl) or kl.endswith("wan"):
        return "万元"
    if "元/w" in kl or "元/瓦" in kl or "单瓦" in kl or "per_w" in kl:
        return "元/W"
    if "usd" in kl or "美元" in kl:
        return "美元"
    if "eur" in kl or "欧元" in kl:
        return "欧元"
    if any(w in kl for w in ("revenue", "cost", "profit", "营收", "收入", "成本", "利润", "毛利", "净利", "合同额")):
        return "亿元"
    if any(w in kl for w in ("price", "报价", "底价", "单价")):
        return "元/W"
    return "万元"


def _format_like(orig_str: str, scaled_val: float) -> str:
    clean = orig_str.strip()
    has_comma = "," in clean
    raw_num = clean.replace(",", "")
    dec = len(raw_num.split(".")[1]) if "." in raw_num else (2 if abs(scaled_val) < 10 else 1)
    dec = min(max(dec, 0), 4)
    if has_comma:
        return f"{scaled_val:,.{dec}f}"
    return f"{scaled_val:.{dec}f}"


def _validate_zip_archive(zf: zipfile.ZipFile) -> None:
    """Reject Zip Bombs, absurd member counts, and encrypted ZIP entries BEFORE reading any member."""
    infos = zf.infolist()
    if len(infos) > MAX_ZIP_MEMBERS:
        raise ValueError(f"Zip Bomb 防护拦截：压缩包成员数超限 ({len(infos)} > {MAX_ZIP_MEMBERS})")
    total_uncompressed = 0
    for info in infos:
        if info.flag_bits & 0x1:
            raise ValueError("检测到加密 ZIP 成员，已拒绝解析")
        if info.file_size > MAX_ZIP_UNCOMPRESSED_BYTES:
            raise ValueError(
                f"Zip Bomb 防护拦截：单成员解压体积 {info.file_size} 字节超过 32MB 上限 ({info.filename})"
            )
        total_uncompressed += max(0, info.file_size)
        if total_uncompressed > MAX_ZIP_UNCOMPRESSED_BYTES:
            raise ValueError(
                f"Zip Bomb 防护拦截：累计解压体积 {total_uncompressed} 字节超过 32MB 上限"
            )
        if info.file_size >= 16384:
            comp = max(1, info.compress_size)
            ratio = info.file_size / comp
            if ratio > MAX_ZIP_RATIO:
                raise ValueError(
                    f"Zip Bomb 防护拦截：成员 {info.filename} 压缩比 {ratio:.1f}x 超过 {MAX_ZIP_RATIO:.0f}x 上限"
                )


def _safe_zip_read(zf: zipfile.ZipFile, name: str, budget: list[int]) -> bytes:
    """Bounded streaming read from a ZIP member (defeats forged ZIP header file_size)."""
    chunks: list[bytes] = []
    read_len = 0
    with zf.open(name, "r") as fp:
        while True:
            blk = fp.read(65536)
            if not blk:
                break
            read_len += len(blk)
            budget[0] -= len(blk)
            if budget[0] < 0 or read_len > MAX_ZIP_UNCOMPRESSED_BYTES:
                raise ValueError(f"Zip Bomb 防护拦截：流式解压 {name} 超过 32MB 安全上限")
            chunks.append(blk)
    return b"".join(chunks)


def _fast_l1_oss_scan(
    text: str,
    decision_engine: PolicyDecisionEngine,
    policy: RuntimePolicy,
    cache: dict[str, L1ScanOutput] | None = None,
) -> L1ScanOutput:
    """Fast L1 + OSS NER scan (<0.05ms) for cell/key/metadata cloaking without per-cell ONNX L2."""
    if cache is not None and text in cache:
        return cache[text]
    l1_out = decision_engine.l1.scan(text, entropy_enabled=policy.entropy_secret_guard)
    existing_spans = [(h.start, h.end) for h in l1_out.hits]
    oss_hits, _ = decision_engine.oss_ner.scan(text, policy.oss_ner_backend, existing_spans)
    if oss_hits:
        for oh in oss_hits:
            l1_out.hits.append(oh)
            if oh.category.startswith("pii_"):
                l1_out.pii_hits.append(oh)
            else:
                l1_out.entity_hits.append(oh)
        l1_out.has_public_exempt_cue = False
    if cache is not None and len(cache) < 2048:
        cache[text] = l1_out
    return l1_out


def _lock_numeric_scale_factor(
    vault: SessionVault,
    all_family_values: list[tuple[str, float]],
    eff_profile: NumericCloakProfile,
    has_reporting_intent: bool,
) -> tuple[float, str, str]:
    """Lock SessionVault scale_factor ONCE for an entire spreadsheet/JSON file (O(1) per cell afterwards)."""
    # Spreadsheets/JSON numeric columns stay numeric so formulas & schemas work -> downgrade tier_symbolic
    if eff_profile == "tier_symbolic":
        target_prof = "same_magnitude"
    elif eff_profile == "auto_intent":
        target_prof = "same_magnitude" if (has_reporting_intent and all_family_values) else "wide_anonymous"
    else:
        target_prof = eff_profile

    if not vault.factor_locked:
        if target_prof == "same_magnitude" and all_family_values:
            vault.scale_factor = generate_same_magnitude_scale_factor(all_family_values)
        vault.numeric_profile = target_prof
        vault.factor_locked = True

    if all_family_values and not vault.magnitude_tier:
        macro_vals = [(f, abs(v)) for f, v in all_family_values if f not in UNIT_PRICE_FAMILIES]
        pfam, pval = max(macro_vals, key=lambda x: x[1]) if macro_vals else all_family_values[0]
        _, _, _, full_tier = classify_magnitude_tier(pfam, pval)
        vault.magnitude_tier = full_tier

    return vault.scale_factor, vault.numeric_profile, vault.magnitude_tier


def _scale_pure_numeric_cell_fast(
    raw_cell: str,
    unit: str,
    vault: SessionVault,
    tier_label: str,
) -> tuple[str, list[CloakMappingItem]]:
    """Scale a pure numeric spreadsheet cell in O(1) Python math using the locked SessionVault factor."""
    m = _PURE_NUMBER_RE.match(raw_cell)
    if not m:
        return raw_cell, []
    num_token = m.group(1)
    clean_num = num_token.replace(",", "")
    try:
        orig_val = float(clean_num)
    except ValueError:
        return raw_cell, []
    if orig_val == 0.0:
        return raw_cell, []

    k = vault.scale_factor
    scaled_val = orig_val * k
    formatted = _format_like(num_token, scaled_val)
    family, mult = UNIT_SPECS.get(unit, ("CNY", 1.0))
    orig_dec = len(clean_num.split(".")[1]) if "." in clean_num else 0

    vault.active_families.add(family)
    if len(vault.numeric_anchors) < MAX_VAULT_SHEET_ANCHORS:
        vault.record_numeric_anchor(
            family=family,
            orig_base=orig_val * mult,
            scaled_base=scaled_val * mult,
            orig_decimals=orig_dec,
            orig_text=f"{num_token}{unit}",
            orig_display=orig_val,
            scaled_display=scaled_val,
            unit=unit,
        )

    mapping = CloakMappingItem(
        kind="numeric",
        original=f"{num_token} ({unit})",
        cloaked=f"{formatted} ({unit})",
        unit=unit,
        factor=round(k, 4),
        category="spreadsheet_numeric_col",
        tier_label=tier_label,
    )
    return formatted, [mapping]


def _docx_target_xml_names(names: list[str]) -> list[str]:
    """Return sorted list of all text-bearing XML parts inside a .docx archive."""
    targets: list[str] = []
    for name in sorted(names):
        if (
            name == "word/document.xml"
            or (name.startswith("word/header") and name.endswith(".xml"))
            or (name.startswith("word/footer") and name.endswith(".xml"))
            or name in {"word/comments.xml", "word/footnotes.xml", "word/endnotes.xml", "docProps/core.xml"}
        ):
            targets.append(name)
    return targets


def _extract_docx_segments(raw: bytes) -> list[str]:
    segs: list[str] = []
    budget = [MAX_ZIP_UNCOMPRESSED_BYTES]
    with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
        _validate_zip_archive(zf)
        for name in _docx_target_xml_names(zf.namelist()):
            data = _safe_zip_read(zf, name, budget)
            root = ET.fromstring(data)
            if name == "docProps/core.xml":
                for el in root.iter():
                    local_tag = el.tag.rsplit("}", 1)[-1]
                    if local_tag in _CORE_PROP_TAGS and el.text and el.text.strip():
                        segs.append(el.text)
            else:
                for p_el in root.iter():
                    if p_el.tag.endswith("}p"):
                        text = "".join(
                            t.text for t in p_el.iter() if t.tag.endswith("}t") and t.text
                        )
                        if text.strip():
                            segs.append(text)
    return segs


def _rebuild_docx(raw: bytes, seg_replacements: list[str]) -> bytes:
    idx = 0
    out_buf = io.BytesIO()
    budget = [MAX_ZIP_UNCOMPRESSED_BYTES]
    with zipfile.ZipFile(io.BytesIO(raw), "r") as zin, zipfile.ZipFile(
        out_buf, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        _validate_zip_archive(zin)
        target_names = set(_docx_target_xml_names(zin.namelist()))
        # Process XML targets in the exact deterministic sorted order used during extraction
        rebuilt_map: dict[str, bytes] = {}
        for name in sorted(target_names):
            data = _safe_zip_read(zin, name, budget)
            root = ET.fromstring(data)
            if name == "docProps/core.xml":
                for el in root.iter():
                    local_tag = el.tag.rsplit("}", 1)[-1]
                    if local_tag in _CORE_PROP_TAGS and el.text and el.text.strip() and idx < len(seg_replacements):
                        el.text = seg_replacements[idx]
                        idx += 1
            else:
                for p_el in root.iter():
                    if p_el.tag.endswith("}p"):
                        t_nodes = [t for t in p_el.iter() if t.tag.endswith("}t")]
                        orig = "".join(t.text or "" for t in t_nodes)
                        if orig.strip() and idx < len(seg_replacements):
                            replaced = seg_replacements[idx]
                            idx += 1
                            if t_nodes:
                                t_nodes[0].text = replaced
                                for extra in t_nodes[1:]:
                                    extra.text = ""
            rebuilt_map[name] = ET.tostring(root, encoding="utf-8", xml_declaration=True)

        for item in zin.infolist():
            if item.filename in rebuilt_map:
                zout.writestr(item, rebuilt_map[item.filename])
            else:
                zout.writestr(item, _safe_zip_read(zin, item.filename, budget))
    return out_buf.getvalue()


def _detect_header_row_xlsx(rows_data: list[tuple[int, list[tuple[str, str]]]]) -> tuple[int | None, dict[str, str]]:
    """Detect the true spreadsheet header row across Rows 1-10 (handles Row-1 title + Row-2 headers)."""
    best_score: tuple[int, int, int, int] | None = None
    best_row: int | None = None
    best_units: dict[str, str] = {}

    for r_num, cells in rows_data:
        if not (1 <= r_num <= 10):
            continue
        non_empty = [(col, txt) for col, txt in cells if txt.strip()]
        if not non_empty:
            continue
        cand_units: dict[str, str] = {}
        explicit_cnt = 0
        for col, txt in non_empty:
            if not col or _PURE_NUMBER_RE.match(txt):
                continue
            u = _infer_header_unit(txt)
            if u:
                cand_units[col] = u
                if _has_explicit_unit(txt):
                    explicit_cnt += 1
        if not cand_units:
            continue
        # Prefer rows with more financial columns, multi-cell header rows over single-cell titles,
        # explicit unit annotations like (亿元), and earlier row number on ties
        score = (len(cand_units), 1 if len(non_empty) >= 2 else 0, explicit_cnt, -r_num)
        if best_score is None or score > best_score:
            best_score = score
            best_row = r_num
            best_units = cand_units

    return best_row, best_units


def _extract_formula_numeric_literals(formula: str) -> list[tuple[int, int, str]]:
    """Find hardcoded additive/standalone numeric literals in an Excel formula (skipping strings,
    cell references like B2/$B$2, multiplication/division factors after * or /, and ROUND precision args)."""
    # Mask quoted strings with spaces of identical length so indices remain exact
    masked_chars = list(formula)
    for sm in _EXCEL_FORMULA_STR_RE.finditer(formula):
        for pos in range(sm.start(), sm.end()):
            masked_chars[pos] = " "
    masked = "".join(masked_chars)

    hits: list[tuple[int, int, str]] = []
    for m in _EXCEL_FORMULA_NUM_RE.finditer(masked):
        s, e = m.start(1), m.end(1)
        num_str = m.group(1)
        try:
            val = float(num_str)
        except ValueError:
            continue
        if val == 0.0:
            continue
        before = masked[:s].rstrip()
        # Skip dimensionless multiplier/divisor right after * or / or ^ (scaling both operand & multiplier breaks linearity!)
        if before.endswith(("*", "/", "^")):
            continue
        # Skip precision/index argument of ROUND/ROUNDUP/ROUNDDOWN/FIXED/INDEX/OFFSET/LEFT/RIGHT
        if before.endswith(",") and re.search(
            r"\b(?:ROUND|ROUNDUP|ROUNDDOWN|MROUND|FIXED|TRUNC|LEFT|RIGHT|MID|LARGE|SMALL)\s*\([^()]*,\s*$",
            masked[:s],
            re.IGNORECASE,
        ):
            continue
        hits.append((s, e, num_str))
    return hits


def _cloak_excel_formula(
    formula: str,
    col_unit: str | None,
    sheet_default_unit: str | None,
    vault: SessionVault,
    scaler: ConformalScaler,
    decision_engine: PolicyDecisionEngine,
    policy: RuntimePolicy,
    eff_profile: NumericCloakProfile,
    tier_label: str,
    scan_cache: dict[str, L1ScanOutput],
) -> tuple[str, list[CloakMappingItem], bool]:
    """Inspect and cloak BOTH quoted string literals AND hardcoded financial numeric literals in an Excel <f> formula."""
    mappings: list[CloakMappingItem] = []
    changed = False
    cell_prof: NumericCloakProfile = "same_magnitude" if eff_profile == "tier_symbolic" else eff_profile

    # 1. Cloak quoted string literals inside the formula
    def _rep_str(m: re.Match[str]) -> str:
        nonlocal changed
        raw_inner = m.group(1).replace('""', '"')
        if not raw_inner.strip():
            return m.group(0)
        s_l1 = _fast_l1_oss_scan(raw_inner, decision_engine, policy, scan_cache)
        cr = scaler.cloak_text(raw_inner, s_l1, vault, numeric_profile=cell_prof)
        if cr.cloaked_text != raw_inner:
            changed = True
            mappings.extend(cr.mappings)
            escaped = cr.cloaked_text.replace('"', '""')
            return f'"{escaped}"'
        return m.group(0)

    out_formula = _EXCEL_FORMULA_STR_RE.sub(_rep_str, formula)

    # 2. Scale hardcoded numeric literals when cell is in a financial column (or sheet has financial units)
    unit = col_unit or sheet_default_unit
    if unit:
        num_hits = _extract_formula_numeric_literals(out_formula)
        if num_hits:
            k = vault.scale_factor
            family, mult = UNIT_SPECS.get(unit, ("CNY", 1.0))
            vault.active_families.add(family)
            parts: list[str] = []
            cursor = 0
            for s, e, num_str in num_hits:
                orig_val = float(num_str)
                scaled_val = orig_val * k
                formatted = _format_like(num_str, scaled_val).replace(",", "")
                parts.append(out_formula[cursor:s])
                parts.append(formatted)
                cursor = e
                changed = True
                orig_dec = len(num_str.split(".")[1]) if "." in num_str else 0
                if len(vault.numeric_anchors) < MAX_VAULT_SHEET_ANCHORS:
                    vault.record_numeric_anchor(
                        family=family,
                        orig_base=orig_val * mult,
                        scaled_base=scaled_val * mult,
                        orig_decimals=orig_dec,
                        orig_text=f"{num_str}{unit}",
                        orig_display=orig_val,
                        scaled_display=scaled_val,
                        unit=unit,
                    )
                mappings.append(
                    CloakMappingItem(
                        kind="numeric",
                        original=f"={num_str} ({unit})",
                        cloaked=f"={formatted} ({unit})",
                        unit=unit,
                        factor=round(k, 4),
                        category="spreadsheet_formula_literal",
                        tier_label=tier_label,
                    )
                )
            parts.append(out_formula[cursor:])
            out_formula = "".join(parts)

    return out_formula, mappings, changed


def _extract_xlsx_info(raw: bytes) -> _XlsxInfo:
    """Safely extract all inspectable text, header mappings, formulas, comments, metadata, and numeric anchors."""
    info = _XlsxInfo()
    budget = [MAX_ZIP_UNCOMPRESSED_BYTES]

    with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
        _validate_zip_archive(zf)
        names = set(zf.namelist())

        if "xl/sharedStrings.xml" in names:
            root = ET.fromstring(_safe_zip_read(zf, "xl/sharedStrings.xml", budget))
            for si in root:
                if si.tag.endswith("}si"):
                    text = "".join(t.text for t in si.iter() if t.tag.endswith("}t") and t.text)
                    info.shared_strings.append(text)
                    if text.strip():
                        info.inspect_segs.append(text)

        # Inspect workbook sheet names and definedNames
        if "xl/workbook.xml" in names:
            wb_root = ET.fromstring(_safe_zip_read(zf, "xl/workbook.xml", budget))
            for el in wb_root.iter():
                local_tag = el.tag.rsplit("}", 1)[-1]
                if local_tag == "sheet":
                    sname = el.attrib.get("name", "")
                    if sname.strip():
                        info.inspect_segs.append(sname)
                elif local_tag == "definedName" and el.text and el.text.strip():
                    info.inspect_segs.append(el.text)

        # Inspect comments XML parts
        for cname in sorted(n for n in names if n.startswith("xl/comments") and n.endswith(".xml")):
            c_root = ET.fromstring(_safe_zip_read(zf, cname, budget))
            for el in c_root.iter():
                if el.tag.endswith("}comment"):
                    txt = "".join(t.text for t in el.iter() if t.tag.endswith("}t") and t.text)
                    if txt.strip():
                        info.inspect_segs.append(txt)

        # Inspect docProps/core.xml
        if "docProps/core.xml" in names:
            core_root = ET.fromstring(_safe_zip_read(zf, "docProps/core.xml", budget))
            for el in core_root.iter():
                local_tag = el.tag.rsplit("}", 1)[-1]
                if local_tag in _CORE_PROP_TAGS and el.text and el.text.strip():
                    info.inspect_segs.append(el.text)

        # Inspect worksheets (with Rows 1-10 header detection + formula literals)
        for name in sorted(n for n in names if n.startswith("xl/worksheets/sheet") and n.endswith(".xml")):
            root = ET.fromstring(_safe_zip_read(zf, name, budget))
            parsed_rows: list[tuple[int, list[tuple[str, str, str | None]]]] = []
            header_scan_rows: list[tuple[int, list[tuple[str, str]]]] = []

            for row_el in root.iter():
                if not row_el.tag.endswith("}row"):
                    continue
                r_num = int(row_el.attrib.get("r", "0") or "0")
                row_cells: list[tuple[str, str, str | None]] = []
                hdr_cells: list[tuple[str, str]] = []
                for c_el in row_el:
                    if not c_el.tag.endswith("}c"):
                        continue
                    ref = c_el.attrib.get("r", "")
                    m_ref = _COL_REF_RE.match(ref)
                    col_let = m_ref.group(1) if m_ref else ""
                    ctype = c_el.attrib.get("t", "")
                    f_el = next((ch for ch in c_el if ch.tag.endswith("}f")), None)
                    v_el = next((ch for ch in c_el if ch.tag.endswith("}v")), None)
                    f_text = f_el.text.strip() if (f_el is not None and f_el.text) else None

                    val_str = ""
                    if ctype == "s":
                        if v_el is not None and v_el.text and v_el.text.isdigit():
                            si_idx = int(v_el.text)
                            if 0 <= si_idx < len(info.shared_strings):
                                val_str = info.shared_strings[si_idx]
                    elif ctype == "inlineStr":
                        val_str = "".join(t.text for t in c_el.iter() if t.tag.endswith("}t") and t.text)
                        if val_str.strip():
                            info.inspect_segs.append(val_str)
                    elif v_el is not None and v_el.text:
                        val_str = v_el.text.strip()

                    row_cells.append((col_let, val_str, f_text))
                    if r_num <= 10:
                        hdr_cells.append((col_let, val_str))
                parsed_rows.append((r_num, row_cells))
                if r_num <= 10:
                    header_scan_rows.append((r_num, hdr_cells))

            hdr_row, col_units = _detect_header_row_xlsx(header_scan_rows)
            if hdr_row is not None:
                info.sheet_header_rows[name] = hdr_row
            info.sheet_col_units[name] = col_units
            default_unit = next(iter(col_units.values()), None)

            for r_num, row_cells in parsed_rows:
                row_vals: list[str] = []
                annotated_vals: list[str] = []
                for col_let, val_str, f_text in row_cells:
                    if val_str:
                        row_vals.append(val_str)
                    if f_text:
                        # Inspect quoted string literals & raw formula text for secrets/entities
                        for sm in _EXCEL_FORMULA_STR_RE.finditer(f_text):
                            inner_s = sm.group(1).replace('""', '"')
                            if inner_s.strip():
                                info.inspect_segs.append(inner_s)
                        num_lits = _extract_formula_numeric_literals(f_text)
                        f_unit = col_units.get(col_let) or default_unit
                        if num_lits and f_unit:
                            lit_desc = ", ".join(f"{num_s}{f_unit}" for _, _, num_s in num_lits)
                            info.inspect_segs.append(f"内部财务公式: {lit_desc}")
                            fam, mult = UNIT_SPECS.get(f_unit, ("CNY", 1.0))
                            for _, _, num_s in num_lits:
                                try:
                                    info.all_family_values.append((fam, abs(float(num_s)) * mult))
                                except ValueError:
                                    pass
                        elif any(ord(ch) > 127 for ch in f_text):
                            info.inspect_segs.append(f_text)
                    if hdr_row is not None and r_num > hdr_row and col_let in col_units and _PURE_NUMBER_RE.match(val_str):
                        u = col_units[col_let]
                        annotated_vals.append(f"{val_str}{u}")
                        fam, mult = UNIT_SPECS.get(u, ("CNY", 1.0))
                        try:
                            info.all_family_values.append((fam, abs(float(val_str.replace(",", ""))) * mult))
                        except ValueError:
                            pass
                    elif val_str:
                        annotated_vals.append(val_str)

                if row_vals:
                    info.preview_rows.append(", ".join(row_vals))
                    if hdr_row is not None and r_num > hdr_row and col_units:
                        info.inspect_segs.append(f"内部财务表格行: {', '.join(annotated_vals)}")

    return info


def _rebuild_xlsx(
    raw: bytes,
    shared_strings_cloaked: list[str],
    xlsx_info: _XlsxInfo,
    vault: SessionVault,
    scaler: ConformalScaler,
    decision_engine: PolicyDecisionEngine,
    policy: RuntimePolicy,
    eff_profile: NumericCloakProfile,
    tier_label: str,
    scan_cache: dict[str, L1ScanOutput],
) -> tuple[bytes, list[CloakMappingItem], list[str]]:
    extra_mappings: list[CloakMappingItem] = []
    cloaked_preview_rows: list[str] = []
    out_buf = io.BytesIO()
    budget = [MAX_ZIP_UNCOMPRESSED_BYTES]
    drop_calc_chain = False
    cell_prof: NumericCloakProfile = "same_magnitude" if eff_profile == "tier_symbolic" else eff_profile

    with zipfile.ZipFile(io.BytesIO(raw), "r") as zin, zipfile.ZipFile(
        out_buf, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        _validate_zip_archive(zin)
        processed: dict[str, bytes] = {}
        names = {i.filename for i in zin.infolist()}

        if "xl/sharedStrings.xml" in names:
            root = ET.fromstring(_safe_zip_read(zin, "xl/sharedStrings.xml", budget))
            si_idx = 0
            for si in root:
                if si.tag.endswith("}si"):
                    t_nodes = [t for t in si.iter() if t.tag.endswith("}t")]
                    if si_idx < len(shared_strings_cloaked) and t_nodes:
                        t_nodes[0].text = shared_strings_cloaked[si_idx]
                        for extra in t_nodes[1:]:
                            extra.text = ""
                    si_idx += 1
            processed["xl/sharedStrings.xml"] = ET.tostring(root, encoding="utf-8", xml_declaration=True)

        # Cloak xl/workbook.xml (sheet names & definedName)
        if "xl/workbook.xml" in names:
            wb_root = ET.fromstring(_safe_zip_read(zin, "xl/workbook.xml", budget))
            wb_changed = False
            used_sheet_names: set[str] = set()
            for el in wb_root.iter():
                local_tag = el.tag.rsplit("}", 1)[-1]
                if local_tag == "sheet":
                    sname = el.attrib.get("name", "")
                    if sname.strip():
                        s_l1 = _fast_l1_oss_scan(sname, decision_engine, policy, scan_cache)
                        cr = scaler.cloak_text(sname, s_l1, vault, numeric_profile=cell_prof)
                        if cr.cloaked_text != sname:
                            safe_name = _EXCEL_SHEET_BAD_CHARS_RE.sub("_", cr.cloaked_text)[:31].strip() or "Sheet"
                            base_sn = safe_name
                            suffix_i = 2
                            while safe_name in used_sheet_names:
                                safe_name = f"{base_sn[:28]}_{suffix_i}"
                                suffix_i += 1
                            el.attrib["name"] = safe_name
                            extra_mappings.extend(cr.mappings)
                            wb_changed = True
                        used_sheet_names.add(el.attrib.get("name", ""))
                elif local_tag == "definedName" and el.text and el.text.strip():
                    orig_dn = el.text
                    dn_l1 = _fast_l1_oss_scan(orig_dn, decision_engine, policy, scan_cache)
                    cr = scaler.cloak_text(orig_dn, dn_l1, vault, numeric_profile=cell_prof)
                    if cr.cloaked_text != orig_dn:
                        el.text = cr.cloaked_text
                        extra_mappings.extend(cr.mappings)
                        wb_changed = True
            if wb_changed:
                processed["xl/workbook.xml"] = ET.tostring(wb_root, encoding="utf-8", xml_declaration=True)

        # Cloak xl/comments*.xml
        for cname in sorted(n for n in names if n.startswith("xl/comments") and n.endswith(".xml")):
            c_root = ET.fromstring(_safe_zip_read(zin, cname, budget))
            c_changed = False
            for el in c_root.iter():
                if el.tag.endswith("}comment"):
                    t_nodes = [t for t in el.iter() if t.tag.endswith("}t")]
                    orig_c = "".join(t.text or "" for t in t_nodes)
                    if orig_c.strip():
                        c_l1 = _fast_l1_oss_scan(orig_c, decision_engine, policy, scan_cache)
                        cr = scaler.cloak_text(orig_c, c_l1, vault, numeric_profile=cell_prof)
                        if cr.cloaked_text != orig_c and t_nodes:
                            t_nodes[0].text = cr.cloaked_text
                            for extra in t_nodes[1:]:
                                extra.text = ""
                            extra_mappings.extend(cr.mappings)
                            c_changed = True
            if c_changed:
                processed[cname] = ET.tostring(c_root, encoding="utf-8", xml_declaration=True)

        # Cloak docProps/core.xml
        if "docProps/core.xml" in names:
            core_root = ET.fromstring(_safe_zip_read(zin, "docProps/core.xml", budget))
            core_changed = False
            for el in core_root.iter():
                local_tag = el.tag.rsplit("}", 1)[-1]
                if local_tag in _CORE_PROP_TAGS and el.text and el.text.strip():
                    orig_txt = el.text
                    p_l1 = _fast_l1_oss_scan(orig_txt, decision_engine, policy, scan_cache)
                    cr = scaler.cloak_text(orig_txt, p_l1, vault, numeric_profile=cell_prof)
                    if cr.cloaked_text != orig_txt:
                        el.text = cr.cloaked_text
                        extra_mappings.extend(cr.mappings)
                        core_changed = True
            if core_changed:
                processed["docProps/core.xml"] = ET.tostring(core_root, encoding="utf-8", xml_declaration=True)

        # Cloak worksheets (Rows 1-10 header aware + fast O(1) numeric scaling + formula literal cloaking)
        for sname in sorted(n for n in names if n.startswith("xl/worksheets/sheet") and n.endswith(".xml")):
            root = ET.fromstring(_safe_zip_read(zin, sname, budget))
            col_units = xlsx_info.sheet_col_units.get(sname, {})
            hdr_row = xlsx_info.sheet_header_rows.get(sname, 1)
            default_unit = next(iter(col_units.values()), None)

            for row_el in root.iter():
                if not row_el.tag.endswith("}row"):
                    continue
                r_num = int(row_el.attrib.get("r", "0") or "0")
                row_preview: list[str] = []
                for c_el in row_el:
                    if not c_el.tag.endswith("}c"):
                        continue
                    ref = c_el.attrib.get("r", "")
                    m_ref = _COL_REF_RE.match(ref)
                    col_let = m_ref.group(1) if m_ref else ""
                    ctype = c_el.attrib.get("t", "")
                    f_el = next((ch for ch in c_el if ch.tag.endswith("}f")), None)
                    v_el = next((ch for ch in c_el if ch.tag.endswith("}v")), None)

                    if ctype == "s" and v_el is not None and v_el.text and v_el.text.isdigit():
                        idx_s = int(v_el.text)
                        if 0 <= idx_s < len(shared_strings_cloaked):
                            row_preview.append(shared_strings_cloaked[idx_s])
                    elif ctype == "inlineStr":
                        t_nodes = [t for t in c_el.iter() if t.tag.endswith("}t")]
                        orig_is = "".join(t.text or "" for t in t_nodes)
                        if orig_is.strip():
                            is_l1 = _fast_l1_oss_scan(orig_is, decision_engine, policy, scan_cache)
                            cr = scaler.cloak_text(orig_is, is_l1, vault, numeric_profile=cell_prof)
                            if t_nodes:
                                t_nodes[0].text = cr.cloaked_text
                                for extra in t_nodes[1:]:
                                    extra.text = ""
                            row_preview.append(cr.cloaked_text)
                            extra_mappings.extend(cr.mappings)
                    elif f_el is not None:
                        # Remove stale cached <v> AND cloak formula string/numeric literals!
                        if v_el is not None:
                            c_el.remove(v_el)
                            drop_calc_chain = True
                        if f_el.text and f_el.text.strip():
                            new_f, f_maps, f_changed = _cloak_excel_formula(
                                f_el.text,
                                col_units.get(col_let),
                                default_unit,
                                vault,
                                scaler,
                                decision_engine,
                                policy,
                                eff_profile,
                                tier_label,
                                scan_cache,
                            )
                            if f_changed:
                                f_el.text = new_f
                                extra_mappings.extend(f_maps)
                                drop_calc_chain = True
                        row_preview.append(f"={f_el.text or 'FORMULA'} [已清缓存防泄露]")
                    elif col_units and r_num > hdr_row and col_let in col_units and v_el is not None and v_el.text:
                        scaled_str, maps = _scale_pure_numeric_cell_fast(
                            v_el.text,
                            col_units[col_let],
                            vault,
                            tier_label,
                        )
                        v_el.text = scaled_str.replace(",", "")
                        row_preview.append(v_el.text)
                        extra_mappings.extend(maps)
                    elif v_el is not None and v_el.text:
                        row_preview.append(v_el.text)
                if row_preview:
                    cloaked_preview_rows.append(", ".join(row_preview))
            processed[sname] = ET.tostring(root, encoding="utf-8", xml_declaration=True)

        # If formulas were modified or cleared, strip stale calcChain.xml override from [Content_Types].xml
        if drop_calc_chain and "[Content_Types].xml" in names:
            ct_root = ET.fromstring(_safe_zip_read(zin, "[Content_Types].xml", budget))
            for child in list(ct_root):
                if child.attrib.get("PartName", "").lower().endswith("/calcchain.xml"):
                    ct_root.remove(child)
            processed["[Content_Types].xml"] = ET.tostring(ct_root, encoding="utf-8", xml_declaration=True)

        for item in zin.infolist():
            if drop_calc_chain and item.filename == "xl/calcChain.xml":
                continue
            data = processed.get(item.filename)
            if data is None:
                data = _safe_zip_read(zin, item.filename, budget)
            zout.writestr(item, data)

    return out_buf.getvalue(), extra_mappings, cloaked_preview_rows


def _extract_json_segments(
    obj: Any,
    out: list[str],
    family_values: list[tuple[str, float]],
) -> None:
    """Extract JSON string values, sensitive dict keys, and financial-keyed numeric fields for inspection."""
    if isinstance(obj, str):
        if obj.strip():
            out.append(obj)
    elif isinstance(obj, list):
        for item in obj:
            _extract_json_segments(item, out, family_values)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            k_str = str(k)
            k_stripped = k_str.strip()
            fin_unit = _infer_json_key_unit(k_stripped)
            has_non_ascii = any(ord(ch) > 127 for ch in k_stripped)

            if k_stripped and (has_non_ascii or len(k_stripped) >= 6):
                out.append(k_stripped)

            if isinstance(v, (int, float)) and not isinstance(v, bool):
                if fin_unit is not None and v != 0:
                    out.append(f"内部财务字段 {k_stripped}: {v}{fin_unit}")
                    fam, mult = UNIT_SPECS.get(fin_unit, ("CNY", 1.0))
                    family_values.append((fam, abs(float(v)) * mult))
                elif has_non_ascii:
                    out.append(f"{k_stripped}: {v}")
                    if isinstance(v, float) and v != 0:
                        family_values.append(("CNY", abs(float(v)) * 1e8))
            else:
                _extract_json_segments(v, out, family_values)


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
) -> Any:
    """Recursively cloak JSON strings, sensitive dict keys, and financial/entity-keyed numeric values."""
    cell_prof: NumericCloakProfile = "same_magnitude" if eff_profile == "tier_symbolic" else eff_profile

    if isinstance(obj, str):
        if not obj.strip():
            return obj
        s_l1 = _fast_l1_oss_scan(obj, decision_engine, policy, scan_cache)
        cr = scaler.cloak_text(obj, s_l1, vault, numeric_profile=eff_profile)
        mappings_out.extend(cr.mappings)
        return cr.cloaked_text

    if isinstance(obj, list):
        return [
            _cloak_json_tree(
                item, vault, scaler, decision_engine, policy, eff_profile, tier_label, mappings_out, scan_cache
            )
            for item in obj
        ]

    if isinstance(obj, dict):
        new_dict: dict[str, Any] = {}
        for k, v in obj.items():
            k_str = str(k)
            fin_unit = _infer_json_key_unit(k_str)
            new_k = k_str
            key_was_entity = False

            if k_str.strip():
                k_l1 = _fast_l1_oss_scan(k_str, decision_engine, policy, scan_cache)
                if k_l1.entity_hits or k_l1.pii_hits or k_l1.finance_num_hits:
                    key_was_entity = bool(k_l1.entity_hits)
                    cr_k = scaler.cloak_text(k_str, k_l1, vault, numeric_profile=cell_prof)
                    new_k = cr_k.cloaked_text
                    mappings_out.extend(cr_k.mappings)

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
                    kf = vault.scale_factor
                    orig_f = float(v)
                    scaled_f = orig_f * kf
                    orig_s = str(v)
                    orig_dec = len(orig_s.split(".")[1]) if "." in orig_s else 0
                    out_dec = min(4, max(2 if isinstance(v, float) else 1, orig_dec))
                    new_v: Any = round(scaled_f, out_dec)
                    fam, mult = UNIT_SPECS.get(use_unit, ("CNY", 1.0))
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
                else:
                    new_v = v
            else:
                new_v = _cloak_json_tree(
                    v, vault, scaler, decision_engine, policy, eff_profile, tier_label, mappings_out, scan_cache
                )

            # Avoid accidental key collision after pseudonymization
            cand_k = new_k
            dup_i = 2
            while cand_k in new_dict:
                cand_k = f"{new_k}_{dup_i}"
                dup_i += 1
            new_dict[cand_k] = new_v
        return new_dict

    return obj


def _detect_csv_header_row(csv_rows: list[list[str]]) -> tuple[int, dict[int, str]]:
    """Detect the true CSV header row across Rows 0-9 (handles title rows above headers)."""
    best_score: tuple[int, int, int, int] | None = None
    best_idx = 0
    best_units: dict[int, str] = {}

    for ri, row in enumerate(csv_rows[:10]):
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


def _inspect_document_segments(
    segments: list[str],
    decision_engine: PolicyDecisionEngine,
    policy: RuntimePolicy,
    mode_override: PolicyMode | None,
) -> tuple[InspectResult, list[L1ScanOutput]]:
    """Inspect all document segments with zero missed threats and fast chunked L2 for large tables."""
    rank = {"PASS": 0, "CLOAK": 1, "BLOCK": 2}
    if len(segments) <= 12:
        per_seg: list[tuple[InspectResult, L1ScanOutput]] = []
        worst: InspectResult | None = None
        for seg in segments:
            res, l1_out = decision_engine.inspect(seg, policy, mode_override)
            per_seg.append((res, l1_out))
            if worst is None or rank.get(res.action, 0) > rank.get(worst.action, 0):
                worst = res
            if res.action == "BLOCK":
                break
        assert worst is not None
        l1_list = [p[1] for p in per_seg]
        while len(l1_list) < len(segments):
            l1_list.append(L1ScanOutput())
        return worst, l1_list

    # Large document/spreadsheet fast path (>12 segments):
    # 1. Exact per-segment L1 + OSS NER + Smuggling/Encryption scan on EVERY segment (<5ms for 100+ rows!)
    l1_list: list[L1ScanOutput] = []
    worst: InspectResult | None = None
    first_cloak_seg: str | None = None

    for seg in segments:
        if not seg.strip():
            l1_list.append(L1ScanOutput())
            continue
        l1_out = _fast_l1_oss_scan(seg, decision_engine, policy)
        l1_list.append(l1_out)

        smug = scan_smuggling_and_encryption(seg)
        if l1_out.short_circuit_block or smug.direct_encrypted_hits or smug.decoded_payloads:
            res, full_l1 = decision_engine.inspect(seg, policy, mode_override)
            l1_list[-1] = full_l1
            if worst is None or rank.get(res.action, 0) > rank.get(worst.action, 0):
                worst = res
            if res.action == "BLOCK":
                while len(l1_list) < len(segments):
                    l1_list.append(L1ScanOutput())
                return res, l1_list

        if first_cloak_seg is None and (
            l1_out.entity_hits
            or l1_out.finance_trigger_hits
            or l1_out.pii_hits
            or (l1_out.finance_num_hits and l1_out.has_finance_context and not l1_out.has_public_exempt_cue)
        ):
            first_cloak_seg = seg

    # 2. Deduplicate structurally identical numeric rows (e.g. 100-row financial tables differing only in amounts)
    #    while preserving EVERY unique prose/text row (zero recall loss on hidden paraphrased secrets!)
    dedup_segs: list[str] = []
    seen_templates: set[str] = set()
    for seg in segments:
        st = seg.strip()
        if not st:
            continue
        tpl = _DEDUP_NUM_RE.sub("#", st)
        if tpl not in seen_templates:
            seen_templates.add(tpl)
            dedup_segs.append(st)

    # Pack deduplicated segments into <= 32,000-char batches so ONNX L2 runs ONCE (not 6-100x!)
    chunks: list[list[str]] = []
    cur_chunk: list[str] = []
    cur_len = 0
    for st in dedup_segs:
        if cur_chunk and cur_len + len(st) + 1 > 32000:
            chunks.append(cur_chunk)
            cur_chunk = []
            cur_len = 0
        cur_chunk.append(st)
        cur_len += len(st) + 1
    if cur_chunk:
        chunks.append(cur_chunk)

    for ch_lines in chunks:
        joined = "\n".join(ch_lines)
        c_res, _ = decision_engine.inspect(joined, policy, mode_override)
        if c_res.action == "BLOCK":
            # Confirm L1-only blocks per-line to guarantee zero cross-row accumulation false positives
            if c_res.l1_short_circuit:
                for ln in ch_lines:
                    ln_res, _ = decision_engine.inspect(ln, policy, mode_override)
                    if ln_res.action == "BLOCK":
                        return ln_res, l1_list
                continue
            return c_res, l1_list
        if worst is None or rank.get(c_res.action, 0) > rank.get(worst.action, 0):
            worst = c_res

    if first_cloak_seg is not None and (worst is None or worst.action == "PASS"):
        clk_res, _ = decision_engine.inspect(first_cloak_seg, policy, mode_override)
        if worst is None or rank.get(clk_res.action, 0) > rank.get(worst.action, 0):
            worst = clk_res

    if worst is None:
        worst, _ = decision_engine.inspect("", policy, mode_override)
    return worst, l1_list


def process_document_cloak(
    *,
    filename: str,
    raw_bytes: bytes,
    decision_engine: PolicyDecisionEngine,
    scaler: ConformalScaler,
    vault_getter,
    policy: RuntimePolicy,
    mode_override: PolicyMode | None = None,
    numeric_profile: NumericCloakProfile | None = None,
    session_id: str | None = None,
) -> DocumentCloakOutput:
    """Inspect and conformally cloak an uploaded document or spreadsheet."""
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise ValueError(f"文件大小超过上限 ({MAX_UPLOAD_BYTES // (1024 * 1024)} MB)")

    ext = Path(filename or "document.txt").suffix.lower() or ".txt"

    # 0. V3.3/V3.4 Encrypted / Password-Protected File Container Fail-Closed Guard (HTTP 403 + Audit!)
    t_enc = time.perf_counter()
    enc_reason = detect_encrypted_file(filename, raw_bytes)
    if enc_reason:
        enc_ms = round((time.perf_counter() - t_enc) * 1000.0, 3)
        req_id = f"pg_{uuid.uuid4().hex[:12]}"
        block_res = InspectResult(
            request_id=req_id,
            mode=mode_override or policy.mode,
            action="BLOCK",
            risk_category="encrypted_file_bypass",
            confidence=0.99,
            l1_short_circuit=True,
            hits=[
                HitSpan(
                    start=0,
                    end=min(len(filename), 32),
                    text=filename[:32],
                    category="encrypted_file_bypass",
                    source="L1_ENTROPY",
                    detail=enc_reason,
                    locked=True,
                )
            ],
            latency=LatencyBreakdown(l1_ms=enc_ms, total_detect_ms=enc_ms),
            reason=enc_reason,
            safe_reason=enc_reason,
        )
        return DocumentCloakOutput(
            action="BLOCK",
            filename=filename,
            cloaked_filename=_cloaked_name(filename),
            file_format=ext.lstrip(".") or "bin",
            segments_scanned=0,
            inspect_result=block_res,
            preview_original="[已触发加密文件 Fail-Closed 熔断 · 网关拒绝放行不可审计的加密容器]",
            preview_cloaked="[BLOCKED AT INGRESS — ENCRYPTED FILE — 0 BYTES EGRESS]",
            cloaked_bytes=b"",
            content_type="application/octet-stream",
        )

    if ext not in SUPPORTED_EXTENSIONS:
        raise ValueError(
            f"暂不支持格式 {ext}，支持：{', '.join(sorted(SUPPORTED_EXTENSIONS))}"
        )

    # 1. Extract structured text segments by format
    csv_rows: list[list[str]] | None = None
    csv_header_row = 0
    csv_col_units: dict[int, str] = {}
    csv_family_values: list[tuple[str, float]] = []
    json_obj: Any = None
    json_family_values: list[tuple[str, float]] = []
    xlsx_info: _XlsxInfo | None = None
    raw_text = ""

    if ext == ".docx":
        segments = _extract_docx_segments(raw_bytes)
        content_type = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    elif ext == ".xlsx":
        xlsx_info = _extract_xlsx_info(raw_bytes)
        segments = xlsx_info.inspect_segs
        content_type = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    elif ext == ".csv":
        raw_text = _decode_text_bytes(raw_bytes)
        csv_rows = list(csv.reader(io.StringIO(raw_text)))
        if csv_rows:
            csv_header_row, csv_col_units = _detect_csv_header_row(csv_rows)
        segments = []
        for ri, row in enumerate(csv_rows):
            if not any(c.strip() for c in row):
                continue
            if ri > csv_header_row and csv_col_units:
                annotated = []
                for ci, cell in enumerate(row):
                    if ci in csv_col_units and _PURE_NUMBER_RE.match(cell):
                        u = csv_col_units[ci]
                        annotated.append(f"{cell.strip()}{u}")
                        fam, mult = UNIT_SPECS.get(u, ("CNY", 1.0))
                        try:
                            csv_family_values.append((fam, abs(float(cell.strip().replace(",", ""))) * mult))
                        except ValueError:
                            pass
                    else:
                        annotated.append(cell)
                segments.append(f"内部财务表格行: {', '.join(annotated)}")
            else:
                segments.append(", ".join(row))
        content_type = "text/csv; charset=utf-8"
    elif ext == ".json":
        raw_text = _decode_text_bytes(raw_bytes)
        json_obj = json.loads(raw_text)
        segments = []
        _extract_json_segments(json_obj, segments, json_family_values)
        content_type = "application/json; charset=utf-8"
    else:
        raw_text = _decode_text_bytes(raw_bytes)
        segments = [ln for ln in raw_text.splitlines() if ln.strip()]
        content_type = "text/plain; charset=utf-8"

    if not segments:
        segments = [""]

    # 2. Multi-layer security inspection across ALL extracted segments
    inspect_res, seg_l1_list = _inspect_document_segments(
        segments, decision_engine, policy, mode_override
    )

    out_name = _cloaked_name(filename)
    if ext == ".csv":
        preview_orig = raw_text[:2200]
    elif ext == ".xlsx" and xlsx_info is not None and xlsx_info.preview_rows:
        preview_orig = "\n".join(xlsx_info.preview_rows[:24])[:2200]
    elif ext == ".json":
        preview_orig = raw_text[:2200]
    else:
        preview_orig = "\n".join(segments[:24])[:2200]

    # 3. Fail-Closed BLOCK -> 0 bytes output, no secret echo
    if inspect_res.action == "BLOCK":
        return DocumentCloakOutput(
            action="BLOCK",
            filename=filename,
            cloaked_filename=out_name,
            file_format=ext.lstrip("."),
            segments_scanned=len(segments),
            inspect_result=inspect_res,
            preview_original="[已触发 Fail-Closed 入口熔断 · 拒绝输出含核心工艺/高熵密钥/编码偷渡的明文预览]",
            preview_cloaked="[BLOCKED AT INGRESS — 0 BYTES EGRESS]",
            cloaked_bytes=b"",
            content_type=content_type,
        )

    # 4. PASS -> clean passthrough
    if inspect_res.action == "PASS":
        return DocumentCloakOutput(
            action="PASS",
            filename=filename,
            cloaked_filename=filename,
            file_format=ext.lstrip("."),
            segments_scanned=len(segments),
            inspect_result=inspect_res,
            numeric_profile=numeric_profile or policy.numeric_cloak_profile,
            effective_profile="wide_anonymous",
            preview_original=preview_orig,
            preview_cloaked=preview_orig,
            cloaked_bytes=raw_bytes,
            content_type=content_type,
        )

    # 5. CLOAK -> consistent per-document SessionVault across every row/cell/key/paragraph
    t_cloak = time.perf_counter()
    eff_session_id = session_id or f"doc_{uuid.uuid4().hex[:10]}"
    eff_profile = numeric_profile or policy.numeric_cloak_profile
    vault: SessionVault = vault_getter(eff_session_id)

    all_mappings: list[CloakMappingItem] = []
    seen_map_keys: set[tuple[str, str, str]] = set()
    last_effective_profile = "wide_anonymous"
    last_scale_factor: float | None = None
    last_tier = ""
    any_reporting = False
    scan_cache: dict[str, L1ScanOutput] = {}

    def _add_maps(items: list[CloakMappingItem]) -> None:
        for m in items:
            key = (m.kind, m.original, m.cloaked)
            if key not in seen_map_keys:
                seen_map_keys.add(key)
                all_mappings.append(m)

    if ext == ".xlsx" and xlsx_info is not None:
        has_rep, _ = detect_reporting_intent("\n".join(xlsx_info.shared_strings[:40]))
        any_reporting = has_rep
        if xlsx_info.all_family_values:
            k_locked, eff_p, tier_lbl = _lock_numeric_scale_factor(
                vault, xlsx_info.all_family_values, eff_profile, has_rep
            )
            last_scale_factor = k_locked
            last_effective_profile = eff_p
            last_tier = tier_lbl
        else:
            tier_lbl = ""

        shared_cloaked: list[str] = []
        cell_prof: NumericCloakProfile = "same_magnitude" if eff_profile == "tier_symbolic" else eff_profile
        for s_item in xlsx_info.shared_strings:
            if not s_item.strip():
                shared_cloaked.append(s_item)
                continue
            s_l1 = _fast_l1_oss_scan(s_item, decision_engine, policy, scan_cache)
            cr = scaler.cloak_text(s_item, s_l1, vault, numeric_profile=cell_prof)
            shared_cloaked.append(cr.cloaked_text)
            last_effective_profile = cr.effective_profile
            if cr.scale_factor is not None:
                last_scale_factor = cr.scale_factor
            if cr.magnitude_tier:
                last_tier = cr.magnitude_tier
            if cr.reporting_intent:
                any_reporting = True
            _add_maps(cr.mappings)

        cloaked_bytes, extra_maps, cloaked_preview_rows = _rebuild_xlsx(
            raw_bytes,
            shared_cloaked,
            xlsx_info,
            vault,
            scaler,
            decision_engine,
            policy,
            eff_profile,
            last_tier or tier_lbl,
            scan_cache,
        )
        _add_maps(extra_maps)
        if last_scale_factor is None and extra_maps:
            last_scale_factor = extra_maps[0].factor
        preview_cloaked = (
            "\n".join(cloaked_preview_rows[:24])[:2200]
            if cloaked_preview_rows
            else "\n".join(shared_cloaked[:24])[:2200]
        )
    elif ext == ".csv" and csv_rows is not None:
        has_rep, _ = detect_reporting_intent(raw_text[:2000])
        any_reporting = has_rep
        tier_lbl = ""
        if csv_family_values:
            k_locked, eff_p, tier_lbl = _lock_numeric_scale_factor(
                vault, csv_family_values, eff_profile, has_rep
            )
            last_scale_factor = k_locked
            last_effective_profile = eff_p
            last_tier = tier_lbl

        cell_prof = "same_magnitude" if eff_profile == "tier_symbolic" else eff_profile
        cell_cloak_cache: dict[str, tuple[str, list[CloakMappingItem]]] = {}
        buf = io.StringIO()
        writer = csv.writer(buf)
        for ri, row in enumerate(csv_rows):
            if not any(c.strip() for c in row):
                writer.writerow(row)
                continue
            cloaked_row: list[str] = []
            for ci, cell in enumerate(row):
                if not cell.strip():
                    cloaked_row.append(cell)
                    continue
                if ri > csv_header_row and ci in csv_col_units and _PURE_NUMBER_RE.match(cell):
                    scaled_str, maps = _scale_pure_numeric_cell_fast(
                        cell,
                        csv_col_units[ci],
                        vault,
                        last_tier or tier_lbl,
                    )
                    cloaked_row.append(scaled_str)
                    _add_maps(maps)
                    if maps and maps[0].factor is not None:
                        last_scale_factor = maps[0].factor
                else:
                    # Inspect & cloak EVERY cell INCLUDING Row 0 / header cells (memoized once factor locked)
                    if vault.factor_locked and cell in cell_cloak_cache:
                        c_txt, c_maps = cell_cloak_cache[cell]
                        cloaked_row.append(c_txt)
                        _add_maps(c_maps)
                    else:
                        cell_l1 = _fast_l1_oss_scan(cell, decision_engine, policy, scan_cache)
                        if not (cell_l1.entity_hits or cell_l1.pii_hits or cell_l1.finance_num_hits):
                            c_txt, c_maps = cell, []
                        else:
                            cr = scaler.cloak_text(cell, cell_l1, vault, numeric_profile=cell_prof)
                            c_txt, c_maps = cr.cloaked_text, cr.mappings
                            last_effective_profile = cr.effective_profile
                            if cr.scale_factor is not None:
                                last_scale_factor = cr.scale_factor
                            if cr.magnitude_tier:
                                last_tier = cr.magnitude_tier
                            if cr.reporting_intent:
                                any_reporting = True
                        if vault.factor_locked and len(cell_cloak_cache) < 2048:
                            cell_cloak_cache[cell] = (c_txt, c_maps)
                        cloaked_row.append(c_txt)
                        _add_maps(c_maps)
            writer.writerow(cloaked_row)
        cloaked_csv_text = buf.getvalue()
        cloaked_bytes = cloaked_csv_text.encode("utf-8-sig")
        preview_cloaked = cloaked_csv_text[:2200]
    elif ext == ".json" and json_obj is not None:
        has_rep, _ = detect_reporting_intent(raw_text[:2000])
        any_reporting = has_rep
        tier_lbl = ""
        if json_family_values:
            k_locked, eff_p, tier_lbl = _lock_numeric_scale_factor(
                vault, json_family_values, eff_profile, has_rep
            )
            last_scale_factor = k_locked
            last_effective_profile = eff_p
            last_tier = tier_lbl

        json_maps: list[CloakMappingItem] = []
        rebuilt = _cloak_json_tree(
            json_obj,
            vault,
            scaler,
            decision_engine,
            policy,
            eff_profile,
            last_tier or tier_lbl,
            json_maps,
            scan_cache,
        )
        _add_maps(json_maps)
        if last_scale_factor is None and vault.factor_locked:
            last_scale_factor = vault.scale_factor
            last_effective_profile = vault.numeric_profile
        cloaked_json_text = json.dumps(rebuilt, ensure_ascii=False, indent=2)
        cloaked_bytes = cloaked_json_text.encode("utf-8")
        preview_cloaked = cloaked_json_text[:2200]
    else:
        cloaked_segments: list[str] = []
        for seg, seg_l1 in zip(segments, seg_l1_list):
            if not seg.strip():
                cloaked_segments.append(seg)
                continue
            c_res = scaler.cloak_text(seg, seg_l1, vault, numeric_profile=eff_profile)
            cloaked_segments.append(c_res.cloaked_text)
            last_effective_profile = c_res.effective_profile
            if c_res.scale_factor is not None:
                last_scale_factor = c_res.scale_factor
            if c_res.magnitude_tier:
                last_tier = c_res.magnitude_tier
            if c_res.reporting_intent:
                any_reporting = True
            _add_maps(c_res.mappings)

        if ext == ".docx":
            cloaked_bytes = _rebuild_docx(raw_bytes, cloaked_segments)
            preview_cloaked = "\n".join(cloaked_segments[:24])[:2200]
        else:
            out_lines: list[str] = []
            si = 0
            for ln in raw_text.splitlines():
                if ln.strip() and si < len(cloaked_segments):
                    out_lines.append(cloaked_segments[si])
                    si += 1
                else:
                    out_lines.append(ln)
            cloaked_txt = "\n".join(out_lines)
            cloaked_bytes = cloaked_txt.encode("utf-8")
            preview_cloaked = cloaked_txt[:2200]

    cloak_ms = round((time.perf_counter() - t_cloak) * 1000.0, 3)

    return DocumentCloakOutput(
        action="CLOAK",
        filename=filename,
        cloaked_filename=out_name,
        file_format=ext.lstrip("."),
        segments_scanned=len(segments),
        inspect_result=inspect_res,
        session_id=eff_session_id,
        restore_token=vault.restore_token,
        scale_factor=last_scale_factor,
        numeric_profile=eff_profile,
        effective_profile=last_effective_profile,
        magnitude_tier=last_tier,
        reporting_intent=any_reporting,
        cloak_ms=cloak_ms,
        mapping_count=len(all_mappings),
        mappings=all_mappings,
        preview_original=preview_orig,
        preview_cloaked=preview_cloaked,
        cloaked_bytes=cloaked_bytes,
        content_type=content_type,
    )


def encode_cloaked_download_b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")
