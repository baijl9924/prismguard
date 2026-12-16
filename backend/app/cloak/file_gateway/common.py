"""Shared constants, data structures, unit inference, OOXML serializer, text decoding, and fast numeric helpers."""

from __future__ import annotations

import base64
import re
import threading
import uuid
import xml.etree.ElementTree as _std_et
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.cloak.scaler import UNIT_SPECS, ConformalScaler, lookup_unit_spec
from app.cloak.vault import (
    UNIT_PRICE_FAMILIES,
    SessionVault,
    classify_magnitude_tier,
    generate_same_magnitude_scale_factor,
)
from app.config import NumericCloakProfile, RuntimePolicy
from app.engine.decision import PolicyDecisionEngine
from app.engine.l1_scanner import L1ScanOutput
from app.schemas import CloakMappingItem, HitSpan, InspectResult, LatencyBreakdown, PolicyMode


# Register ONLY truly prefixed OOXML namespaces globally.
# NEVER register "ct", "pr", or "" globally — `_serialize_ooxml` preserves default namespaces cleanly!
_OOXML_PREFIXED_NAMESPACES: dict[str, str] = {
    "w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
    "p": "http://schemas.openxmlformats.org/presentationml/2006/main",
    "r": "http://schemas.openxmlformats.org/officeDocument/2006/relationships",
    "a": "http://schemas.openxmlformats.org/drawingml/2006/main",
    "c": "http://schemas.openxmlformats.org/drawingml/2006/chart",
    "dgm": "http://schemas.openxmlformats.org/drawingml/2006/diagram",
    "wp": "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing",
    "xdr": "http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing",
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
    "vt": "http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes",
}
for _ns_prefix, _ns_uri in _OOXML_PREFIXED_NAMESPACES.items():
    _std_et.register_namespace(_ns_prefix, _ns_uri)

_XML_SERIALIZE_LOCK = threading.Lock()
_XML_SPACE_ATTR = "{http://www.w3.org/XML/1998/namespace}space"


def _serialize_ooxml(root: Any) -> bytes:
    """Thread-safe OOXML serializer preserving default namespaces (`<Types xmlns=...>`,
    `<Relationships xmlns=...>`, `<worksheet xmlns=...>`) without `ct:`/`pr:`/`ns0:` corruption."""
    root_ns = root.tag[1:].split("}", 1)[0] if isinstance(root.tag, str) and root.tag.startswith("{") else ""
    with _XML_SERIALIZE_LOCK:
        ns_map = getattr(_std_et, "_namespace_map", {})
        had_mapping = root_ns in ns_map
        prev_prefix = ns_map.get(root_ns)
        # If root_ns is NOT one of the explicitly prefixed namespaces (w:, p:, a:, c:, cp:), emit it as default xmlns="..."
        use_default = bool(root_ns) and not had_mapping
        try:
            if use_default:
                ns_map[root_ns] = ""
            return _std_et.tostring(root, encoding="utf-8", xml_declaration=True)
        finally:
            if use_default:
                if had_mapping and prev_prefix is not None:
                    ns_map[root_ns] = prev_prefix
                else:
                    ns_map.pop(root_ns, None)


MAX_UPLOAD_BYTES = 8 * 1024 * 1024  # 8 MB hard cap
MAX_ZIP_UNCOMPRESSED_BYTES = 32 * 1024 * 1024  # 32 MB cumulative uncompressed cap
MAX_ZIP_RATIO = 100.0
MAX_ZIP_MEMBERS = 2000
MAX_VAULT_SHEET_ANCHORS = 256
MAX_JSON_DEPTH = 64
MAX_EMBEDDING_DEPTH = 3
MAX_PDF_PAGES = 500
MAX_PDF_DECOMPRESSED_BYTES = 4 * 1024 * 1024
HEADER_SCAN_MAX_ROWS = 30

SUPPORTED_EXTENSIONS = {".txt", ".md", ".csv", ".json", ".docx", ".xlsx", ".pdf", ".pptx"}

_PURE_NUMBER_RE = re.compile(r"^\s*(-?\d+(?:,\d{3})*(?:\.\d+)?)\s*$")
_COL_REF_RE = re.compile(r"^([A-Za-z]+)(\d+)$")
_EXCEL_FORMULA_STR_RE = re.compile(r'"((?:[^"]|"")*)"')
_EXCEL_FORMULA_NUM_RE = re.compile(r"(?<![A-Za-z0-9_$!.])(\d+(?:\.\d+)?)(?![A-Za-z0-9_.%!])")
_EXCEL_SHEET_BAD_CHARS_RE = re.compile(r"[:\\/?*\[\]]")
_DEDUP_NUM_RE = re.compile(
    r"(?<![A-Za-z])\d+(?:,\d{3})*(?:\.\d+)?(?=\s*(?:[,，;\s%％亿元万美元欧元]|$))"
)

_CORE_PROP_TAGS = {"title", "subject", "creator", "keywords", "description", "lastModifiedBy"}
_APP_PROP_TEXT_TAGS = {"Company", "Manager", "Template", "HyperlinkBase", "lpstr", "lpwstr"}
_PDF_NAME_HEX_RE = re.compile(rb"#([0-9A-Fa-f]{2})")
_PDF_STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\n?endstream", re.DOTALL)
_PDF_HEX_STR_RE = re.compile(rb"<([0-9A-Fa-f\s]{2,4096})>")
_WINANSI_MOJIBAKE_RE = re.compile(r"[\u00c0-\u00ff][\u0080-\u00bf\u2018-\u203a\u0152-\u02dc]")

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
    "人数",
    "员工数",
    "数量",
    "天数",
    "账期",
)
_EXPLICIT_UNIT_HINTS = (
    "亿美元", "万美元", "亿欧元", "万欧元", "亿港元", "亿港币", "万港元", "万港币",
    "亿元", "万元", "元/w", "元/瓦", "分/w", "usd/w", "cny/w", "rmb/w", "美元", "欧元", "港币", "港元", "人民币",
)
_FIN_HEADER_UNITS = (
    ("亿美元", "亿美元"),
    ("万美元", "万美元"),
    ("亿欧元", "亿欧元"),
    ("万欧元", "万欧元"),
    ("亿港元", "亿港元"),
    ("亿港币", "亿港币"),
    ("万港元", "万港元"),
    ("万港币", "万港币"),
    ("亿元", "亿元"),
    ("万元", "万元"),
    ("元/w", "元/W"),
    ("元/瓦", "元/W"),
    ("分/w", "分/W"),
    ("分/瓦", "分/W"),
    ("单瓦", "元/W"),
    ("usd/w", "USD/W"),
    ("cny/w", "CNY/W"),
    ("rmb/w", "RMB/W"),
    ("美元", "美元"),
    ("usd", "美元"),
    ("欧元", "欧元"),
    ("eur", "欧元"),
    ("港币", "港币"),
    ("港元", "港元"),
    ("hkd", "港币"),
    ("亿", "亿元"),
    ("万", "万元"),
    ("人民币", "元"),
    ("营业收入", "亿元"),
    ("主营业务收入", "亿元"),
    ("营业成本", "亿元"),
    ("主营业务成本", "亿元"),
    ("净利润", "亿元"),
    ("净利", "亿元"),
    ("毛利额", "亿元"),
    ("毛利", "亿元"),
    ("销售额", "亿元"),
    ("销售收入", "亿元"),
    ("营业额", "亿元"),
    ("营收", "亿元"),
    ("收入", "亿元"),
    ("成本", "亿元"),
    ("利润", "亿元"),
    ("经营现金流", "亿元"),
    ("自由现金流", "亿元"),
    ("现金流", "亿元"),
    ("估值", "亿元"),
    ("总资产", "亿元"),
    ("净资产", "亿元"),
    ("总负债", "亿元"),
    ("负债", "亿元"),
    ("研发费用", "亿元"),
    ("管理费用", "亿元"),
    ("销售费用", "亿元"),
    ("财务费用", "亿元"),
    ("资本开支", "亿元"),
    ("总价", "万元"),
    ("总金额", "万元"),
    ("报价", "元/W"),
    ("底价", "元/W"),
    ("单价", "元/W"),
    ("合同额", "亿元"),
    ("金额", "万元"),
    ("预算", "万元"),
    ("revenue", "亿元"),
    ("net income", "亿元"),
    ("gross profit", "亿元"),
    ("operating profit", "亿元"),
    ("cash flow", "亿元"),
    ("cashflow", "亿元"),
    ("valuation", "亿元"),
    ("assets", "亿元"),
    ("liabilities", "亿元"),
    ("turnover", "亿元"),
    ("ebitda", "亿元"),
    ("capex", "亿元"),
    ("opex", "亿元"),
    ("cost", "亿元"),
    ("profit", "亿元"),
    ("price", "元/W"),
    ("budget", "万元"),
    ("amount", "万元"),
    ("salary", "万元"),
)

_BANNER_UNIT_RE = re.compile(
    r"(?:单位|unit|指标|科目|项目)\s*[：:（(]?\s*(亿美元|万美元|亿欧元|万欧元|亿元|万元|美元|欧元|港币|元/W|元/w|USD/W|CNY/W|RMB/W)"
    r"|[（(]\s*(亿美元|万美元|亿欧元|万欧元|亿元|万元|美元|欧元|港币|元/W|元/w|USD/W|CNY/W|RMB/W)\s*[）)]",
    re.IGNORECASE,
)

_JSON_FIN_KEY_RE = re.compile(
    r"(revenue|cost|profit|price|budget|amount|salary|sales|income|expense|spend|ebitda|turnover|rebate|payment|"
    r"cashflow|cash_flow|valuation|assets|liabilities|capex|opex|"
    r"营收|收入|成本|利润|毛利|净利|报价|底价|金额|预算|合同额|薪资|薪酬|工资|回款|返利|返点|折让|单价|支出|费用|销售额|现金流|估值|总资产|负债|总价)",
    re.IGNORECASE,
)
_JSON_IMMUNE_KEY_RE = re.compile(
    r"(?:^|_|-)(rate|ratio|percent|pct|count|qty|quantity|year|month|day|version|port|status|code|id|index|idx|flag|enabled)(?:$|_|-)"
    r"|(率|占比|%|％|年份|年度|编号|序号)",
    re.IGNORECASE,
)


class _EncryptedPDFError(ValueError):
    """Raised when an encrypted or hex-obfuscated /Encrypt PDF is encountered."""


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
    sheet_row_units: dict[str, dict[int, str]] = field(default_factory=dict)
    sheet_row_label_col: dict[str, str] = field(default_factory=dict)
    sheet_immune_cols: dict[str, set[str]] = field(default_factory=dict)
    preview_rows: list[str] = field(default_factory=list)
    all_family_values: list[tuple[str, float]] = field(default_factory=list)
    worksheet_parts: list[str] = field(default_factory=list)
    shared_strings_part: str | None = None
    workbook_part: str | None = None
    workbook_rels_part: str | None = None
    calc_chain_part: str | None = None
    content_types_part: str | None = None
    comment_parts: list[str] = field(default_factory=list)
    threaded_comment_parts: list[str] = field(default_factory=list)
    person_parts: list[str] = field(default_factory=list)
    drawing_parts: list[str] = field(default_factory=list)
    chart_parts: list[str] = field(default_factory=list)
    pivot_def_parts: list[str] = field(default_factory=list)
    pivot_rec_parts: list[str] = field(default_factory=list)
    rels_parts: list[str] = field(default_factory=list)
    core_props_part: str | None = None
    custom_props_part: str | None = None
    app_props_part: str | None = None
    embedding_parts: list[str] = field(default_factory=list)
    media_parts: list[str] = field(default_factory=list)


@dataclass
class _OoxmlPackageMeta:
    norm_to_actual: dict[str, str] = field(default_factory=dict)
    content_types: dict[str, str] = field(default_factory=dict)
    content_types_part: str | None = None
    embedding_parts: list[str] = field(default_factory=list)
    media_parts: list[str] = field(default_factory=list)
    rels_parts: list[str] = field(default_factory=list)
    core_props_part: str | None = None
    custom_props_part: str | None = None
    app_props_part: str | None = None


def _norm_zip_path(name: str) -> str:
    return name.replace("\\", "/").lstrip("/").lower()


def _col_index_to_letter(idx: int) -> str:
    """Convert 1-based Excel column index to column letter (1->'A', 26->'Z', 27->'AA')."""
    if idx <= 0:
        return "A"
    out: list[str] = []
    n = idx
    while n > 0:
        n, rem = divmod(n - 1, 26)
        out.append(chr(ord("A") + rem))
    return "".join(reversed(out))


def _col_letter_to_index(col: str) -> int:
    """Convert Excel column letter(s) to 1-based index ('A'->1, 'AA'->27)."""
    acc = 0
    for ch in col.upper():
        if "A" <= ch <= "Z":
            acc = acc * 26 + (ord(ch) - ord("A") + 1)
    return acc


def _decode_text_bytes(raw: bytes) -> str:
    """Decode text bytes prioritizing UTF-32/UTF-16/UTF-8 BOMs before UTF-8/GB18030 fallback."""
    if not raw:
        return ""
    if raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        try:
            return raw.decode("utf-32")
        except UnicodeDecodeError:
            pass
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return raw.decode("utf-16")
        except UnicodeDecodeError:
            pass
    if raw.startswith(b"\xef\xbb\xbf"):
        try:
            return raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            pass

    sample = raw[:256]
    if len(sample) >= 8 and len(raw) % 2 == 0 and b"\x00" in sample:
        even_zeros = sum(1 for i in range(0, len(sample), 2) if sample[i] == 0)
        odd_zeros = sum(1 for i in range(1, len(sample), 2) if sample[i] == 0)
        half = len(sample) // 2
        if odd_zeros >= max(3, half // 3) and even_zeros < odd_zeros // 2:
            try:
                return raw.decode("utf-16-le")
            except UnicodeDecodeError:
                pass
        if even_zeros >= max(3, half // 3) and odd_zeros < even_zeros // 2:
            try:
                return raw.decode("utf-16-be")
            except UnicodeDecodeError:
                pass

    for enc in ("utf-8-sig", "utf-8", "gb18030", "gbk"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def _cloaked_name(filename: str, force_ext: str | None = None) -> str:
    p = Path(filename or "document.txt")
    stem = re.sub(r"[^\w.\-\u4e00-\u9fff]+", "_", p.stem).strip("_") or "document"
    ext = force_ext if force_ext is not None else (p.suffix.lower() if p.suffix else ".txt")
    return f"{stem}_prism_cloaked{ext}"


def _is_immune_header(header: str) -> bool:
    h = header.strip().lower()
    if not h:
        return False
    return any(imm in h for imm in _IMMUNE_HEADER_HINTS)


def _infer_header_unit(header: str) -> str | None:
    """Detect whether a spreadsheet column header or row metric label denotes a linear financial quantity."""
    h = header.strip().lower()
    if not h:
        return None
    if any(imm in h for imm in _IMMUNE_HEADER_HINTS):
        return None
    for kw, unit in _FIN_HEADER_UNITS:
        if kw in h:
            return unit
    return None


def _infer_banner_unit(text: str) -> str | None:
    m = _BANNER_UNIT_RE.search(text or "")
    if not m:
        return None
    raw_u = m.group(1) or m.group(2) or ""
    if not raw_u:
        return None
    if raw_u.lower() == "元/w":
        return "元/W"
    if raw_u.lower() == "usd/w":
        return "USD/W"
    if raw_u.lower() == "cny/w":
        return "CNY/W"
    if raw_u.lower() == "rmb/w":
        return "RMB/W"
    return raw_u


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
    if any(
        w in kl
        for w in ("revenue", "cost", "profit", "cashflow", "valuation", "assets", "liabilities", "营收", "收入", "成本", "利润", "毛利", "净利", "合同额", "现金流", "估值", "资产", "负债")
    ):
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
    spec = lookup_unit_spec(unit) or UNIT_SPECS.get(unit, ("CNY", 1.0))
    family, mult = spec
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


def _make_fail_closed_block(
    *,
    filename: str,
    ext: str,
    policy: RuntimePolicy,
    mode_override: PolicyMode | None,
    risk_category: str,
    reason: str,
    preview_orig: str,
    preview_cloaked: str,
    content_type: str = "application/octet-stream",
    segments_scanned: int = 0,
    elapsed_ms: float = 0.1,
) -> DocumentCloakOutput:
    req_id = f"pg_{uuid.uuid4().hex[:12]}"
    block_res = InspectResult(
        request_id=req_id,
        mode=mode_override or policy.mode,
        action="BLOCK",
        risk_category=risk_category,
        confidence=0.99,
        l1_short_circuit=True,
        hits=[
            HitSpan(
                start=0,
                end=min(len(filename), 32),
                text=filename[:32],
                category=risk_category,
                source="L1_ENTROPY",
                detail=reason,
                locked=True,
            )
        ],
        latency=LatencyBreakdown(l1_ms=elapsed_ms, total_detect_ms=elapsed_ms),
        reason=reason,
        safe_reason=reason,
    )
    return DocumentCloakOutput(
        action="BLOCK",
        filename=filename,
        cloaked_filename=_cloaked_name(filename),
        file_format=ext.lstrip(".") or "bin",
        segments_scanned=segments_scanned,
        inspect_result=block_res,
        preview_original=preview_orig,
        preview_cloaked=preview_cloaked,
        cloaked_bytes=b"",
        content_type=content_type,
    )


def encode_cloaked_download_b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")
