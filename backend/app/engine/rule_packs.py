"""Declarative Domain Rule Pack Loader & Runtime Hot-Reload Store (`packs/*.yaml` / `packs/*.json`).

Decouples industry-specific process terms (monocrystalline silicon pulling, wafering,
JinkoSolar HOT/TOPCon cell, 0BB module & ESS), public physical-constant whitelists,
financial/compliance cues, and long-document lexical risk cues from the generic PrismGuard
gateway engine, with runtime YAML/JSON overlay hot-reload for the Web Console & Admin API.
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

logger = logging.getLogger("prismguard.rule_packs")

PACKS_DIR = Path(__file__).resolve().parent / "packs"
DEFAULT_PACK_ID = "pv_semiconductor"
_PACK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_MAX_RULE_PACK_BYTES = 512 * 1024

_LIST_KEYS: tuple[str, ...] = (
    "process_context_cn_regex_terms",
    "public_optical_wavelength_vals",
    "public_foundry_node_vals",
    "internal_finance_en_terms",
    "lexical_risk_cues",
)
_ALLOWED_TOP_KEYS: frozenset[str] = frozenset(
    {
        "pack_id",
        "version",
        "description",
        "mode",
        "process_context_cn_regex_terms",
        "process_context_en_terms",
        "public_optical_wavelength_vals",
        "public_foundry_node_vals",
        "internal_finance_en_terms",
        "doc_cn_tags",
        "en_ctx_tags",
        "lexical_risk_cues",
    }
)

SAMPLE_OVERLAY_YAML = """# 自定义 YAML 规则包扩展模板（mode: extend 增量追加 | replace 按段替换）
pack_id: jinko_crystal_custom
mode: extend
description: 晶科拉晶/切片与特种工艺自定义增量规则

process_context_cn_regex_terms:
  - "超导磁场拉晶"
  - "双层涂层坩埚"
  - "低氧超长棒"

process_context_en_terms:
  - ["superconducting mcz", true]
  - ["low-oxygen ingot", true]

doc_cn_tags:
  proc:
    - "超导磁场拉晶"
    - "双层涂层坩埚"
    - "低氧超长棒"
  fin_cn:
    - "基地直供底价"
    - "长协阶梯返利"

lexical_risk_cues:
  - "超导磁场拉晶"
  - "低氧超长棒"
  - "基地直供底价"
"""


@dataclass(frozen=True)
class DomainRulePack:
    """Immutable merged domain rule pack compiled once at engine startup or on runtime reload."""

    pack_ids: tuple[str, ...]
    process_context_cn_regex_terms: tuple[str, ...]
    process_context_en_terms: tuple[tuple[str, bool], ...]
    public_optical_wavelength_vals: frozenset[str]
    public_foundry_node_vals: frozenset[str]
    internal_finance_en_terms: tuple[str, ...]
    doc_cn_tags: dict[str, tuple[str, ...]]
    en_ctx_tags: tuple[tuple[str, str], ...]
    lexical_risk_cues: tuple[str, ...]


_RUNTIME_LOCK = threading.RLock()
_RUNTIME_OVERLAYS: list[dict[str, Any]] = []
_RUNTIME_LOADED_FROM_DISK: bool = False
_RUNTIME_CACHED_PACK: DomainRulePack | None = None


def _overlay_store_path() -> Path | None:
    env_p = os.environ.get("PRISM_RULE_PACK_OVERLAY_STORE", "").strip()
    if env_p:
        return Path(env_p)
    try:
        from app.config import DATA_DIR

        return DATA_DIR / "rule_pack_overlays.json"
    except Exception:
        return None


def _load_yaml_module() -> Any:
    try:
        import yaml  # type: ignore[import-untyped]

        return yaml
    except ImportError as exc:
        raise RuntimeError(
            "PyYAML is not installed (install pyyaml>=6.0 or use .json rule packs)."
        ) from exc


def parse_rule_pack_text(raw_text: str, *, filename: str = "overlay.yaml") -> dict[str, Any]:
    """Parse and strictly validate a YAML or JSON rule pack payload."""
    text = (raw_text or "").strip()
    if not text:
        raise ValueError("Rule pack content cannot be empty")
    if len(text.encode("utf-8")) > _MAX_RULE_PACK_BYTES:
        raise ValueError("Rule pack exceeds 512 KB safety limit")

    suf = Path(filename).suffix.lower()
    if suf == ".json":
        data = json.loads(text)
    else:
        yaml = _load_yaml_module()
        data = yaml.safe_load(text)

    if not isinstance(data, dict):
        raise ValueError("Rule pack must deserialize to a YAML/JSON mapping object")

    unknown = [k for k in data if str(k) not in _ALLOWED_TOP_KEYS]
    if unknown:
        raise ValueError(f"Unsupported rule pack keys: {', '.join(str(k) for k in unknown[:5])}")

    mode = str(data.get("mode") or "extend").strip().lower()
    if mode not in {"extend", "replace"}:
        raise ValueError(f"Invalid rule pack mode {mode!r}; expected 'extend' or 'replace'")

    raw_id = str(data.get("pack_id") or Path(filename).stem or "custom_overlay").strip()
    if not _PACK_ID_RE.fullmatch(raw_id) or raw_id == DEFAULT_PACK_ID:
        raise ValueError(
            f"Invalid pack_id {raw_id!r}; use [A-Za-z0-9_.-]{{1,64}} and avoid reserved '{DEFAULT_PACK_ID}'"
        )

    _validate_pack_sections(data)
    normalized = dict(data)
    normalized["pack_id"] = raw_id
    normalized["mode"] = mode
    return normalized


def _validate_pack_sections(data: dict[str, Any]) -> None:
    for key in _LIST_KEYS:
        if key in data and data[key] is not None:
            if not isinstance(data[key], list):
                raise ValueError(f"Section '{key}' must be a list of strings")
            for item in data[key]:
                if not isinstance(item, str) or not item.strip():
                    raise ValueError(f"Section '{key}' items must be non-empty strings")

    for term in data.get("process_context_cn_regex_terms") or []:
        try:
            re.compile(str(term))
        except re.error as exc:
            raise ValueError(f"Invalid regex in process_context_cn_regex_terms ({term!r}): {exc}") from exc

    if "process_context_en_terms" in data and data["process_context_en_terms"] is not None:
        raw_en = data["process_context_en_terms"]
        if not isinstance(raw_en, list):
            raise ValueError("Section 'process_context_en_terms' must be a list of [term, require_boundary] pairs")
        for pair in raw_en:
            if not isinstance(pair, (list, tuple)) or len(pair) != 2 or not str(pair[0]).strip():
                raise ValueError("Each item in 'process_context_en_terms' must be [term_string, bool]")

    if "en_ctx_tags" in data and data["en_ctx_tags"] is not None:
        raw_ctx = data["en_ctx_tags"]
        if not isinstance(raw_ctx, list):
            raise ValueError("Section 'en_ctx_tags' must be a list of [keyword, tag] pairs")
        for pair in raw_ctx:
            if not isinstance(pair, (list, tuple)) or len(pair) != 2 or not str(pair[0]).strip():
                raise ValueError("Each item in 'en_ctx_tags' must be [keyword, tag]")

    if "doc_cn_tags" in data and data["doc_cn_tags"] is not None:
        tags = data["doc_cn_tags"]
        if not isinstance(tags, dict):
            raise ValueError("Section 'doc_cn_tags' must be a mapping of tag -> list[str]")
        for tag_k, words in tags.items():
            if not isinstance(words, list):
                raise ValueError(f"doc_cn_tags.{tag_k} must be a list of strings")


def _load_raw_pack_file(path: Path) -> dict[str, Any]:
    raw_text = path.read_text(encoding="utf-8")
    suf = path.suffix.lower()
    if suf in {".yaml", ".yml"}:
        yaml = _load_yaml_module()
        data = yaml.safe_load(raw_text)
    else:
        data = json.loads(raw_text)
    if not isinstance(data, dict):
        raise ValueError(f"Rule pack {path} must deserialize to a JSON/YAML object")
    return data


def _resolve_pack_path(spec: str) -> Path:
    s = spec.strip()
    cand = Path(s)
    if cand.is_file():
        return cand.resolve()
    for ext in ("", ".yaml", ".yml", ".json"):
        built = PACKS_DIR / f"{s}{ext}"
        if built.is_file():
            return built.resolve()
    raise FileNotFoundError(f"Rule pack not found: {spec!r} (checked path and {PACKS_DIR})")


def _resolve_default_pack_path() -> Path:
    """Resolve built-in default pack preferring declarative YAML (`.yaml`/`.yml`) over `.json`."""
    for ext in (".yaml", ".yml", ".json"):
        cand = PACKS_DIR / f"{DEFAULT_PACK_ID}{ext}"
        if cand.is_file():
            return cand
    raise FileNotFoundError(f"Default rule pack {DEFAULT_PACK_ID!r} not found under {PACKS_DIR}")


def _dedup_str_list(items: list[str]) -> list[str]:
    return list(dict.fromkeys(str(x) for x in items if str(x)))


def _merge_pack_dicts(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    """Merge an overlay rule pack onto `base` (`mode: 'extend'` by default, or `'replace'` per section)."""
    mode = str(overlay.get("mode") or "extend").strip().lower()
    merged = dict(base)

    for list_key in _LIST_KEYS:
        if list_key not in overlay:
            continue
        ov_vals = [str(x) for x in (overlay.get(list_key) or [])]
        merged[list_key] = (
            _dedup_str_list(ov_vals)
            if mode == "replace"
            else _dedup_str_list(list(merged.get(list_key) or []) + ov_vals)
        )

    if "process_context_en_terms" in overlay:
        ov_pairs = [(str(p[0]).lower(), bool(p[1])) for p in (overlay.get("process_context_en_terms") or [])]
        if mode == "replace":
            merged["process_context_en_terms"] = ov_pairs
        else:
            seen_en = {str(p[0]).lower(): bool(p[1]) for p in (merged.get("process_context_en_terms") or [])}
            for term, req_b in ov_pairs:
                seen_en[term] = req_b
            merged["process_context_en_terms"] = list(seen_en.items())

    if "en_ctx_tags" in overlay:
        ov_ctx = [(str(p[0]).lower(), str(p[1])) for p in (overlay.get("en_ctx_tags") or [])]
        if mode == "replace":
            merged["en_ctx_tags"] = ov_ctx
        else:
            seen_ctx = list(merged.get("en_ctx_tags") or [])
            existing_set = {(str(p[0]).lower(), str(p[1])) for p in seen_ctx}
            for pair in ov_ctx:
                if pair not in existing_set:
                    seen_ctx.append(pair)
                    existing_set.add(pair)
            merged["en_ctx_tags"] = seen_ctx

    if "doc_cn_tags" in overlay:
        ov_tags = overlay.get("doc_cn_tags") or {}
        cur_tags: dict[str, list[str]] = {k: list(v) for k, v in (merged.get("doc_cn_tags") or {}).items()}
        for tag, words in ov_tags.items():
            w_list = [str(w) for w in (words or [])]
            cur_tags[tag] = (
                _dedup_str_list(w_list)
                if (mode == "replace" or tag not in cur_tags)
                else _dedup_str_list(cur_tags[tag] + w_list)
            )
        merged["doc_cn_tags"] = cur_tags

    return merged


def _build_domain_pack(merged: dict[str, Any], loaded_ids: list[str]) -> DomainRulePack:
    return DomainRulePack(
        pack_ids=tuple(loaded_ids),
        process_context_cn_regex_terms=tuple(str(x) for x in merged.get("process_context_cn_regex_terms", [])),
        process_context_en_terms=tuple(
            (str(p[0]), bool(p[1])) for p in merged.get("process_context_en_terms", [])
        ),
        public_optical_wavelength_vals=frozenset(
            str(x) for x in merged.get("public_optical_wavelength_vals", [])
        ),
        public_foundry_node_vals=frozenset(
            str(x) for x in merged.get("public_foundry_node_vals", [])
        ),
        internal_finance_en_terms=tuple(str(x) for x in merged.get("internal_finance_en_terms", [])),
        doc_cn_tags={
            str(k): tuple(str(w) for w in (v or []))
            for k, v in (merged.get("doc_cn_tags") or {}).items()
        },
        en_ctx_tags=tuple((str(p[0]), str(p[1])) for p in merged.get("en_ctx_tags", [])),
        lexical_risk_cues=tuple(str(x) for x in merged.get("lexical_risk_cues", [])),
    )


def load_rule_pack(
    extra_specs: tuple[str, ...] = (),
    *,
    runtime_overlays: list[dict[str, Any]] | None = None,
) -> DomainRulePack:
    """Load the built-in `pv_semiconductor` default YAML/JSON pack plus env & runtime overlays."""
    base_path = _resolve_default_pack_path()
    merged = _load_raw_pack_file(base_path)
    loaded_ids: list[str] = [str(merged.get("pack_id") or DEFAULT_PACK_ID)]

    for raw_spec in extra_specs:
        spec = raw_spec.strip()
        if not spec or spec == DEFAULT_PACK_ID:
            continue
        ov_path = _resolve_pack_path(spec)
        ov_data = _load_raw_pack_file(ov_path)
        merged = _merge_pack_dicts(merged, ov_data)
        loaded_ids.append(str(ov_data.get("pack_id") or ov_path.stem))

    for ov_item in runtime_overlays or ():
        rt_data = ov_item.get("parsed")
        if isinstance(rt_data, dict):
            merged = _merge_pack_dicts(merged, rt_data)
            pid = str(rt_data.get("pack_id") or ov_item.get("pack_id") or "custom_overlay")
            if pid not in loaded_ids:
                loaded_ids.append(pid)

    return _build_domain_pack(merged, loaded_ids)


def _ensure_disk_overlays_loaded_locked() -> None:
    global _RUNTIME_LOADED_FROM_DISK, _RUNTIME_OVERLAYS
    if _RUNTIME_LOADED_FROM_DISK:
        return
    _RUNTIME_LOADED_FROM_DISK = True
    store = _overlay_store_path()
    if store is None or not store.is_file():
        return
    try:
        raw = json.loads(store.read_text(encoding="utf-8"))
        if isinstance(raw, list):
            loaded: list[dict[str, Any]] = []
            for item in raw:
                if not isinstance(item, dict) or not isinstance(item.get("yaml_text"), str):
                    continue
                fname = str(item.get("filename") or "overlay.yaml")
                parsed = parse_rule_pack_text(item["yaml_text"], filename=fname)
                loaded.append(
                    {
                        "pack_id": parsed["pack_id"],
                        "filename": fname,
                        "mode": parsed["mode"],
                        "description": str(parsed.get("description") or ""),
                        "yaml_text": item["yaml_text"],
                        "added_at": str(item.get("added_at") or ""),
                        "parsed": parsed,
                    }
                )
            _RUNTIME_OVERLAYS = loaded
    except Exception as exc:
        logger.warning("Failed to load persisted rule pack overlays from %s: %s", store, exc)


def _persist_overlays_locked() -> None:
    store = _overlay_store_path()
    if store is None:
        return
    try:
        store.parent.mkdir(parents=True, exist_ok=True)
        serializable = [
            {
                "pack_id": o["pack_id"],
                "filename": o["filename"],
                "mode": o["mode"],
                "description": o.get("description", ""),
                "yaml_text": o["yaml_text"],
                "added_at": o.get("added_at", ""),
            }
            for o in _RUNTIME_OVERLAYS
        ]
        tmp = store.with_suffix(".tmp")
        tmp.write_text(json.dumps(serializable, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(store)
    except OSError as exc:
        logger.warning("Could not persist rule pack overlays to %s: %s", store, exc)


@lru_cache(maxsize=4)
def _cached_rule_pack(env_spec: str) -> DomainRulePack:
    specs = tuple(x.strip() for x in env_spec.split(",") if x.strip())
    return load_rule_pack(specs)


def get_active_rule_pack() -> DomainRulePack:
    """Return the active merged `DomainRulePack` (base YAML + `PRISM_RULE_PACKS` + runtime overlays)."""
    global _RUNTIME_CACHED_PACK
    env_spec = os.environ.get("PRISM_RULE_PACKS", "").strip()
    with _RUNTIME_LOCK:
        _ensure_disk_overlays_loaded_locked()
        if not _RUNTIME_OVERLAYS:
            return _cached_rule_pack(env_spec)
        if _RUNTIME_CACHED_PACK is None:
            specs = tuple(x.strip() for x in env_spec.split(",") if x.strip())
            _RUNTIME_CACHED_PACK = load_rule_pack(specs, runtime_overlays=_RUNTIME_OVERLAYS)
        return _RUNTIME_CACHED_PACK


def reload_rule_pack_consumers(pack: DomainRulePack, decision_engine: Any = None) -> float:
    """Hot-reload L1 scanner, L2 lexical prefilter, and decision inspect cache with `pack`."""
    t0 = time.perf_counter()
    from app.engine import l1_scanner, l2_semantic

    l1_scanner.apply_rule_pack(pack)
    l2_semantic.apply_rule_pack(pack)
    if decision_engine is not None:
        clear_fn = getattr(decision_engine, "clear_cache", None)
        if callable(clear_fn):
            clear_fn()
    return round((time.perf_counter() - t0) * 1000.0, 3)


def apply_runtime_overlay(
    raw_text: str,
    *,
    filename: str = "overlay.yaml",
    decision_engine: Any = None,
) -> tuple[DomainRulePack, dict[str, Any], float]:
    """Validate, upsert, persist, and hot-reload a runtime YAML/JSON overlay rule pack."""
    global _RUNTIME_CACHED_PACK
    parsed = parse_rule_pack_text(raw_text, filename=filename)
    entry = {
        "pack_id": parsed["pack_id"],
        "filename": Path(filename).name or f"{parsed['pack_id']}.yaml",
        "mode": parsed["mode"],
        "description": str(parsed.get("description") or ""),
        "yaml_text": raw_text.strip(),
        "added_at": datetime.now(timezone.utc).isoformat(),
        "parsed": parsed,
    }
    with _RUNTIME_LOCK:
        _ensure_disk_overlays_loaded_locked()
        _RUNTIME_OVERLAYS[:] = [o for o in _RUNTIME_OVERLAYS if o["pack_id"] != entry["pack_id"]]
        _RUNTIME_OVERLAYS.append(entry)
        _RUNTIME_CACHED_PACK = None
        _persist_overlays_locked()
        pack = get_active_rule_pack()
    reload_ms = reload_rule_pack_consumers(pack, decision_engine=decision_engine)
    meta = {k: v for k, v in entry.items() if k != "parsed"}
    return pack, meta, reload_ms


def remove_runtime_overlay(pack_id: str, *, decision_engine: Any = None) -> tuple[DomainRulePack, bool, float]:
    """Remove a single runtime YAML overlay by `pack_id` and hot-reload engine consumers."""
    global _RUNTIME_CACHED_PACK
    target = (pack_id or "").strip()
    with _RUNTIME_LOCK:
        _ensure_disk_overlays_loaded_locked()
        before = len(_RUNTIME_OVERLAYS)
        _RUNTIME_OVERLAYS[:] = [o for o in _RUNTIME_OVERLAYS if o["pack_id"] != target]
        removed = len(_RUNTIME_OVERLAYS) < before
        _RUNTIME_CACHED_PACK = None
        if removed:
            _persist_overlays_locked()
        pack = get_active_rule_pack()
    reload_ms = reload_rule_pack_consumers(pack, decision_engine=decision_engine)
    return pack, removed, reload_ms


def clear_runtime_overlays(*, decision_engine: Any = None) -> tuple[DomainRulePack, float]:
    """Clear all runtime overlays and restore the default `pv_semiconductor.yaml` rule pack."""
    global _RUNTIME_CACHED_PACK
    with _RUNTIME_LOCK:
        _ensure_disk_overlays_loaded_locked()
        _RUNTIME_OVERLAYS.clear()
        _RUNTIME_CACHED_PACK = None
        _persist_overlays_locked()
        pack = get_active_rule_pack()
    reload_ms = reload_rule_pack_consumers(pack, decision_engine=decision_engine)
    return pack, reload_ms


def get_rule_pack_snapshot() -> dict[str, Any]:
    """Return structured rule-pack status, counts, YAML source, and active overlays for the Console."""
    pack = get_active_rule_pack()
    base_path = _resolve_default_pack_path()
    default_yaml = base_path.read_text(encoding="utf-8")
    with _RUNTIME_LOCK:
        _ensure_disk_overlays_loaded_locked()
        overlays_out = [
            {
                "pack_id": o["pack_id"],
                "filename": o["filename"],
                "mode": o["mode"],
                "description": o.get("description", ""),
                "yaml_text": o["yaml_text"],
                "added_at": o.get("added_at", ""),
            }
            for o in _RUNTIME_OVERLAYS
        ]
    return {
        "pack_ids": list(pack.pack_ids),
        "default_pack_file": base_path.name,
        "default_yaml_source": default_yaml,
        "active_overlays": overlays_out,
        "counts": {
            "process_cn": len(pack.process_context_cn_regex_terms),
            "process_en": len(pack.process_context_en_terms),
            "finance_cn": len(pack.doc_cn_tags.get("fin_cn", ())),
            "finance_en": len(pack.internal_finance_en_terms),
            "lexical_cues": len(pack.lexical_risk_cues),
            "pub_rep": len(pack.doc_cn_tags.get("pub_rep", ())),
            "pub_fin": len(pack.doc_cn_tags.get("pub_fin", ())),
            "en_ctx_tags": len(pack.en_ctx_tags),
        },
        "sections": {
            "process_context_cn_regex_terms": list(pack.process_context_cn_regex_terms),
            "process_context_en_terms": [[t, b] for t, b in pack.process_context_en_terms],
            "internal_finance_en_terms": list(pack.internal_finance_en_terms),
            "fin_cn": list(pack.doc_cn_tags.get("fin_cn", ())),
            "pub_rep": list(pack.doc_cn_tags.get("pub_rep", ())),
            "pub_fin": list(pack.doc_cn_tags.get("pub_fin", ())),
            "lexical_risk_cues": list(pack.lexical_risk_cues),
        },
        "sample_overlay_yaml": SAMPLE_OVERLAY_YAML,
    }
