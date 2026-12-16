"""Declarative Domain Rule Pack Loader (`packs/*.yaml` / `packs/*.json` + optional overlays via `PRISM_RULE_PACKS`).

Decouples industry-specific process terms (monocrystalline silicon pulling, wafering,
JinkoSolar HOT/TOPCon cell, 0BB module & ESS), public physical-constant whitelists,
financial/compliance cues, and long-document lexical risk cues from the generic PrismGuard
gateway engine.
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

logger = logging.getLogger("prismguard.rule_packs")

PACKS_DIR = Path(__file__).resolve().parent / "packs"
DEFAULT_PACK_ID = "pv_semiconductor"


@dataclass(frozen=True)
class DomainRulePack:
    """Immutable merged domain rule pack compiled once at engine startup."""

    pack_ids: tuple[str, ...]
    process_context_cn_regex_terms: tuple[str, ...]
    process_context_en_terms: tuple[tuple[str, bool], ...]
    public_optical_wavelength_vals: frozenset[str]
    public_foundry_node_vals: frozenset[str]
    internal_finance_en_terms: tuple[str, ...]
    doc_cn_tags: dict[str, tuple[str, ...]]
    en_ctx_tags: tuple[tuple[str, str], ...]
    lexical_risk_cues: tuple[str, ...]


def _load_raw_pack_file(path: Path) -> dict[str, Any]:
    raw_text = path.read_text(encoding="utf-8")
    suf = path.suffix.lower()
    if suf in {".yaml", ".yml"}:
        try:
            import yaml  # type: ignore[import-untyped]
        except ImportError as exc:
            raise RuntimeError(
                f"Cannot load YAML rule pack {path}: PyYAML is not installed (use .json or install pyyaml)."
            ) from exc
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

    for list_key in (
        "process_context_cn_regex_terms",
        "public_optical_wavelength_vals",
        "public_foundry_node_vals",
        "internal_finance_en_terms",
        "lexical_risk_cues",
    ):
        if list_key not in overlay:
            continue
        ov_vals = [str(x) for x in (overlay.get(list_key) or [])]
        if mode == "replace":
            merged[list_key] = _dedup_str_list(ov_vals)
        else:
            merged[list_key] = _dedup_str_list(list(merged.get(list_key) or []) + ov_vals)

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
        cur_tags: dict[str, list[str]] = {
            k: list(v) for k, v in (merged.get("doc_cn_tags") or {}).items()
        }
        for tag, words in ov_tags.items():
            w_list = [str(w) for w in (words or [])]
            if mode == "replace" or tag not in cur_tags:
                cur_tags[tag] = _dedup_str_list(w_list)
            else:
                cur_tags[tag] = _dedup_str_list(cur_tags[tag] + w_list)
        merged["doc_cn_tags"] = cur_tags

    return merged


def load_rule_pack(extra_specs: tuple[str, ...] = ()) -> DomainRulePack:
    """Load the built-in `pv_semiconductor` default YAML/JSON pack plus any optional industry overlays."""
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


@lru_cache(maxsize=4)
def _cached_rule_pack(env_spec: str) -> DomainRulePack:
    specs = tuple(x.strip() for x in env_spec.split(",") if x.strip())
    return load_rule_pack(specs)


def get_active_rule_pack() -> DomainRulePack:
    """Return the active merged `DomainRulePack` (cached by `PRISM_RULE_PACKS`)."""
    env_spec = os.environ.get("PRISM_RULE_PACKS", "").strip()
    return _cached_rule_pack(env_spec)
