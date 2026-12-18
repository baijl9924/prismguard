"""Export real repository YAML rule pack, default KB, public entities, and verified benchmark JSONs
into `frontend/public/static-data/` (and optionally demo video) for the GitHub Pages interactive showcase.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))

from app.engine.kb_store import DEFAULT_KB_ENTRIES  # noqa: E402
from app.engine.public_entities import _PUBLIC_ENTITIES_RAW  # noqa: E402
from app.engine.rule_packs import get_active_rule_pack, get_rule_pack_snapshot  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Export static data bundle for GitHub Pages build.")
    parser.add_argument(
        "--with-demo-video",
        action="store_true",
        help="Also copy demo/PrismGuard_V40_Demo.mp4 into frontend/public/demo/",
    )
    args = parser.parse_args()

    out_dir = ROOT / "frontend" / "public" / "static-data"
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Export compiled YAML rule pack (`backend/app/engine/packs/pv_semiconductor.yaml`) + full YAML source
    pack = get_active_rule_pack()
    snap = get_rule_pack_snapshot()
    pack_payload = {
        "pack_ids": list(pack.pack_ids),
        "default_pack_file": snap["default_pack_file"],
        "default_yaml_source": snap["default_yaml_source"],
        "sample_overlay_yaml": snap["sample_overlay_yaml"],
        "process_context_cn_regex_terms": list(pack.process_context_cn_regex_terms),
        "process_context_en_terms": [[t, b] for t, b in pack.process_context_en_terms],
        "public_optical_wavelength_vals": sorted(pack.public_optical_wavelength_vals),
        "public_foundry_node_vals": sorted(pack.public_foundry_node_vals),
        "internal_finance_en_terms": list(pack.internal_finance_en_terms),
        "doc_cn_tags": {k: list(v) for k, v in pack.doc_cn_tags.items()},
        "en_ctx_tags": [[k, tag] for k, tag in pack.en_ctx_tags],
        "lexical_risk_cues": list(pack.lexical_risk_cues),
    }
    (out_dir / "rule_pack.json").write_text(
        json.dumps(pack_payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    # 2. Export default Knowledge Base entries
    kb_entries = [
        {
            "id": f"kb_{idx + 1:03d}",
            "category": e["category"],
            "text": e["text"],
            "note": e.get("note", ""),
        }
        for idx, e in enumerate(DEFAULT_KB_ENTRIES)
    ]
    (out_dir / "kb_entries.json").write_text(
        json.dumps({"entries": kb_entries}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    # 3. Export public entity allowlist
    pub_entities = list(dict.fromkeys(_PUBLIC_ENTITIES_RAW))
    (out_dir / "public_entities.json").write_text(
        json.dumps({"entities": pub_entities, "custom_entities": [], "total": len(pub_entities)}, ensure_ascii=False),
        encoding="utf-8",
    )

    # 4. Copy real repository benchmark evidence JSONs
    bench_map = {
        "benchmark_latest.json": ROOT / "benchmarks" / "report_latest.json",
        "benchmark_thirdparty.json": ROOT / "benchmarks" / "real_web_thirdparty_eval.json",
        "benchmark_pv_blind.json": ROOT / "benchmarks" / "pv_independent_blind_eval.json",
        "benchmark_live_proof.json": ROOT / "benchmarks" / "live_llm_conformal_proof.json",
        "benchmark_round6_vs_ds.json": ROOT / "benchmarks" / "round6_fresh_web_vs_ds_eval.json",
        "benchmark_http_e2e.json": ROOT / "benchmarks" / "http_e2e_bench_latest.json",
    }
    for dst_name, src_path in bench_map.items():
        if src_path.is_file():
            shutil.copy2(src_path, out_dir / dst_name)
        else:
            print(f"[warn] Missing optional benchmark file: {src_path}")

    # 5. Optionally copy official MP4 demo video
    if args.with_demo_video:
        demo_src = ROOT / "demo" / "PrismGuard_V40_Demo.mp4"
        if demo_src.is_file():
            demo_dir = ROOT / "frontend" / "public" / "demo"
            demo_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(demo_src, demo_dir / "prismguard-v40-demo.mp4")
            print(f"Copied demo video ({demo_src.stat().st_size / (1024 * 1024):.1f} MB)")

    print(
        f"Exported GitHub Pages static bundle to {out_dir}: "
        f"pack={pack.pack_ids} ({len(pack.process_context_cn_regex_terms)} CN / "
        f"{len(pack.process_context_en_terms)} EN), kb={len(kb_entries)}, pub_entities={len(pub_entities)}"
    )


if __name__ == "__main__":
    main()
