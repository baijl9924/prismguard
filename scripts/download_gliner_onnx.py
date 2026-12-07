"""Optional one-command bootstrapper to download & export GLiNER-Multi-PII ONNX locally.

Usage:
    python scripts/download_gliner_onnx.py
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = REPO_ROOT / "models" / "gliner-multi-pii-onnx"


def main() -> None:
    try:
        from huggingface_hub import snapshot_download
    except ImportError:
        print("请先安装 huggingface_hub 与 gliner: uv pip install gliner onnxruntime huggingface_hub")
        sys.exit(1)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    repo_id = "urchade/gliner_multi_pii-v1"
    print(f"[PrismGuard] Downloading {repo_id} -> {OUT_DIR} ...")
    snapshot_download(repo_id=repo_id, local_dir=str(OUT_DIR))

    # Materialize ONNX weights locally so OpenSourceNEREngine loads via ONNXRuntime (not heavy PyTorch)
    if not any(OUT_DIR.glob("*.onnx")):
        try:
            from gliner import GLiNER

            print("[PrismGuard] Exporting GLiNER weights to quantized ONNX (model_quantized.onnx)...")
            model = GLiNER.from_pretrained(str(OUT_DIR), local_files_only=True)
            model.export_to_onnx(save_dir=str(OUT_DIR), onnx_filename="model.onnx", quantize=True)
            print("[PrismGuard] ONNX export complete!")
        except Exception as exc:
            print(f"[PrismGuard] Warning: ONNX export skipped ({exc}); PyTorch weights remain usable as fallback.")
    print("[PrismGuard] Done! Switch oss_ner_backend='gliner_onnx' in Policy Hub to activate.")


if __name__ == "__main__":
    main()
