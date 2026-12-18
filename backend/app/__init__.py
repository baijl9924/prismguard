"""PrismGuard Gateway backend package."""

from __future__ import annotations

import ctypes
import os
import sys
from pathlib import Path

# Record whether caller explicitly chose an OpenBLAS thread count before we set defaults.
_USER_EXPLICIT_OPENBLAS = bool(os.environ.get("OPENBLAS_NUM_THREADS", "").strip())

# Pin BLAS/OpenMP thread pools to 1 before NumPy/OpenBLAS initializes to prevent
# multi-thread oversubscription thrashing against ONNX Runtime's intra-op thread pool under concurrency.
for _blas_var in (
    "OPENBLAS_NUM_THREADS",
    "OMP_NUM_THREADS",
    "MKL_NUM_THREADS",
    "VECLIB_MAXIMUM_THREADS",
    "NUMEXPR_NUM_THREADS",
):
    os.environ.setdefault(_blas_var, "1")

_OPENBLAS_GET_SYMS = (
    "scipy_openblas_get_num_threads64_",
    "scipy_openblas_get_num_threads",
    "openblas_get_num_threads64_",
    "openblas_get_num_threads",
)
_OPENBLAS_SET_SYMS = (
    "scipy_openblas_set_num_threads64_",
    "scipy_openblas_set_num_threads",
    "openblas_set_num_threads64_",
    "openblas_set_num_threads",
)


def _iter_loaded_openblas_libs() -> list[ctypes.CDLL]:
    """Return ctypes handles to already-loaded OpenBLAS shared libraries without importing heavy modules."""
    libs: list[ctypes.CDLL] = []
    seen: set[str] = set()
    np_mod = sys.modules.get("numpy")
    if np_mod is not None:
        np_file = getattr(np_mod, "__file__", None)
        if np_file:
            np_root = Path(np_file).resolve().parent
            for cand_dir in (np_root / ".libs", np_root.parent / "numpy.libs", np_root.parent / "scipy.libs"):
                if not cand_dir.is_dir():
                    continue
                for pattern in ("*openblas*.dll", "*openblas*.so*", "*openblas*.dylib"):
                    for p in cand_dir.glob(pattern):
                        key = str(p.resolve())
                        if key in seen:
                            continue
                        seen.add(key)
                        try:
                            libs.append(ctypes.CDLL(key))
                        except OSError:
                            continue
    if os.name != "nt":
        try:
            libs.append(ctypes.CDLL(None))
        except OSError:
            pass
    return libs


def get_runtime_openblas_threads() -> int | None:
    """Return the active native OpenBLAS thread count if NumPy/OpenBLAS is loaded, else None."""
    for lib in _iter_loaded_openblas_libs():
        for sym in _OPENBLAS_GET_SYMS:
            fn = getattr(lib, sym, None)
            if fn is not None:
                try:
                    fn.restype = ctypes.c_int
                    val = int(fn())
                    if val > 0:
                        return val
                except Exception:
                    continue
    return None


def enforce_single_thread_blas(target_threads: int = 1) -> int | None:
    """Cap an already-initialized OpenBLAS pool when NumPy was imported before `app`.

    Strictly honors explicit caller overrides (`OPENBLAS_NUM_THREADS` set before importing `app`).
    """
    if _USER_EXPLICIT_OPENBLAS:
        return get_runtime_openblas_threads()
    if "numpy" not in sys.modules:
        return None
    applied: int | None = None
    for lib in _iter_loaded_openblas_libs():
        for sym in _OPENBLAS_SET_SYMS:
            fn = getattr(lib, sym, None)
            if fn is not None:
                try:
                    fn.argtypes = [ctypes.c_int]
                    fn(int(target_threads))
                    applied = int(target_threads)
                except Exception:
                    continue
    return get_runtime_openblas_threads() or applied


# If NumPy was already imported before `app`, enforce single-thread OpenBLAS immediately.
if not _USER_EXPLICIT_OPENBLAS and "numpy" in sys.modules:
    enforce_single_thread_blas(1)
