"""PrismGuard Gateway backend package."""

from __future__ import annotations

import os

# Pin BLAS/OpenMP thread pools to 1 before NumPy/OpenBLAS initializes to prevent
# 64-thread oversubscription thrashing against ONNX Runtime's intra-op thread pool under concurrency.
for _blas_var in (
    "OPENBLAS_NUM_THREADS",
    "OMP_NUM_THREADS",
    "MKL_NUM_THREADS",
    "VECLIB_MAXIMUM_THREADS",
    "NUMEXPR_NUM_THREADS",
):
    os.environ.setdefault(_blas_var, "1")
