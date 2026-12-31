"""Small statistics helpers (exact binomial, Wilson, bootstrap, exact Wilcoxon)."""
from __future__ import annotations

import math
from typing import List, Optional, Sequence, Tuple

import numpy as np

try:
    from scipy import stats as _st
except Exception:  # pragma: no cover
    _st = None


def clopper_pearson(k: int, n: int, alpha: float = 0.05) -> Tuple[Optional[float], Optional[float]]:
    if n <= 0:
        return None, None
    if _st is None:
        return wilson(k, n, alpha)
    lo = 0.0 if k == 0 else float(_st.beta.ppf(alpha / 2, k, n - k + 1))
    hi = 1.0 if k == n else float(_st.beta.ppf(1 - alpha / 2, k + 1, n - k))
    return lo, hi


def wilson(k: int, n: int, alpha: float = 0.05) -> Tuple[Optional[float], Optional[float]]:
    if n <= 0:
        return None, None
    z = 1.959963984540054 if abs(alpha - 0.05) < 1e-9 else float(_st.norm.ppf(1 - alpha / 2))
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return max(0.0, (c - h) / d), min(1.0, (c + h) / d)


def bootstrap_ci(diffs: Sequence[float], n_boot: int = 5000, seed: int = 0, alpha: float = 0.05):
    d = np.asarray(diffs, dtype=float)
    if len(d) == 0:
        return None, None
    rng = np.random.default_rng(seed)
    means = rng.choice(d, size=(n_boot, len(d)), replace=True).mean(axis=1)
    return float(np.quantile(means, alpha / 2)), float(np.quantile(means, 1 - alpha / 2))


def paired_summary(a: Sequence[float], b: Sequence[float], seed: int = 0) -> dict:
    """Paired comparison of two series of the same seeds: exact Wilcoxon signed-rank,
    mean difference, bootstrap percentile interval and the individual differences."""
    a = np.asarray(a, dtype=float)
    b = np.asarray(b, dtype=float)
    d = a - b
    out = {"n": int(len(d)), "differences": [float(x) for x in d], "mean_diff": float(d.mean()) if len(d) else None}
    lo, hi = bootstrap_ci(d, seed=seed)
    out["boot_lo"], out["boot_hi"] = lo, hi
    nz = d[d != 0]
    out["n_nonzero"] = int(len(nz))
    p = None
    if _st is not None and len(nz) >= 1:
        try:
            p = float(_st.wilcoxon(nz, method="exact").pvalue)
        except Exception:
            try:
                p = float(_st.wilcoxon(nz).pvalue)
            except Exception:
                p = None
    out["p_exact"] = p
    out["min_p"] = (2.0 / (2 ** len(nz))) if len(nz) else None
    return out


def percentile_rank_strict(values: Sequence[float]) -> List[float]:
    """Share of the values that are strictly smaller (so the minimum scores 0)."""
    v = np.asarray(values, dtype=float)
    n = len(v)
    if n == 0:
        return []
    s = np.sort(v)
    return [float(np.searchsorted(s, x, side="left")) / n for x in v]
