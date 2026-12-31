"""Probe-flow generation for E1 (model vs device) and V2 (differential testing)."""
from __future__ import annotations

from typing import Dict, Iterable, List, Optional, Sequence

import numpy as np

from . import intervals as iv
from .intervals import IvSet
from .model import Box, PolicySet, Rule


def sample_from(s: IvSet, m: int, rng: np.random.Generator) -> np.ndarray:
    if not s or m <= 0:
        return np.zeros(0, dtype=np.int64)
    arr = np.array(s, dtype=np.int64)
    lens = arr[:, 1] - arr[:, 0] + 1
    cum = np.cumsum(lens)
    total = int(cum[-1])
    r = rng.integers(0, total, size=m, dtype=np.int64)
    idx = np.searchsorted(cum, r, side="right")
    prev = np.where(idx > 0, cum[np.maximum(idx - 1, 0)], 0)
    return arr[idx, 0] + (r - prev)


def interior_point(b: Box, rng: np.random.Generator) -> List[int]:
    return [int(sample_from(x, 1, rng)[0]) for x in b]


def rule_probes(r: Rule, rng: np.random.Generator, universe: Box, edge_budget: int = 12) -> List[List[int]]:
    """Flows at the two corners, an interior point, and just inside / outside interval endpoints."""
    b = r.outer
    if any(len(x) == 0 for x in b):
        return []
    out: List[List[int]] = []
    out.append([x[0][0] for x in b])          # low corner
    out.append([x[-1][1] for x in b])         # high corner
    base = interior_point(b, rng)
    out.append(base)
    cnt = 0
    for d in range(5):
        ends = set()
        for lo, hi in b[d]:
            for e in (lo, hi):
                for dv in (-1, 0, 1):
                    v = e + dv
                    ulo, uhi = universe[d][0][0], universe[d][-1][1]
                    if ulo <= v <= uhi:
                        ends.add(v)
        ends = sorted(ends)
        if len(ends) > edge_budget:
            sel = rng.choice(len(ends), size=edge_budget, replace=False)
            ends = [ends[i] for i in sorted(sel)]
        for v in ends:
            f = list(base)
            f[d] = v
            out.append(f)
            cnt += 1
    return out


def generate_probes(policies: Sequence[PolicySet], n: int = 10000, seed: int = 0,
                    focus: Optional[Iterable[int]] = None, per_rule_share: float = 0.7,
                    edge_budget: int = 8) -> np.ndarray:
    """Structured flows for every rule of every policy plus uniform random flows.

    ``focus`` (rule ids) gets extra attention: all of their structured flows are
    kept even if the budget is tight.
    """
    rng = np.random.default_rng(seed)
    ps0 = policies[0]
    focus = set(focus or [])
    structured: List[List[int]] = []
    focus_rows: List[List[int]] = []
    seen_rules = set()
    for ps in policies:
        for r in ps.active():
            key = (r.id, r.body_hash, r.outer)
            if key in seen_rules:
                continue
            seen_rules.add(key)
            rows = rule_probes(r, rng, ps.universe, edge_budget)
            (focus_rows if r.id in focus else structured).extend(rows)
    budget = int(n * per_rule_share)
    if len(structured) > budget:
        sel = rng.choice(len(structured), size=budget, replace=False)
        structured = [structured[i] for i in sorted(sel)]
    rows = focus_rows + structured
    parts = []
    if rows:
        parts.append(np.array(rows, dtype=np.int64))
    m = max(0, n - sum(len(p) for p in parts))
    if m:
        obs = [(), (), (), (), ()]
        for ps in policies:
            for r in ps.active():
                for d in range(5):
                    obs[d] = iv.union(obs[d], r.outer[d])
        cols = []
        for d in range(5):
            s = obs[d] if obs[d] else ps0.universe[d]
            if d in (0, 1):
                s = ps0.universe[d]
            cols.append(sample_from(s, m, rng))
        parts.append(np.stack(cols, axis=1))
    if not parts:
        return np.zeros((0, 5), dtype=np.int64)
    return np.concatenate(parts, axis=0)
