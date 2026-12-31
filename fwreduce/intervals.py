"""Interval-set algebra over non-negative integers.

An interval set is a sorted tuple of disjoint, non-adjacent (lo, hi) pairs
(inclusive).  All functions return normalised tuples so results can be
compared with ``==`` and hashed.
"""
from __future__ import annotations

from bisect import bisect_right
from typing import Iterable, Sequence, Tuple

IvSet = Tuple[Tuple[int, int], ...]


def norm(pairs: Iterable[Tuple[int, int]]) -> IvSet:
    ps = sorted((int(a), int(b)) for a, b in pairs if a <= b)
    out: list = []
    for a, b in ps:
        if out and a <= out[-1][1] + 1:
            if b > out[-1][1]:
                out[-1] = (out[-1][0], b)
        else:
            out.append((a, b))
    return tuple(out)


def inter(a: IvSet, b: IvSet) -> IvSet:
    i = j = 0
    out = []
    while i < len(a) and j < len(b):
        lo = a[i][0] if a[i][0] > b[j][0] else b[j][0]
        hi = a[i][1] if a[i][1] < b[j][1] else b[j][1]
        if lo <= hi:
            out.append((lo, hi))
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return tuple(out)


def diff(a: IvSet, b: IvSet) -> IvSet:
    """a minus b."""
    if not b:
        return a
    out = []
    j = 0
    nb = len(b)
    for lo, hi in a:
        cur = lo
        while j < nb and b[j][1] < cur:
            j += 1
        k = j
        while k < nb and b[k][0] <= hi:
            if b[k][0] > cur:
                out.append((cur, b[k][0] - 1))
            cur = max(cur, b[k][1] + 1)
            if cur > hi:
                break
            k += 1
        if cur <= hi:
            out.append((cur, hi))
    return tuple(out)


def union(a: IvSet, b: IvSet) -> IvSet:
    return norm(list(a) + list(b))


def size(a: IvSet) -> int:
    return sum(hi - lo + 1 for lo, hi in a)


def contains(a: IvSet, x: int) -> bool:
    if not a:
        return False
    los = [p[0] for p in a]
    i = bisect_right(los, x) - 1
    return i >= 0 and x <= a[i][1]


def is_subset(a: IvSet, b: IvSet) -> bool:
    return not diff(a, b)


def overlaps(a: IvSet, b: IvSet) -> bool:
    i = j = 0
    while i < len(a) and j < len(b):
        if a[i][1] < b[j][0]:
            i += 1
        elif b[j][1] < a[i][0]:
            j += 1
        else:
            return True
    return False


def complement(a: IvSet, lo: int, hi: int) -> IvSet:
    return diff(((lo, hi),), a)


def lo_of(a: IvSet) -> int:
    return a[0][0]


def hi_of(a: IvSet) -> int:
    return a[-1][1]


def nth(a: IvSet, n: int) -> int:
    """n-th element (0-based) of the set."""
    for lo, hi in a:
        s = hi - lo + 1
        if n < s:
            return lo + n
        n -= s
    raise IndexError(n)


def fmt(a: IvSet, f=str) -> str:
    return ",".join(f(lo) if lo == hi else f"{f(lo)}-{f(hi)}" for lo, hi in a) or "∅"
