"""Formal policy model (Phase 1).

A flow is f = (i, e, s, d, v): ingress interface, egress interface, source
address, destination address and service, the service encoded as
65,536 * protocol + destination port (ICMP: 65,536 + 256 * type + code).

A rule has a match set B_k that is a product of five interval sets.  Rules that
use features the model does not capture exactly (Table 3 of the proposal) are
*opaque*: they carry an inner set (certainly matched) and an outer set (possibly
matched).
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

import numpy as np

from . import intervals as iv
from .intervals import IvSet

DIM_NAMES = ("ingress", "egress", "source", "destination", "service")
IP_MAX = 2 ** 32 - 1
SVC_MAX = 256 * 65536 - 1

Box = Tuple[IvSet, IvSet, IvSet, IvSet, IvSet]


# ---------------------------------------------------------------- box algebra
def box_is_empty(b: Box) -> bool:
    return any(len(x) == 0 for x in b)


def box_inter(a: Box, b: Box) -> Optional[Box]:
    out = []
    for k in range(5):
        x = iv.inter(a[k], b[k])
        if not x:
            return None
        out.append(x)
    return tuple(out)  # type: ignore[return-value]


def box_overlaps(a: Box, b: Box) -> bool:
    for k in range(5):
        if not iv.overlaps(a[k], b[k]):
            return False
    return True


def box_subset(a: Box, b: Box) -> bool:
    for k in range(5):
        if iv.diff(a[k], b[k]):
            return False
    return True


def box_sub(a: Box, b: Box) -> List[Box]:
    """a minus b as a list of disjoint boxes."""
    res: List[Box] = []
    cur = list(a)
    for k in range(5):
        ik = iv.inter(a[k], b[k])
        if not ik:
            return [a]
        rest = iv.diff(a[k], b[k])
        if rest:
            nb = list(cur)
            nb[k] = rest
            res.append(tuple(nb))  # type: ignore[arg-type]
        cur[k] = ik
    return res


def region_sub_box(region: List[Box], b: Box) -> List[Box]:
    out: List[Box] = []
    for r in region:
        out.extend(box_sub(r, b))
    return out


def region_inter_box(region: List[Box], b: Box) -> List[Box]:
    out = []
    for r in region:
        x = box_inter(r, b)
        if x is not None:
            out.append(x)
    return out


def box_volume(b: Box) -> int:
    v = 1
    for x in b:
        v *= iv.size(x)
    return v


def region_volume(region: Sequence[Box]) -> int:
    return sum(box_volume(b) for b in region)


def region_projection(region: Sequence[Box], dim: int) -> IvSet:
    s: IvSet = ()
    for b in region:
        s = iv.union(s, b[dim])
    return s


def box_extent(b: Box) -> List[Tuple[int, int]]:
    return [(x[0][0], x[-1][1]) if x else (1, 0) for x in b]


def box_point(b: Box) -> Tuple[int, ...]:
    """Lowest point of a box."""
    return tuple(x[0][0] for x in b)


# ---------------------------------------------------------------------- rule
@dataclass
class Rule:
    pos: int                       # position in the export (configuration order)
    id: int                        # policy id
    name: str
    action: str                    # 'accept' | 'deny'
    enabled: bool
    comment: str
    inner: Box
    outer: Box
    status: str = "exact"          # 'exact' | 'opaque'
    opaque_reasons: List[str] = field(default_factory=list)
    attrs: Tuple = ()              # attributes outside the model (profiles, NAT, logging)
    raw: Dict[str, List[str]] = field(default_factory=dict)  # original object names
    body_hash: str = ""

    @property
    def box(self) -> Box:
        return self.outer

    @property
    def is_exact(self) -> bool:
        return self.status == "exact"

    def label(self) -> str:
        return f"#{self.id}" + (f" {self.name}" if self.name else "")


EMPTY_BOX: Box = ((), (), (), (), ())


class PolicySet:
    def __init__(self, name: str, rules: List[Rule], ifaces: List[str], meta: Optional[dict] = None):
        self.name = name
        self.all_rules = rules
        self.ifaces = ifaces
        self.meta = meta or {}
        n = max(1, len(ifaces))
        self.universe: Box = (((0, n - 1),), ((0, n - 1),), ((0, IP_MAX),), ((0, IP_MAX),), ((0, SVC_MAX),))
        self._active: Optional[List[Rule]] = None
        self._eval: Optional["Evaluator"] = None
        self.objects: dict = {}      # address/service object definitions (for conf rendering)

    # rules that take part in the analysis (enabled ones, in order)
    def active(self) -> List[Rule]:
        if self._active is None:
            self._active = [r for r in self.all_rules if r.enabled]
        return self._active

    def invalidate(self):
        self._active = None
        self._eval = None

    def evaluator(self) -> "Evaluator":
        if self._eval is None:
            self._eval = Evaluator(self.active())
        return self._eval

    def copy_with(self, rules: List[Rule], name: Optional[str] = None) -> "PolicySet":
        ps = PolicySet(name or self.name, rules, self.ifaces, dict(self.meta))
        ps.objects = self.objects
        return ps

    # statistics ------------------------------------------------------------
    def opaque_share(self) -> float:
        a = self.active()
        return (sum(1 for r in a if not r.is_exact) / len(a)) if a else 0.0

    def lookup(self, flow: Sequence[int]):
        """First-match lookup for one flow: returns (rule or None, certain)."""
        idx, cert = self.evaluator().first_match(np.array([flow], dtype=np.int64))
        i = int(idx[0])
        if i < 0:
            return None, True
        return self.active()[i], bool(cert[0])


# ------------------------------------------------------------- vectorised eval
def _arrays(s: IvSet):
    if not s:
        return np.zeros(0, dtype=np.int64), np.zeros(0, dtype=np.int64)
    a = np.array(s, dtype=np.int64)
    return a[:, 0], a[:, 1]


def member(x: np.ndarray, los: np.ndarray, his: np.ndarray) -> np.ndarray:
    if len(los) == 0:
        return np.zeros(len(x), dtype=bool)
    idx = np.searchsorted(los, x, side="right") - 1
    ok = idx >= 0
    idx = np.where(ok, idx, 0)
    return ok & (x <= his[idx])


class Evaluator:
    """Vectorised first-match evaluation over an ordered rule list."""

    def __init__(self, rules: List[Rule]):
        self.rules = rules
        self.outer = [[_arrays(d) for d in r.outer] for r in rules]
        self.inner = [[_arrays(d) for d in r.inner] if not r.is_exact else None for r in rules]
        self.accept = np.array([r.action == "accept" for r in rules], dtype=bool)

    def _match(self, flows: np.ndarray, k: int, which: str = "outer") -> np.ndarray:
        arr = self.outer[k] if which == "outer" else self.inner[k]
        m = np.ones(len(flows), dtype=bool)
        for d in range(5):
            los, his = arr[d]
            m &= member(flows[:, d], los, his)
            if not m.any():
                break
        return m

    def first_match(self, flows: np.ndarray, start: int = 0, skip: Optional[int] = None):
        """Return (rule index or -1, certain flag) for every flow.

        certain is False when the first rule that matches by its outer set is
        opaque and the flow is not in its inner set.
        """
        n = len(flows)
        res = np.full(n, -1, dtype=np.int64)
        cert = np.ones(n, dtype=bool)
        remaining = np.arange(n)
        for k in range(start, len(self.rules)):
            if skip is not None and k == skip:
                continue
            if len(remaining) == 0:
                break
            sub = flows[remaining]
            m = self._match(sub, k, "outer")
            if m.any():
                hit = remaining[m]
                res[hit] = k
                if not self.rules[k].is_exact:
                    mi = self._match(flows[hit], k, "inner")
                    cert[hit] = mi
                remaining = remaining[~m]
        return res, cert

    def decisions(self, flows: np.ndarray, skip: Optional[int] = None):
        """accept=True/False per flow plus certainty flag."""
        idx, cert = self.first_match(flows, skip=skip)
        acc = np.where(idx >= 0, self.accept[np.maximum(idx, 0)], False)
        return acc, cert, idx


# ------------------------------------------------------------------- helpers
def ip_to_int(s: str) -> int:
    return int(ipaddress.IPv4Address(s))


def int_to_ip(x: int) -> str:
    return str(ipaddress.IPv4Address(int(x)))


def cidr_to_iv(s: str) -> Tuple[int, int]:
    n = ipaddress.IPv4Network(s, strict=False)
    return int(n.network_address), int(n.broadcast_address)


def svc_value(proto: int, port: int) -> int:
    return proto * 65536 + port


def svc_decode(v: int) -> Tuple[int, int]:
    return v // 65536, v % 65536


PROTO_NAMES = {1: "icmp", 6: "tcp", 17: "udp", 132: "sctp", 47: "gre", 50: "esp", 51: "ah"}


def describe_ivset(dim: int, s: IvSet, ifaces: Sequence[str]) -> str:
    if not s:
        return "∅"
    if dim in (0, 1):
        names = []
        for lo, hi in s:
            for i in range(lo, hi + 1):
                names.append(ifaces[i] if i < len(ifaces) else str(i))
        if len(names) == len(ifaces) and len(ifaces) > 1:
            return "any"
        return ",".join(names)
    if dim in (2, 3):
        if s == ((0, IP_MAX),):
            return "any"
        parts = []
        for lo, hi in s[:6]:
            parts.append(_ip_range_str(lo, hi))
        if len(s) > 6:
            parts.append(f"… (+{len(s) - 6})")
        return ", ".join(parts)
    # service
    if s == ((0, SVC_MAX),):
        return "ALL"
    parts = []
    for lo, hi in s[:6]:
        plo, dlo = svc_decode(lo)
        phi, dhi = svc_decode(hi)
        if plo == phi:
            pn = PROTO_NAMES.get(plo, f"ip{plo}")
            if plo == 1:
                parts.append("icmp" if (dlo, dhi) == (0, 65535) else f"icmp/{dlo >> 8}.{dlo & 255}")
            elif (dlo, dhi) == (0, 65535):
                parts.append(f"{pn}/all")
            elif dlo == dhi:
                parts.append(f"{pn}/{dlo}")
            else:
                parts.append(f"{pn}/{dlo}-{dhi}")
        else:
            parts.append(f"{lo}-{hi}")
    if len(s) > 6:
        parts.append(f"… (+{len(s) - 6})")
    return ", ".join(parts)


def _ip_range_str(lo: int, hi: int) -> str:
    if lo == hi:
        return int_to_ip(lo)
    # try CIDR
    try:
        nets = list(ipaddress.summarize_address_range(ipaddress.IPv4Address(lo), ipaddress.IPv4Address(hi)))
        if len(nets) == 1:
            return str(nets[0])
    except Exception:
        pass
    return f"{int_to_ip(lo)}-{int_to_ip(hi)}"


def box_to_dict(b: Box, ifaces: Sequence[str]) -> dict:
    return {DIM_NAMES[k]: describe_ivset(k, b[k], ifaces) for k in range(5)}
