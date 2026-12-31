"""Phase 4: three equivalence checks (V1 exact, V2 differential, V3 solver)."""
from __future__ import annotations

import time
from typing import Dict, List, Optional, Sequence, Tuple

import numpy as np

from . import intervals as iv
from .detect import _ext_arrays, _overlap_idx
from .model import (Box, PolicySet, Rule, box_inter, box_is_empty, box_point, region_inter_box,
                    region_sub_box)
from .probes import generate_probes

try:  # optional solver
    import z3  # type: ignore
    HAVE_Z3 = True
except Exception:  # pragma: no cover
    z3 = None
    HAVE_Z3 = False


# ------------------------------------------------------------ opaque views
def projection(ps: PolicySet, view: str) -> PolicySet:
    """Treat every opaque rule as exact with its outer (or inner) match set."""
    rules = []
    for r in ps.active():
        if r.is_exact:
            rules.append(r)
        else:
            b = r.outer if view == "outer" else r.inner
            rules.append(Rule(r.pos, r.id, r.name, r.action, True, r.comment, b, b, "exact",
                              [], r.attrs, r.raw, r.body_hash))
    out = ps.copy_with(rules)
    return out


def views_for(*policies: PolicySet) -> List[str]:
    if any(not r.is_exact for p in policies for r in p.active()):
        return ["outer", "inner"]
    return ["exact"]


def _view(ps: PolicySet, v: str) -> PolicySet:
    return ps if v == "exact" else projection(ps, v)


# ----------------------------------------------------------------- V1 exact
def allow_region(ps: PolicySet, limit: int = 2_000_000) -> List[Box]:
    rules = ps.active()
    boxes = [r.outer for r in rules]
    lo, hi = _ext_arrays(boxes)
    allow: List[Box] = []
    for k, r in enumerate(rules):
        if r.action != "accept" or box_is_empty(boxes[k]):
            continue
        blo = np.array([x[0][0] for x in boxes[k]], dtype=np.int64)
        bhi = np.array([x[-1][1] for x in boxes[k]], dtype=np.int64)
        E = [boxes[k]]
        for j in _overlap_idx(lo, hi, blo, bhi, upto=k):
            E = region_sub_box(E, boxes[j])
            if not E:
                break
            if len(E) > limit:
                raise MemoryError("box limit exceeded in V1")
        allow.extend(E)
    return allow


def region_diff(A: List[Box], B: List[Box]) -> Optional[Box]:
    """Return one box of A minus B, or None if A is contained in B."""
    if not A:
        return None
    if not B:
        return A[0]
    blo, bhi = _ext_arrays(B)
    for a in A:
        alo = np.array([x[0][0] for x in a], dtype=np.int64)
        ahi = np.array([x[-1][1] for x in a], dtype=np.int64)
        R = [a]
        for j in _overlap_idx(blo, bhi, alo, ahi):
            R = region_sub_box(R, B[j])
            if not R:
                break
        if R:
            return R[0]
    return None


def v1_exact(a: PolicySet, b: PolicySet) -> dict:
    t0 = time.perf_counter()
    A, B = allow_region(a), allow_region(b)
    d1 = region_diff(A, B)
    d2 = region_diff(B, A)
    w = None
    if d1 is not None:
        w = list(box_point(d1))
    elif d2 is not None:
        w = list(box_point(d2))
    return {"ok": w is None, "witness": w, "seconds": time.perf_counter() - t0,
            "allow_boxes": [len(A), len(B)]}


# ------------------------------------------------------------- V2 differential
def v2_differential(a: PolicySet, b: PolicySet, n: int = 100_000, seed: int = 0,
                    focus: Optional[Sequence[int]] = None) -> dict:
    t0 = time.perf_counter()
    flows = generate_probes([a, b], n=n, seed=seed, focus=focus)
    da = a.evaluator().decisions(flows)[0]
    db = b.evaluator().decisions(flows)[0]
    diff = np.nonzero(da != db)[0]
    w = flows[diff[0]].tolist() if len(diff) else None
    return {"ok": len(diff) == 0, "n": int(len(flows)), "mismatches": int(len(diff)),
            "witness": w, "seconds": time.perf_counter() - t0}


# ------------------------------------------------------------------ V3 Z3
def _z3_set(var, s, width):
    if not s:
        return z3.BoolVal(False)
    terms = []
    for lo, hi in s:
        if lo == hi:
            terms.append(var == z3.BitVecVal(lo, width))
        else:
            terms.append(z3.And(z3.UGE(var, z3.BitVecVal(lo, width)), z3.ULE(var, z3.BitVecVal(hi, width))))
    return terms[0] if len(terms) == 1 else z3.Or(*terms)


def _z3_decision(ps: PolicySet, vars_):
    widths = (8, 8, 32, 32, 24)
    expr = z3.BoolVal(False)
    for r in reversed(ps.active()):
        conds = []
        for d in range(5):
            s = r.outer[d]
            full = ps.universe[d]
            if s == full:
                continue
            conds.append(_z3_set(vars_[d], s, widths[d]))
        m = z3.And(*conds) if conds else z3.BoolVal(True)
        expr = z3.If(m, z3.BoolVal(r.action == "accept"), expr)
    return expr


def v3_solver(a: PolicySet, b: PolicySet, timeout_ms: int = 20000) -> dict:
    t0 = time.perf_counter()
    if not HAVE_Z3:
        return {"status": "unavailable", "witness": None, "seconds": 0.0}
    names = ["i", "e", "s", "d", "v"]
    widths = (8, 8, 32, 32, 24)
    vars_ = [z3.BitVec(n, w) for n, w in zip(names, widths)]
    s = z3.Solver()
    s.set(timeout=timeout_ms)
    nif = max(len(a.ifaces), len(b.ifaces), 1)
    s.add(z3.ULT(vars_[0], nif), z3.ULT(vars_[1], nif))
    s.add(z3.Xor(_z3_decision(a, vars_), _z3_decision(b, vars_)))
    r = s.check()
    secs = time.perf_counter() - t0
    if r == z3.unsat:
        return {"status": "equivalent", "witness": None, "seconds": secs}
    if r == z3.sat:
        m = s.model()
        w = [m.eval(v, model_completion=True).as_long() for v in vars_]
        return {"status": "different", "witness": w, "seconds": secs}
    return {"status": "timeout", "witness": None, "seconds": secs}


# ------------------------------------------------------------- combined
def replay(a: PolicySet, b: PolicySet, flow: Sequence[int]) -> dict:
    ra, ca = a.lookup(flow)
    rb, cb = b.lookup(flow)
    da = ra.action if ra else "deny"
    db = rb.action if rb else "deny"
    return {"a": {"rule": ra.id if ra else 0, "action": da},
            "b": {"rule": rb.id if rb else 0, "action": db}, "confirmed": da != db}


def _view_verdict(pa, pb, x1, x2, x3, use_z3):
    """Combine the three methods for one view.

    * no method reports a difference: equivalent (unverified if the solver timed out)
    * V1 (exact) and V3 (exact, when available) agree that a difference exists and every
      witness replays: different
    * anything else, e.g. V1 equal but V3 or V2 different, or a witness that does not
      replay: the methods disagree, which is a defect of the implementation
    """
    reports_diff = []
    if not x1["ok"]:
        reports_diff.append(("v1", x1["witness"]))
    if not x2["ok"]:
        reports_diff.append(("v2", x2["witness"]))
    if x3["status"] == "different":
        reports_diff.append(("v3", x3["witness"]))
    if not reports_diff:
        return ("unverified" if x3["status"] == "timeout" else "equivalent"), None
    confirmed = []
    for name, w in reports_diff:
        rp = replay(pa, pb, w)
        confirmed.append((name, w, rp))
    if not all(c[2]["confirmed"] for c in confirmed):
        return "disagree", confirmed[0]
    exact_diff = [n for n, _ in reports_diff if n in ("v1", "v3")]
    v3_av = x3["status"] in ("equivalent", "different")
    if "v1" not in exact_diff:
        return "disagree", confirmed[0]                  # V1 says equal but another method found a difference
    if v3_av and "v3" not in exact_diff:
        return "disagree", confirmed[0]                  # V3 says equal but V1 found a difference
    return "different", confirmed[0]


def verify_equivalence(a: PolicySet, b: PolicySet, n_flows: int = 100_000, seed: int = 0,
                       use_z3: bool = True, z3_timeout_ms: int = 20000,
                       focus: Optional[Sequence[int]] = None) -> dict:
    """Run V1, V2 and V3 on every view and combine them into one verdict."""
    r1 = {"ok": True, "witness": None, "seconds": 0.0}
    r2 = {"ok": True, "n": 0, "mismatches": 0, "witness": None, "seconds": 0.0}
    z = use_z3 and HAVE_Z3
    r3 = {"status": "equivalent" if z else "unavailable", "witness": None, "seconds": 0.0}
    verdicts = []
    cex = None
    views = views_for(a, b)
    for v in views:
        pa, pb = _view(a, v), _view(b, v)
        x1 = v1_exact(pa, pb)
        x2 = v2_differential(pa, pb, n_flows, seed, focus)
        x3 = v3_solver(pa, pb, z3_timeout_ms) if z else {"status": "unavailable", "witness": None, "seconds": 0.0}
        r1["seconds"] += x1["seconds"]
        r2["seconds"] += x2["seconds"]
        r3["seconds"] += x3["seconds"]
        r2["n"] += x2["n"]
        r2["mismatches"] += x2["mismatches"]
        if not x1["ok"] and r1["ok"]:
            r1.update(ok=False, witness=x1["witness"], view=v)
        if not x2["ok"] and r2["ok"]:
            r2.update(ok=False, witness=x2["witness"], view=v)
        if z:
            if x3["status"] == "different" and r3["status"] != "different":
                r3.update(status="different", witness=x3["witness"], view=v)
            elif x3["status"] == "timeout" and r3["status"] == "equivalent":
                r3["status"] = "timeout"
        verdict, c = _view_verdict(pa, pb, x1, x2, x3, z)
        verdicts.append(verdict)
        if c is not None and cex is None:
            cex = {"flow": [int(t) for t in c[1]], "replay": c[2], "method": c[0], "view": v}
    if "disagree" in verdicts:
        verdict = "disagree"
    elif "different" in verdicts:
        verdict = "different"
    elif "unverified" in verdicts:
        verdict = "unverified"
    else:
        verdict = "equivalent"
    return {"views": views, "v1": r1, "v2": r2, "v3": r3, "verdict": verdict,
            "z3_used": z, "counterexample": cex}
