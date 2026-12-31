"""Phase 2: exact anomaly detection by cumulative coverage, a pairwise baseline,
and exhaustive enumeration on reduced domains (the reference for E2).
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

import numpy as np

from . import intervals as iv
from .model import (Box, PolicySet, Rule, box_extent, box_inter, box_is_empty, box_overlaps,
                    box_subset, box_volume, region_inter_box, region_sub_box, region_volume)

CONFLICT_TYPES = ("shadowing", "generalisation", "correlation")
SUBOPT_TYPES = ("redundancy_up", "redundancy_down")
ALL_TYPES = ("shadowing", "redundancy_up", "redundancy_down", "generalisation", "correlation")
RULE_LEVEL = ("shadowing", "redundancy_up", "redundancy_down", "unreachable", "empty")
BOX_LIMIT = 100_000


@dataclass
class Finding:
    id: int
    type: str
    rule: int                      # position (in the active list) of the rule concerned / the later rule
    other: Optional[int] = None    # earlier rule of a pair
    rule_id: int = 0
    other_id: Optional[int] = None
    region: List[Box] = field(default_factory=list)   # conflict region / affected match set
    coverers: List[int] = field(default_factory=list)  # rules that cover (shadowing / upward)
    takeover: List[int] = field(default_factory=list)  # rules that take over (downward)
    uncertain: bool = False        # involves an opaque or unresolved rule
    note: str = ""

    @property
    def kind(self) -> str:
        if self.type in CONFLICT_TYPES:
            return "conflict"
        return "suboptimisation"

    def key(self) -> tuple:
        return (self.type, self.rule, self.other)


@dataclass
class RuleInfo:
    pos: int
    status: str                    # exact | opaque | unresolved
    e_boxes: int = 0
    e_volume: int = 0
    effective_empty: bool = False
    E: List[Box] = field(default_factory=list)


@dataclass
class Analysis:
    method: str
    findings: List[Finding]
    info: List[RuleInfo]
    seconds: float
    n_rules: int
    unresolved: int = 0
    opaque: int = 0
    max_boxes: int = 0

    def count_by_type(self) -> Dict[str, int]:
        c = {t: 0 for t in ALL_TYPES}
        for f in self.findings:
            c[f.type] = c.get(f.type, 0) + 1
        return c


def _ext_arrays(boxes: Sequence[Box]):
    n = len(boxes)
    lo = np.ones((n, 5), dtype=np.int64)
    hi = np.zeros((n, 5), dtype=np.int64)
    for i, b in enumerate(boxes):
        for d in range(5):
            if b[d]:
                lo[i, d] = b[d][0][0]
                hi[i, d] = b[d][-1][1]
    return lo, hi


def _overlap_idx(lo, hi, blo, bhi, upto=None, start=0):
    sl = slice(start, upto)
    m = np.all((lo[sl] <= bhi) & (hi[sl] >= blo), axis=1)
    return np.nonzero(m)[0] + start


def analyse_exact(ps: PolicySet, box_limit: int = BOX_LIMIT, progress=None,
                  store_regions: bool = True) -> Analysis:
    t0 = time.perf_counter()
    rules = ps.active()
    n = len(rules)
    cover: List[Box] = [r.outer if r.is_exact else r.inner for r in rules]
    outer: List[Box] = [r.outer for r in rules]
    clo, chi = _ext_arrays(cover)
    olo, ohi = _ext_arrays(outer)
    info: List[RuleInfo] = [RuleInfo(k, "exact" if rules[k].is_exact else "opaque") for k in range(n)]
    findings: List[Finding] = []
    fid = 0
    max_boxes = 0
    unresolved = 0

    def add(f: Finding):
        nonlocal fid
        if rules[f.rule].raw.get("pseudo"):
            return
        fid += 1
        f.id = fid
        f.rule_id = rules[f.rule].id
        f.other_id = rules[f.other].id if f.other is not None else None
        findings.append(f)

    for k, rk in enumerate(rules):
        if progress and k % 50 == 0:
            progress(k / max(1, n))
        bk = rk.outer
        if box_is_empty(bk):
            info[k].effective_empty = True
            if rk.is_exact:
                add(Finding(0, "redundancy_up", k, region=[], note="empty match set"))
            continue
        blo = np.array([x[0][0] for x in bk], dtype=np.int64)
        bhi = np.array([x[-1][1] for x in bk], dtype=np.int64)
        # ---- effective region ------------------------------------------------
        cand = _overlap_idx(clo, chi, blo, bhi, upto=k)
        E: List[Box] = [bk]
        unres = False
        for j in cand:
            cj = cover[j]
            if box_is_empty(cj):
                continue
            E = region_sub_box(E, cj)
            if not E:
                break
            if len(E) > box_limit:
                unres = True
                break
        max_boxes = max(max_boxes, len(E))
        if unres:
            info[k].status = "unresolved"
            unresolved += 1
        if rk.is_exact and not unres:
            info[k].e_boxes = len(E)
            info[k].effective_empty = not E
            info[k].e_volume = region_volume(E)
            if store_regions:
                info[k].E = E
        # ---- pair conflicts (use outer sets) ------------------------------
        ocand = _overlap_idx(olo, ohi, blo, bhi, upto=k)
        for j in ocand:
            rj = rules[j]
            if rj.action == rk.action:
                continue
            ix = box_inter(outer[j], bk)
            if ix is None:
                continue
            unc = (not rj.is_exact) or (not rk.is_exact) or unres
            if box_subset(bk, outer[j]):
                if (not rk.is_exact) or (not rj.is_exact):
                    # cannot claim shadowing for opaque pairs; keep as uncertain correlation-like finding
                    add(Finding(0, "correlation", k, j, region=[ix], uncertain=True,
                                note="opaque rule involved"))
                continue                       # shadowing is derived from E_k below
            if box_subset(outer[j], bk):
                add(Finding(0, "generalisation", k, j, region=[ix], uncertain=unc))
            else:
                add(Finding(0, "correlation", k, j, region=[ix], uncertain=unc))
        if not rk.is_exact or unres:
            continue
        # ---- shadowing and upward redundancy ----------------------------------
        if not E:
            R: List[Box] = [bk]
            seen_diff: List[int] = []
            seen_same: List[int] = []
            unknown = False
            for j in ocand:
                if not R:
                    break
                rj = rules[j]
                if rj.is_exact:
                    take = region_inter_box(R, outer[j])
                    if take:
                        (seen_same if rj.action == rk.action else seen_diff).append(int(j))
                        R = region_sub_box(R, outer[j])
                else:
                    if not box_is_empty(rj.inner):
                        take = region_inter_box(R, rj.inner)
                        if take:
                            (seen_same if rj.action == rk.action else seen_diff).append(int(j))
                    for ob in region_inter_box(R, outer[j]):
                        if region_sub_box([ob], rj.inner):
                            unknown = True
                            break
                    R = region_sub_box(R, outer[j])
            if seen_diff:
                add(Finding(0, "shadowing", k, region=[bk], coverers=seen_diff,
                            uncertain=False))
            elif unknown:
                add(Finding(0, "shadowing", k, region=[bk], coverers=seen_same, uncertain=True,
                            note="undetermined: opaque rule overlaps"))
            else:
                add(Finding(0, "redundancy_up", k, region=[bk], coverers=seen_same))
            continue
        # ---- downward redundancy ------------------------------------------------
        elo = np.array([min(b[d][0][0] for b in E) for d in range(5)], dtype=np.int64)
        ehi = np.array([max(b[d][-1][1] for b in E) for d in range(5)], dtype=np.int64)
        later = _overlap_idx(olo, ohi, elo, ehi, start=k + 1)
        R = E
        changed = False
        uncertain = False
        takeover: List[int] = []
        for j in later:
            if not R:
                break
            rj = rules[j]
            if rj.is_exact:
                take = region_inter_box(R, outer[j])
                if take:
                    if rj.action != rk.action:
                        changed = True
                        break
                    takeover.append(int(j))
                    R = region_sub_box(R, outer[j])
            elif rj.action == rk.action:
                # An opaque later rule with the SAME action cannot change the decision of the
                # packets in R: if it matches they are accepted/denied as before, if it does not
                # they fall through to the later rules. Only its certain part (inner) is used to
                # shrink R; the rest must still be taken over by the following rules.
                if not box_is_empty(rj.inner):
                    R = region_sub_box(R, rj.inner)
            else:
                if region_inter_box(R, outer[j]):
                    uncertain = True
                    break
        if not changed and not uncertain and R and rk.action == "accept":
            changed = True                     # implicit deny would take over
        if not changed and not uncertain:
            add(Finding(0, "redundancy_down", k, region=[bk], takeover=takeover,
                        note="implicit-deny" if R else ""))
    secs = time.perf_counter() - t0
    if progress:
        progress(1.0)
    return Analysis("exact", findings, info, secs, n, unresolved,
                    sum(1 for r in rules if not r.is_exact), max_boxes)


# ------------------------------------------------------------------ pairwise
def analyse_pairwise(ps: PolicySet) -> Analysis:
    t0 = time.perf_counter()
    rules = ps.active()
    n = len(rules)
    boxes = [r.outer for r in rules]
    lo, hi = _ext_arrays(boxes)
    ex = [r.is_exact for r in rules]
    findings: List[Finding] = []
    seen = set()
    fid = 0

    def add(t, k, j=None, region=None):
        nonlocal fid
        if rules[k].raw.get("pseudo"):
            return
        key = (t, k, j)
        if key in seen:
            return
        seen.add(key)
        fid += 1
        findings.append(Finding(fid, t, k, j, rules[k].id, rules[j].id if j is not None else None,
                                region or []))

    for k in range(n):
        if not ex[k] or box_is_empty(boxes[k]):
            continue
        blo = np.array([x[0][0] for x in boxes[k]], dtype=np.int64)
        bhi = np.array([x[-1][1] for x in boxes[k]], dtype=np.int64)
        for j in _overlap_idx(lo, hi, blo, bhi, upto=k):
            if not ex[j]:
                continue
            ix = box_inter(boxes[j], boxes[k])
            if ix is None:
                continue
            kj = box_subset(boxes[k], boxes[j])
            jk = box_subset(boxes[j], boxes[k])
            if rules[j].action == rules[k].action:
                if kj:
                    add("redundancy_up", k)
                elif jk:
                    # j is redundant if no rule between them with another action overlaps B_j
                    blocked = False
                    jlo = np.array([x[0][0] for x in boxes[j]], dtype=np.int64)
                    jhi = np.array([x[-1][1] for x in boxes[j]], dtype=np.int64)
                    for m in _overlap_idx(lo, hi, jlo, jhi, upto=k, start=j + 1):
                        if ex[m] and rules[m].action != rules[j].action and box_overlaps(boxes[m], boxes[j]):
                            blocked = True
                            break
                    if not blocked:
                        add("redundancy_down", j)
            else:
                if kj:
                    add("shadowing", k, region=[ix])
                elif jk:
                    add("generalisation", k, j, [ix])
                else:
                    add("correlation", k, j, [ix])
    secs = time.perf_counter() - t0
    info = [RuleInfo(k, "exact" if ex[k] else "opaque") for k in range(n)]
    return Analysis("pairwise", findings, info, secs, n, 0, sum(1 for e in ex if not e))


# ------------------------------------------------------------- comparison
def compare_findings(exact: Analysis, other: Analysis, include_uncertain: bool = False) -> dict:
    """Precision / recall of ``other`` against ``exact`` per anomaly type."""
    def keys(a: Analysis, t: str):
        return {f.key() for f in a.findings if f.type == t and (include_uncertain or not f.uncertain)}
    out = {}
    tot_tp = tot_fp = tot_fn = 0
    for t in ALL_TYPES:
        ke, ko = keys(exact, t), keys(other, t)
        tp = len(ke & ko)
        fp = len(ko - ke)
        fn = len(ke - ko)
        out[t] = {"tp": tp, "fp": fp, "fn": fn,
                  "precision": (tp / (tp + fp)) if tp + fp else None,
                  "recall": (tp / (tp + fn)) if tp + fn else None}
        tot_tp += tp
        tot_fp += fp
        tot_fn += fn
    out["all"] = {"tp": tot_tp, "fp": tot_fp, "fn": tot_fn,
                  "precision": (tot_tp / (tot_tp + tot_fp)) if tot_tp + tot_fp else None,
                  "recall": (tot_tp / (tot_tp + tot_fn)) if tot_tp + tot_fn else None}
    return out


# ------------------------------------------------- exhaustive enumeration
def enumeration_flows(dom: dict) -> np.ndarray:
    """All flows of a reduced domain as an (N,5) array."""
    grids = np.meshgrid(np.array(dom["ifaces"], dtype=np.int64), np.array(dom["ifaces"], dtype=np.int64),
                        np.array(dom["src"], dtype=np.int64), np.array(dom["dst"], dtype=np.int64),
                        np.array(dom["svc"], dtype=np.int64), indexing="ij")
    return np.stack([g.reshape(-1) for g in grids], axis=1)


def enumerate_truth(ps: PolicySet, dom: dict) -> Analysis:
    """Reference detection by checking every flow of a reduced domain (exact rules only)."""
    t0 = time.perf_counter()
    rules = ps.active()
    n = len(rules)
    flows = enumeration_flows(dom)
    ev = ps.evaluator()
    first, _ = ev.first_match(flows)
    masks = [ev._match(flows, k, "outer") for k in range(n)]
    acc = ev.accept
    findings: List[Finding] = []
    info = [RuleInfo(k, "exact" if rules[k].is_exact else "opaque") for k in range(n)]
    fid = 0

    def add(t, k, j=None):
        nonlocal fid
        fid += 1
        findings.append(Finding(fid, t, k, j, rules[k].id, rules[j].id if j is not None else None))

    for k in range(n):
        if not rules[k].is_exact:
            continue
        mk = masks[k]
        if not mk.any():
            info[k].effective_empty = True
            add("redundancy_up", k)
            continue
        eff = first == k
        info[k].e_volume = int(eff.sum())
        if not eff.any():
            info[k].effective_empty = True
            # decision of P_{k-1} on B_k
            sub = flows[mk]
            earlier = np.full(len(sub), -1, dtype=np.int64)
            rem = np.arange(len(sub))
            for j in range(k):
                if len(rem) == 0:
                    break
                mm = masks[j][mk][rem]
                earlier[rem[mm]] = j
                rem = rem[~mm]
            dec_acc = np.where(earlier >= 0, acc[np.maximum(earlier, 0)], False)
            if (dec_acc != acc[k]).any():
                add("shadowing", k)
            else:
                add("redundancy_up", k)
        else:
            # does removing k change anything?  flows decided by k fall through to later rules
            sub = flows[eff]
            nxt, _ = ev.first_match(sub, start=k + 1)
            nxt_acc = np.where(nxt >= 0, acc[np.maximum(nxt, 0)], False)
            if not (nxt_acc != acc[k]).any():
                add("redundancy_down", k)
    # pair relations
    for k in range(n):
        if not rules[k].is_exact:
            continue
        for j in range(k):
            if not rules[j].is_exact or rules[j].action == rules[k].action:
                continue
            both = masks[j] & masks[k]
            if not both.any():
                continue
            k_in_j = not (masks[k] & ~masks[j]).any()
            j_in_k = not (masks[j] & ~masks[k]).any()
            if k_in_j:
                continue
            if j_in_k:
                add("generalisation", k, j)
            else:
                add("correlation", k, j)
    return Analysis("enumeration", findings, info, time.perf_counter() - t0, n)
