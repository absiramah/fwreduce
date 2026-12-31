"""Phase 4: reduction proposals, sequential application and verification."""
from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence

import numpy as np

from . import intervals as iv
from .detect import Analysis, Finding, analyse_exact
from .model import Box, PolicySet, Rule, box_inter, box_is_empty, box_overlaps, box_subset
from .verify import verify_equivalence

RAW_KEYS = ("srcintf", "dstintf", "srcaddr", "dstaddr", "service")


@dataclass
class Proposal:
    id: int
    type: str                       # remove_unreachable | remove_redundant | merge
    pos: List[int]                  # positions (active list) of the rules concerned; first = kept for merge
    rule_ids: List[int]
    finding_id: Optional[int] = None
    reason: str = ""
    advisory: bool = False          # attributes differ: reported, not proposed as verified reduction
    merged_dim: Optional[int] = None
    merged_box: Optional[Box] = None
    note: str = ""


def generate_proposals(ps: PolicySet, analysis: Analysis) -> List[Proposal]:
    rules = ps.active()
    props: List[Proposal] = []
    pid = 0

    def new(type_, pos, finding=None, reason="", advisory=False, **kw) -> Proposal:
        nonlocal pid
        pid += 1
        p = Proposal(pid, type_, pos, [rules[i].id for i in pos], finding.id if finding else None,
                     reason, advisory, **kw)
        props.append(p)
        return p

    removed = set()
    for f in analysis.findings:
        if f.uncertain:
            continue
        r = rules[f.rule]
        if not r.is_exact or analysis.info[f.rule].status != "exact" or r.raw.get("pseudo"):
            continue
        if f.type in ("shadowing", "redundancy_up"):
            new("remove_unreachable", [f.rule], f, "effective region empty")
            removed.add(f.rule)
        elif f.type == "redundancy_down":
            ok = all(rules[j].attrs == r.attrs for j in f.takeover)
            if f.note == "implicit-deny" and r.attrs != ():
                ok = False
            new("remove_redundant", [f.rule], f, "removal leaves behaviour unchanged",
                advisory=not ok,
                note="" if ok else "attributes outside the model differ from the rules that take over")
            if ok:
                removed.add(f.rule)
    # merges: same action and attributes, agree in four of five dimensions
    n = len(rules)
    for d in range(5):
        buckets: Dict[tuple, List[int]] = {}
        for k, r in enumerate(rules):
            if not r.is_exact or box_is_empty(r.outer) or k in removed or r.raw.get("pseudo"):
                continue
            key = (r.action, r.attrs, tuple(r.outer[x] for x in range(5) if x != d))
            buckets.setdefault(key, []).append(k)
        for key, ks in buckets.items():
            for a, b in zip(ks, ks[1:]):
                if a in removed or b in removed:
                    continue
                ra, rb = rules[a], rules[b]
                if ra.outer[d] == rb.outer[d] or box_subset(ra.outer, rb.outer) or box_subset(rb.outer, ra.outer):
                    continue
                if any(box_overlaps(rules[m].outer, ra.outer) or box_overlaps(rules[m].outer, rb.outer)
                       for m in range(a + 1, b)):
                    continue
                mb = list(ra.outer)
                mb[d] = iv.union(ra.outer[d], rb.outer[d])
                new("merge", [a, b], None, f"agree in four dimensions; union of {('ingress','egress','source','destination','service')[d]}",
                    merged_dim=d, merged_box=tuple(mb))
                removed.add(b)
    return props


def apply_proposal(ps: PolicySet, p: Proposal) -> PolicySet:
    """Return a new policy with the proposal applied (active-list positions refer to ps.active())."""
    act = ps.active()
    drop = set()
    replace: Dict[int, Rule] = {}
    if p.type in ("remove_unreachable", "remove_redundant"):
        drop = {act[i].pos for i in p.pos}
    elif p.type == "merge":
        ra, rb = act[p.pos[0]], act[p.pos[1]]
        d = p.merged_dim
        raw = {k: list(ra.raw.get(k, [])) for k in RAW_KEYS}
        key = RAW_KEYS[d]
        raw[key] = list(dict.fromkeys(raw.get(key, []) + rb.raw.get(key, [])))
        nr = Rule(ra.pos, ra.id, ra.name or f"merged-{ra.id}-{rb.id}", ra.action, True, ra.comment,
                  p.merged_box, p.merged_box, "exact", [], ra.attrs, raw, ra.body_hash)
        replace[ra.pos] = nr
        drop = {rb.pos}
    rules = []
    for r in ps.all_rules:
        if r.pos in drop:
            continue
        rules.append(replace.get(r.pos, r))
    return ps.copy_with(rules, ps.name)


@dataclass
class ReductionResult:
    proposal: Proposal
    status: str                 # accepted | refused | unverified | disagree | advisory
    verification: Optional[dict] = None


def reduce_policy(ps: PolicySet, analysis: Optional[Analysis] = None, n_flows: int = 100_000,
                  seed: int = 0, use_z3: bool = True, z3_timeout_ms: int = 20000,
                  progress: Optional[Callable[[float, str], None]] = None,
                  allow_without_z3: bool = True, include: Optional[Sequence[int]] = None) -> dict:
    """Apply proposals one at a time; accept each only when V1, V2 and V3 agree on equivalence.

    The proposals are checked against the policy as it stands after the earlier
    accepted ones; after all of them the whole reduced policy is compared with the original.
    """
    analysis = analysis or analyse_exact(ps)
    props = generate_proposals(ps, analysis)
    results: List[ReductionResult] = []
    current = ps
    # positions refer to the original active list, so map rules through ids
    id_pos = {r.id: i for i, r in enumerate(ps.active())}
    todo = [p for p in props if (include is None or p.id in include)]
    for idx, p in enumerate(todo):
        if progress:
            progress(idx / max(1, len(todo)), f"proposal {p.id}")
        if p.advisory:
            results.append(ReductionResult(p, "advisory"))
            continue
        cur_ids = {r.id: i for i, r in enumerate(current.active())}
        if any(rid not in cur_ids for rid in p.rule_ids):
            results.append(ReductionResult(p, "refused", {"verdict": "skipped", "note": "rule no longer present"}))
            continue
        q = Proposal(**{**p.__dict__, "pos": [cur_ids[rid] for rid in p.rule_ids]})
        cand = apply_proposal(current, q)
        v = verify_equivalence(current, cand, n_flows=n_flows, seed=seed + idx, use_z3=use_z3,
                               z3_timeout_ms=z3_timeout_ms, focus=p.rule_ids)
        if v["verdict"] == "equivalent":
            status = "accepted"
            if not v["z3_used"] and not allow_without_z3:
                status = "unverified"
        elif v["verdict"] == "different":
            status = "refused"
        elif v["verdict"] == "disagree":
            status = "disagree"
        else:
            status = "unverified"
        results.append(ReductionResult(p, status, v))
        if status == "accepted":
            current = cand
    final = None
    if any(r.status == "accepted" for r in results):
        final = verify_equivalence(ps, current, n_flows=n_flows, seed=seed + 999, use_z3=use_z3,
                                   z3_timeout_ms=z3_timeout_ms)
    if progress:
        progress(1.0, "done")
    acc = [r for r in results if r.status == "accepted"]
    return {"proposals": props, "results": results, "reduced": current, "final": final,
            "n_before": len(ps.active()), "n_after": len(current.active()),
            "accepted": len(acc),
            "removed": sum(1 for r in acc if r.proposal.type != "merge"),
            "merged": sum(1 for r in acc if r.proposal.type == "merge")}
