"""Phase 5: prioritisation by usage.  P(c) = w_r R(c) + w_u U(c), R = (A + B + T) / 3."""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence

import numpy as np

from . import intervals as iv
from .detect import Analysis, Finding, CONFLICT_TYPES
from .evidence import Evidence
from .model import Box, PolicySet, region_projection
from .reduce import Proposal, generate_proposals
from .stats import percentile_rank_strict

T_VALUES = {"shadowing": 1.0, "correlation": 0.8, "generalisation": 0.6, "redundancy_up": 0.4,
            "redundancy_down": 0.3, "merge": 0.2}


def breadth(ps: PolicySet, region: Sequence[Box]) -> float:
    """B = (1/5) sum_d log(1+|X_d|) / log(1+|U_d|), X_d the projection of the affected region."""
    if not region:
        return 0.0
    tot = 0.0
    for d in range(5):
        x = iv.size(region_projection(region, d))
        u = iv.size(ps.universe[d])
        tot += math.log1p(x) / math.log1p(u) if u > 0 else 0.0
    return tot / 5.0


def _items(ps: PolicySet, analysis: Analysis) -> List[dict]:
    """Findings plus merge candidates, as items to be ranked."""
    rules = ps.active()
    items: List[dict] = []
    for f in analysis.findings:
        if f.uncertain:
            continue
        later = rules[f.rule]
        if f.type == "shadowing":
            reg = []
            from .evidence import conflict_region
            reg = conflict_region(ps, f) or f.region
        else:
            reg = f.region
        items.append({"kind": "conflict" if f.type in CONFLICT_TYPES else "cleanup", "type": f.type,
                      "finding": f.id, "later": f.rule, "involved": [f.rule] + ([f.other] if f.other is not None else [])
                      + (f.coverers if f.type == "shadowing" else []),
                      "affected": f.rule if f.type not in CONFLICT_TYPES else None, "region": reg,
                      "rule_ids": [rules[i].id for i in ([f.other] if f.other is not None else []) + [f.rule]],
                      "usage_rules": (f.coverers if f.type == "shadowing" and f.coverers else
                                      ([f.rule] + ([f.other] if f.other is not None else [])))})
    for p in generate_proposals(ps, analysis):
        if p.type == "merge" and not p.advisory:
            ra, rb = rules[p.pos[0]], rules[p.pos[1]]
            items.append({"kind": "cleanup", "type": "merge", "finding": None, "later": p.pos[1],
                          "involved": list(p.pos), "affected": p.pos[0], "region": [p.merged_box],
                          "rule_ids": [ra.id, rb.id], "usage_rules": list(p.pos)})
    return items


def score_items(ps: PolicySet, analysis: Analysis, ev: Evidence, w_r: float = 0.5, w_u: float = 0.5,
                items: Optional[List[dict]] = None) -> List[dict]:
    rules = ps.active()
    items = items if items is not None else _items(ps, analysis)
    have_hits = ev.has_hits()
    hit_vec = [ev.hits.get(r.id, 0) for r in rules]
    pct = percentile_rank_strict(hit_vec) if have_hits else [0.0] * len(rules)
    out = []
    for it in items:
        later = rules[it["later"]]
        A = 1.0 if later.action == "accept" else 0.5
        B = breadth(ps, it["region"])
        T = T_VALUES[it["type"]]
        R = (A + B + T) / 3.0
        if have_hits:
            if it["kind"] == "cleanup":
                # clean-up: one minus the percentile of the affected rule(s)
                U = 1.0 - max(pct[i] for i in it["usage_rules"]) if it["type"] != "merge" else \
                    1.0 - float(np.mean([pct[i] for i in it["usage_rules"]]))
            else:
                U = max(pct[i] for i in it["usage_rules"])
            U_single = 1.0 - (pct[it["usage_rules"][0]] if it["type"] != "merge" else
                              float(np.mean([pct[i] for i in it["usage_rules"]])))
        else:
            U = None
            U_single = None
        P = (w_r * R + w_u * U) if U is not None else None
        d = dict(it)
        d.update({"A": A, "B": B, "T": T, "R": R, "U": U, "U_single": U_single, "P": P})
        out.append(d)
    return out


def rankings(items: List[dict]) -> Dict[str, List[int]]:
    """Orders (indices into items) for: configuration order, risk only, risk with usage,
    usage alone and a single direction (unused first)."""
    n = len(items)
    pos = sorted(range(n), key=lambda i: (items[i]["later"], items[i]["type"]))
    risk = sorted(range(n), key=lambda i: (-items[i]["R"], items[i]["later"]))
    res = {"position": pos, "risk": risk}
    if all(it["P"] is not None for it in items):
        res["risk_usage"] = sorted(range(n), key=lambda i: (-items[i]["P"], items[i]["later"]))
        res["usage_only"] = sorted(range(n), key=lambda i: (-items[i]["U"], items[i]["later"]))
        res["unused_first"] = sorted(range(n), key=lambda i: (-items[i]["U_single"], items[i]["later"]))
    return res


def worth_acting(ps: PolicySet, ev: Evidence, items: List[dict]) -> List[bool]:
    """Generator reference: a conflict between rules that both receive hits, and an unreachable or
    redundant rule with zero hits, are worth acting on; every other finding is not."""
    rules = ps.active()
    lab = []
    for it in items:
        ids = it["rule_ids"]
        if it["kind"] == "conflict":
            if it["type"] == "shadowing":
                rs = [rules[it["later"]].id] + [rules[j].id for j in it["usage_rules"]]
            else:
                rs = ids
            lab.append(all(ev.hits.get(i, 0) > 0 for i in rs))
        else:
            lab.append(all(ev.hits.get(i, 0) == 0 for i in ids))
    return lab


def precision_at_k(order: Sequence[int], labels: Sequence[bool], k: int) -> Optional[float]:
    if k <= 0 or len(order) == 0:
        return None
    top = list(order)[:k]
    return sum(1 for i in top if labels[i]) / len(top)
