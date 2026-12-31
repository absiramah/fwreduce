"""Phase 3: evidence (hits, backups, requirements) and the ordered rule list of Table 4."""
from __future__ import annotations

import csv
import datetime as dt
import io
import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from . import intervals as iv
from .detect import Analysis, Finding, CONFLICT_TYPES
from .model import (SVC_MAX, IP_MAX, Box, PolicySet, box_inter, region_inter_box, region_sub_box,
                    box_point, svc_value, ip_to_int, cidr_to_iv, int_to_ip, svc_decode)

MIN_BACKUPS = 6
MIN_BACKUP_MONTHS = 12
MIN_WINDOW_DAYS = 30


# ------------------------------------------------------------------ evidence
@dataclass
class Snapshot:
    date: str                          # ISO date
    label: str
    order: List[int]                   # rule ids present, in configuration order
    hashes: Dict[int, str] = field(default_factory=dict)


@dataclass
class Evidence:
    hits: Dict[int, int] = field(default_factory=dict)
    last_used: Dict[int, str] = field(default_factory=dict)
    window_days: Optional[int] = None
    reset_in_window: bool = False
    history: List[Snapshot] = field(default_factory=list)
    requirements: List["Requirement"] = field(default_factory=list)

    def has_hits(self) -> bool:
        return bool(self.hits)

    def sorted_history(self) -> List[Snapshot]:
        return sorted(self.history, key=lambda s: s.date)


def snapshot_from_policyset(ps: PolicySet, date: str, label: str) -> Snapshot:
    act = ps.active()
    return Snapshot(date, label, [r.id for r in act], {r.id: r.body_hash for r in act})


def guess_date(name: str) -> Optional[str]:
    m = re.search(r"(20\d{2})[-_.]?(\d{2})[-_.]?(\d{2})", name)
    if m:
        try:
            return dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3))).isoformat()
        except ValueError:
            return None
    return None


def parse_hits_csv(text: str) -> Tuple[Dict[int, int], Dict[int, str]]:
    """CSV with columns policyid,hits[,last_used] (header optional; ';' or tab accepted)."""
    hits: Dict[int, int] = {}
    last: Dict[int, str] = {}
    sample = text[:2000]
    delim = ";" if sample.count(";") > sample.count(",") else ("\t" if "\t" in sample else ",")
    rd = csv.reader(io.StringIO(text), delimiter=delim)
    for row in rd:
        if not row or not row[0].strip():
            continue
        try:
            pid = int(re.sub(r"[^\d]", "", row[0]) or "x")
        except ValueError:
            continue
        try:
            h = int(float(row[1].strip().replace(",", ""))) if len(row) > 1 else 0
        except ValueError:
            continue
        hits[pid] = h
        if len(row) > 2 and row[2].strip():
            last[pid] = row[2].strip()
    return hits, last


def backups_ok(ev: Evidence, min_n: int = MIN_BACKUPS, min_months: int = MIN_BACKUP_MONTHS) -> bool:
    h = ev.sorted_history()
    if len(h) < min_n:
        return False
    try:
        d0 = dt.date.fromisoformat(h[0].date)
        d1 = dt.date.fromisoformat(h[-1].date)
    except ValueError:
        return False
    return (d1 - d0).days >= int(min_months * 30.4375)


def first_seen(ev: Evidence) -> Dict[int, int]:
    out: Dict[int, int] = {}
    for t, s in enumerate(ev.sorted_history()):
        for rid in s.order:
            out.setdefault(rid, t)
    return out


def added_after(ev: Evidence, later: int, earlier: int) -> bool:
    fs = first_seen(ev)
    return later in fs and earlier in fs and fs[later] > fs[earlier]


def moved_above_after(ev: Evidence, x: int, y: int) -> bool:
    """True if rule x was added after y, or moved from below y to above y, later than y existed."""
    fs = first_seen(ev)
    if x in fs and y in fs and fs[x] > fs[y]:
        return True
    prev_below = None
    for s in ev.sorted_history():
        if x in s.order and y in s.order:
            below = s.order.index(x) > s.order.index(y)
            if prev_below is True and not below:
                return True
            prev_below = below
    return False


# --------------------------------------------------------------- requirements
@dataclass
class Requirement:
    id: str
    kind: str                         # 'must_deny' | 'must_allow'
    src: str = "any"
    dst: str = "any"
    service: str = "any"
    ingress: str = "any"
    egress: str = "any"
    text: str = ""

    def to_box(self, ifaces: Sequence[str]) -> Box:
        n = len(ifaces)

        def ifs(s):
            if s.strip().lower() in ("", "any", "*"):
                return ((0, n - 1),)
            idx = [ifaces.index(x.strip()) for x in re.split(r"[,\s]+", s) if x.strip() in ifaces]
            return iv.norm([(i, i) for i in idx])

        return (ifs(self.ingress), ifs(self.egress), parse_addr_expr(self.src), parse_addr_expr(self.dst),
                parse_svc_expr(self.service))


def parse_addr_expr(s: str) -> iv.IvSet:
    s = (s or "any").strip()
    if s.lower() in ("any", "*", "all"):
        return ((0, IP_MAX),)
    pairs = []
    for tok in re.split(r"[,\s;]+", s):
        if not tok:
            continue
        if "-" in tok and "/" not in tok:
            a, b = tok.split("-", 1)
            pairs.append((ip_to_int(a), ip_to_int(b)))
        elif "/" in tok:
            pairs.append(cidr_to_iv(tok))
        else:
            x = ip_to_int(tok)
            pairs.append((x, x))
    return iv.norm(pairs)


_PROTO = {"tcp": 6, "udp": 17, "icmp": 1, "sctp": 132, "gre": 47, "esp": 50}


def parse_svc_expr(s: str) -> iv.IvSet:
    s = (s or "any").strip()
    if s.lower() in ("any", "*", "all"):
        return ((0, SVC_MAX),)
    pairs = []
    for tok in re.split(r"[,\s;]+", s):
        if not tok:
            continue
        pr, _, ports = tok.lower().partition("/")
        p = _PROTO.get(pr)
        if p is None:
            if pr.isdigit():
                p = int(pr)
            else:
                raise ValueError(f"unknown protocol {pr}")
        if not ports or ports in ("any", "*"):
            pairs.append((svc_value(p, 0), svc_value(p, 65535)))
        elif "-" in ports:
            a, b = ports.split("-", 1)
            pairs.append((svc_value(p, int(a)), svc_value(p, int(b))))
        else:
            pairs.append((svc_value(p, int(ports)), svc_value(p, int(ports))))
    return iv.norm(pairs)


def allow_regions(ps: PolicySet, analysis: Analysis) -> Tuple[List[Box], List[Box]]:
    """Certainly accepted flows (effective regions of exact accept rules) and the outer sets
    of opaque rules (flows whose decision is uncertain)."""
    rules = ps.active()
    allow: List[Box] = []
    unc: List[Box] = []
    for k, r in enumerate(rules):
        if r.is_exact:
            if r.action == "accept":
                allow.extend(analysis.info[k].E)
        else:
            unc.append(r.outer)
    return allow, unc


def check_requirements(ps: PolicySet, analysis: Analysis, reqs: Sequence[Requirement]) -> List[dict]:
    """Violation of each requirement with a counterexample flow (lowest point of the region)."""
    allow, unc = allow_regions(ps, analysis)
    out = []
    for rq in reqs:
        try:
            q = rq.to_box(ps.ifaces)
        except Exception as e:  # malformed requirement
            out.append({"id": rq.id, "violated": None, "error": str(e)})
            continue
        if any(len(x) == 0 for x in q):
            out.append({"id": rq.id, "violated": None, "error": "empty region"})
            continue
        if rq.kind == "must_deny":
            viol = region_inter_box(allow, q)
        else:
            rest = [q]
            for a in allow + unc:
                rest = region_sub_box(rest, a)
                if not rest:
                    break
            viol = rest
        cex = [int(x) for x in box_point(viol[0])] if viol else None
        out.append({"id": rq.id, "kind": rq.kind, "violated": bool(viol), "counterexample": cex,
                    "boxes": len(viol)})
    return out


def violation_region(ps: PolicySet, analysis: Analysis, reqs: Sequence[Requirement]) -> List[Box]:
    allow, unc = allow_regions(ps, analysis)
    region: List[Box] = []
    for rq in reqs:
        try:
            q = rq.to_box(ps.ifaces)
        except Exception:
            continue
        if any(len(x) == 0 for x in q):
            continue
        if rq.kind == "must_deny":
            region.extend(region_inter_box(allow, q))
        else:
            rest = [q]
            for a in allow + unc:
                rest = region_sub_box(rest, a)
                if not rest:
                    break
            region.extend(rest)
    return region


# ---------------------------------------------------------- classification
LABELS = ("probable_error", "intended_exception", "undecided")


def conflict_region(ps: PolicySet, f: Finding) -> List[Box]:
    rules = ps.active()
    if f.type == "shadowing":
        out: List[Box] = []
        for j in f.coverers:
            if rules[j].action != rules[f.rule].action:
                out.extend(region_inter_box([rules[f.rule].outer], rules[j].outer))
        return out
    return f.region


def classify_conflicts(ps: PolicySet, analysis: Analysis, ev: Evidence,
                       order: Sequence[int] = (1, 2, 3, 4), disabled: Sequence[int] = ()) -> List[dict]:
    """Assign the label of the first rule of Table 4 that fires, for each conflict.

    ``order`` and ``disabled`` support the sensitivity analysis of the proposal
    (permuting rules 2 to 4 and removing each in turn).
    """
    rules = ps.active()
    bk_ok = backups_ok(ev)
    viol = violation_region(ps, analysis, ev.requirements) if ev.requirements else []
    low_window = ev.window_days is not None and ev.window_days < MIN_WINDOW_DAYS
    out = []
    for f in analysis.findings:
        if f.type not in CONFLICT_TYPES:
            continue
        rk = rules[f.rule]
        res = {"finding": f.id, "type": f.type, "rule_id": f.rule_id, "other_id": f.other_id,
               "label": "undecided", "rule": 5, "confidence": "normal", "skipped_backups": False,
               "baseline_all_error": "probable_error", "reason": "",
               "coverer_ids": [rules[j].id for j in f.coverers]}
        has_c = (rk.comment or "") != "" or (f.other is not None and (rules[f.other].comment or "") != "")
        res["baseline_comment"] = "intended_exception" if has_c else "probable_error"
        if f.uncertain:
            res["reason"] = "opaque_or_unresolved"
            out.append(res)
            continue
        reg = conflict_region(ps, f)
        decided = False
        for rule_no in order:
            if rule_no in disabled:
                continue
            if rule_no == 1:
                if viol and reg and any(box_inter(a, b) is not None for a in reg for b in viol):
                    res.update(label="probable_error", rule=1, reason="requirement_violated")
                    decided = True
            elif rule_no == 2:
                if f.type == "generalisation" and f.other is not None and (rules[f.other].comment or "").strip():
                    res.update(label="intended_exception", rule=2, reason="narrow_rule_commented")
                    if low_window or ev.reset_in_window:
                        res["confidence"] = "low"
                    decided = True
            elif rule_no == 3:
                if f.type == "generalisation" and f.other is not None:
                    if not bk_ok:
                        res["skipped_backups"] = True
                    else:
                        a = rules[f.rule].id
                        b = rules[f.other].id
                        both_hits = ev.hits.get(a, 0) > 0 and ev.hits.get(b, 0) > 0
                        if both_hits or added_after(ev, b, a):
                            res.update(label="intended_exception", rule=3,
                                       reason="both_hits" if both_hits else "narrow_added_later")
                            if both_hits and (low_window or ev.reset_in_window):
                                res["confidence"] = "low"
                            decided = True
            elif rule_no == 4:
                if f.type == "shadowing":
                    if not bk_ok:
                        res["skipped_backups"] = True
                    else:
                        y = rules[f.rule].id
                        if any(moved_above_after(ev, rules[j].id, y) for j in f.coverers
                               if rules[j].action != rk.action):
                            res.update(label="probable_error", rule=4, reason="shadowing_added_later")
                            decided = True
            if decided:
                break
        if not decided:
            res["reason"] = "no_evidence"
            res["rule"] = 5
        else:
            res["skipped_backups"] = False if res["rule"] != 5 else res["skipped_backups"]
        out.append(res)
    return out


def sensitivity_orders() -> List[Tuple[str, Tuple[int, ...], Tuple[int, ...]]]:
    """Orders (permutations of rules 2-4 with 1 first) and single-rule removals."""
    import itertools
    res = []
    for perm in itertools.permutations((2, 3, 4)):
        res.append((f"order 1,{perm[0]},{perm[1]},{perm[2]}", (1,) + perm, ()))
    for r in (1, 2, 3, 4):
        res.append((f"without rule {r}", (1, 2, 3, 4), (r,)))
    return res


def evidence_from_generated(g, requirements=None) -> Evidence:
    hist = [Snapshot(h["date"], h.get("label", ""), list(h["order"]), dict(h.get("hashes", {})))
            for h in g.history]
    return Evidence(hits=dict(g.hits), window_days=g.params.window_days, history=hist,
                    requirements=list(requirements or []))
