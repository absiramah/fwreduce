"""Experiments E1-E6.  Every function returns a JSON-serialisable dict."""
from __future__ import annotations

import dataclasses
import random
import time
from collections import Counter
from typing import Callable, Dict, List, Optional

import numpy as np

from . import detect, device as dev, evidence as ev_mod, scoring, stats
from .detect import CONFLICT_TYPES, ALL_TYPES, analyse_exact, analyse_pairwise, compare_findings, enumerate_truth
from .generator import GenParams, generate
from .model import PolicySet
from .probes import generate_probes
from .reduce import reduce_policy
from .verify import verify_equivalence, HAVE_Z3

Progress = Optional[Callable[[float, str], None]]


def _p(progress: Progress, x: float, msg: str):
    if progress:
        progress(min(1.0, max(0.0, x)), msg)


def _gp(**kw) -> GenParams:
    names = {f.name for f in dataclasses.fields(GenParams)}
    return GenParams(**{k: v for k, v in kw.items() if k in names})


# ------------------------------------------------------------------------ E1
def e1_model_vs_device(ps: PolicySet, flows_n: int = 10000, seed: int = 0, source: str = "simulated",
                       conf_text: Optional[str] = None, alter_rules: int = 0, answers_csv: Optional[str] = None,
                       rest: Optional[dev.RestDevice] = None, progress: Progress = None) -> dict:
    """Agreement of the model with device answers on at least 10,000 structured probes."""
    _p(progress, 0.05, "probes")
    flows = dev.generate_probes if False else generate_probes([ps], flows_n, seed)
    ev = ps.evaluator()
    macc, mcert, midx = ev.decisions(flows)
    rules = ps.active()
    mids = np.array([rules[i].id if i >= 0 else 0 for i in midx])
    note = ""
    if source == "csv" and answers_csv:
        flows, dacc, dids = dev.parse_answers_csv(answers_csv, ps)
        macc, mcert, midx = ev.decisions(flows)
        mids = np.array([rules[i].id if i >= 0 else 0 for i in midx])
    elif source == "rest" and rest is not None:
        dacc, dids = [], []
        for i, f in enumerate(flows):
            r = rest.lookup(ps, f)
            dids.append(r["policy_id"])
            dacc.append(r["policy_id"] != 0 and next((x.action == "accept" for x in rules if x.id == r["policy_id"]), False))
            if i % 50 == 0:
                _p(progress, 0.1 + 0.8 * i / len(flows), "device")
        dacc, dids = np.array(dacc), np.array(dids)
    else:
        if conf_text is None:
            raise ValueError("simulated source needs the configuration text")
        d = dev.simulated_device(conf_text, ps.name, "root", flows, alter_rules, seed)
        dacc, dids = d["accept"], d["rule_id"]
        note = "self-check: the 'device' is a second parse of the exported text, not a real device"
    n = len(flows)
    certain = mcert
    agree_dec = (macc == dacc)
    agree_rule = (mids == dids)
    n_c = int(certain.sum())
    k_dec = int(agree_dec[certain].sum())
    k_rule = int(agree_rule[certain].sum())
    lo, hi = stats.clopper_pearson(k_dec, n_c)
    rlo, rhi = stats.clopper_pearson(k_rule, n_c)
    per_rule: Dict[int, dict] = {}
    for rid, ok, c in zip(mids, agree_rule, certain):
        if not c:
            continue
        d = per_rule.setdefault(int(rid), {"n": 0, "ok": 0})
        d["n"] += 1
        d["ok"] += int(ok)
    dist = sorted(({"rule_id": k, **v, "rate": v["ok"] / v["n"]} for k, v in per_rule.items()), key=lambda x: x["rate"])
    mism = np.where((~agree_rule | ~agree_dec) & certain)[0][:20]
    _p(progress, 1, "done")
    return {"source": source, "note": note, "n": int(n), "n_certain": n_c, "n_uncertain": int(n - n_c),
            "decision": {"k": k_dec, "rate": k_dec / n_c if n_c else None, "ci": [lo, hi],
                         "meets_98": (lo is not None and lo >= 0.98), "meets_99": (lo is not None and lo >= 0.99)},
            "policy_id": {"k": k_rule, "rate": k_rule / n_c if n_c else None, "ci": [rlo, rhi]},
            "per_rule": dist[:200], "rules_probed": len(per_rule), "rules_total": len(rules),
            "mismatches": [{"flow": [int(x) for x in flows[i]], "model_id": int(mids[i]), "device_id": int(dids[i]),
                            "model_accept": bool(macc[i]), "device_accept": bool(dacc[i])} for i in mism]}


# ------------------------------------------------------------------------ E2
def e2_exact_vs_pairwise(sizes=(50, 100, 200, 500), seeds: int = 10, enum_seeds: int = 5, base_seed: int = 100,
                         time_budget_s: float = 600.0, progress: Progress = None, **gen_kw) -> dict:
    t_start = time.perf_counter()
    rows = []
    total = len(sizes) * seeds + enum_seeds
    done = 0
    for n in sizes:
        recs = []
        for s in range(seeds):
            if time.perf_counter() - t_start > time_budget_s:
                break
            g = generate(_gp(n_rules=n, seed=base_seed + s, **gen_kw))
            t0 = time.perf_counter()
            ex = analyse_exact(g.ps)
            te = time.perf_counter() - t0
            t0 = time.perf_counter()
            pw = analyse_pairwise(g.ps)
            tp = time.perf_counter() - t0
            cmp = compare_findings(ex, pw)
            recs.append({"seed": base_seed + s, "t_exact": te, "t_pair": tp, "cmp": cmp,
                         "n_exact": len(ex.findings), "n_pair": len(pw.findings)})
            done += 1
            _p(progress, done / total * 0.9, f"n={n} seed={s}")
        if not recs:
            continue
        rec_p = [r["cmp"]["all"]["recall"] if r["cmp"]["all"]["recall"] is not None else 1.0 for r in recs]
        pre_p = [r["cmp"]["all"]["precision"] if r["cmp"]["all"]["precision"] is not None else 1.0 for r in recs]
        by_type = {}
        for t in ALL_TYPES:
            tp = sum(r["cmp"][t]["tp"] for r in recs); fp = sum(r["cmp"][t]["fp"] for r in recs)
            fn = sum(r["cmp"][t]["fn"] for r in recs)
            by_type[t] = {"tp": tp, "fp": fp, "fn": fn,
                          "precision": tp / (tp + fp) if tp + fp else None, "recall": tp / (tp + fn) if tp + fn else None}
        rows.append({"n_rules": n, "seeds": len(recs), "t_exact_mean": float(np.mean([r["t_exact"] for r in recs])),
                     "t_pair_mean": float(np.mean([r["t_pair"] for r in recs])),
                     "pair_recall": rec_p, "pair_precision": pre_p,
                     "recall_vs_exact": stats.paired_summary([1.0] * len(rec_p), rec_p, seed=n),
                     "by_type": by_type,
                     "findings_exact_mean": float(np.mean([r["n_exact"] for r in recs])),
                     "findings_pair_mean": float(np.mean([r["n_pair"] for r in recs]))})
    # exhaustive enumeration on a reduced domain (ground truth)
    enum = []
    for s in range(enum_seeds):
        g = generate(_gp(n_rules=25, seed=900 + s, domain="reduced", opaque_share=0.0, **{k: v for k, v in gen_kw.items() if k != "opaque_share"}))
        ex = analyse_exact(g.ps)
        tr = enumerate_truth(g.ps, g.domain_values)
        c = compare_findings(tr, ex)["all"]
        enum.append({"seed": 900 + s, "truth": len(tr.findings), "exact": len(ex.findings),
                     "tp": c["tp"], "fp": c["fp"], "fn": c["fn"]})
        done += 1
        _p(progress, 0.9 + 0.1 * (s + 1) / enum_seeds, "enumeration")
    return {"rows": rows, "enumeration": enum,
            "enumeration_agree": all(e["fp"] == 0 and e["fn"] == 0 for e in enum)}


# ------------------------------------------------------------------------ E3
def e3_classification(n_rules=150, seeds: int = 10, base_seed: int = 200, verdicts: Optional[Dict[str, str]] = None,
                      progress: Progress = None, **gen_kw) -> dict:
    """Table 4 against two baselines.  Reference = the generator's intended label (or imported verdicts)."""
    methods = ("table4", "all_error", "comment_only")
    conf = {m: {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "decided": 0, "n": 0} for m in methods}
    by_rule = Counter()
    per_seed = []
    for s in range(seeds):
        g = generate(_gp(n_rules=n_rules, seed=base_seed + s, **gen_kw))
        a = analyse_exact(g.ps)
        evd = ev_mod.evidence_from_generated(g)
        cl = ev_mod.classify_conflicts(g.ps, a, evd)
        lab = verdicts or g.labels
        ps_row = {m: {"tp": 0, "fp": 0, "fn": 0, "tn": 0} for m in methods}
        for c in cl:
            ref = lab.get(f"{c['type']}:{c['rule_id']}:{c['other_id']}")
            if ref is None and c["type"] == "shadowing":
                for cid in c.get("coverer_ids", []):
                    ref = lab.get(f"shadowing:{c['rule_id']}:{cid}")
                    if ref is not None:
                        break
            if ref is None:
                continue
            pred = {"table4": c["label"], "all_error": c["baseline_all_error"], "comment_only": c["baseline_comment"]}
            by_rule[c["rule"]] += 1
            for m in methods:
                d = conf[m]
                d["n"] += 1
                p = pred[m]
                if p != "undecided":
                    d["decided"] += 1
                pos = ref == "probable_error"
                if p == "probable_error":
                    d["tp" if pos else "fp"] += 1; ps_row[m]["tp" if pos else "fp"] += 1
                else:
                    d["fn" if pos else "tn"] += 1; ps_row[m]["fn" if pos else "tn"] += 1
        per_seed.append(ps_row)
        _p(progress, (s + 1) / seeds, f"seed {s}")
    out = {}
    for m, d in conf.items():
        tp, fp, fn, tn = d["tp"], d["fp"], d["fn"], d["tn"]
        n = d["n"]
        out[m] = {**d, "precision": tp / (tp + fp) if tp + fp else None, "recall": tp / (tp + fn) if tp + fn else None,
                  "accuracy": (tp + tn) / n if n else None, "coverage": d["decided"] / n if n else None,
                  "precision_ci": stats.clopper_pearson(tp, tp + fp), "recall_ci": stats.clopper_pearson(tp, tp + fn)}
    def f1(r):
        p, rc = r["precision"], r["recall"]
        return 2 * p * rc / (p + rc) if p and rc else 0.0
    def seed_f1(row, m):
        tp, fp, fn = row[m]["tp"], row[m]["fp"], row[m]["fn"]
        return 2 * tp / (2 * tp + fp + fn) if (2 * tp + fp + fn) else 1.0
    comp = {m: stats.paired_summary([seed_f1(r, "table4") for r in per_seed], [seed_f1(r, m) for r in per_seed], seed=3)
            for m in ("all_error", "comment_only")}
    return {"methods": out, "decided_by_rule": dict(by_rule), "paired_f1_table4_minus": comp, "seeds": seeds,
            "reference": "imported verdicts" if verdicts else "generator intended labels (synthetic)"}


# ------------------------------------------------------------------------ E4
def _mutate(ps: PolicySet, kind: str, rng: random.Random) -> Optional[PolicySet]:
    rules = ps.all_rules
    exact = [i for i, r in enumerate(rules) if r.enabled and r.is_exact]
    if not exact:
        return None
    i = rng.choice(exact)
    r = rules[i]
    new = list(rules)
    if kind == "flip_action":
        new[i] = dataclasses.replace(r, action="deny" if r.action == "accept" else "accept")
    elif kind == "drop_rule":
        del new[i]
    elif kind == "narrow":
        d = rng.choice([d for d in (2, 3, 4) if sum(h - l + 1 for l, h in r.outer[d]) > 1] or [None]) \
            if any(sum(h - l + 1 for l, h in r.outer[d]) > 1 for d in (2, 3, 4)) else None
        if d is None:
            return None
        s = list(r.outer[d])
        lo, hi = s[-1]
        s[-1] = (lo, hi - 1) if hi > lo else None
        s = tuple(x for x in s if x)
        if not s:
            return None
        box = tuple(s if k == d else r.outer[k] for k in range(5))
        new[i] = dataclasses.replace(r, inner=box, outer=box)
    elif kind == "swap_order":
        j = min(len(new) - 1, i + 1)
        if j == i:
            return None
        new[i], new[j] = new[j], new[i]
    else:
        return None
    return ps.copy_with(new)


def e4_reduce_verify(n_rules=60, seeds: int = 5, base_seed: int = 300, n_flows: int = 100000, mutations: int = 20,
                     use_z3: bool = True, progress: Progress = None, **gen_kw) -> dict:
    runs = []
    mut = {k: {"n": 0, "v1": 0, "v2": 0, "v3": 0, "any": 0, "equivalent_mutants": 0}
           for k in ("flip_action", "drop_rule", "narrow", "swap_order")}
    total = seeds * (1 + mutations)
    step = 0
    for s in range(seeds):
        g = generate(_gp(n_rules=n_rules, seed=base_seed + s, **gen_kw))
        a = analyse_exact(g.ps)
        t0 = time.perf_counter()
        res = reduce_policy(g.ps, a, n_flows=n_flows, seed=s, use_z3=use_z3)
        dt_ = time.perf_counter() - t0
        st = Counter(r.status for r in res["results"])
        runs.append({"seed": base_seed + s, "before": res["n_before"], "after": res["n_after"],
                     "removed": res["removed"], "merged": res["merged"], "status": dict(st),
                     "final": res["final"]["verdict"] if res["final"] else "no-change", "seconds": dt_,
                     "z3_used": bool(res["final"] and res["final"]["z3_used"])})
        step += 1
        _p(progress, step / total, f"reduce {s}")
        rng = random.Random(s)
        base = res["reduced"]
        for m in range(mutations):
            kind = rng.choice(list(mut))
            mp = _mutate(base, kind, rng)
            step += 1
            if mp is None:
                continue
            v = verify_equivalence(base, mp, n_flows=min(n_flows, 20000), seed=m, use_z3=use_z3, z3_timeout_ms=5000)
            d = mut[kind]
            d["n"] += 1
            if v["verdict"] == "equivalent":
                d["equivalent_mutants"] += 1
            d["v1"] += int(not v["v1"]["ok"])
            d["v2"] += int(not v["v2"]["ok"])
            d["v3"] += int(v["v3"]["status"] == "different")
            d["any"] += int(v["verdict"] in ("different", "disagree"))
            _p(progress, step / total, f"mutation {kind}")
    return {"runs": runs, "mutations": mut, "z3_available": HAVE_Z3,
            "reduction_mean": float(np.mean([1 - r["after"] / r["before"] for r in runs])) if runs else None}


# ------------------------------------------------------------------------ E5
def e5_ranking(n_rules=150, seeds: int = 10, base_seed: int = 400, progress: Progress = None, **gen_kw) -> dict:
    ks = (10, 20)
    acc = {m: {k: [] for k in ks} for m in ("position", "risk", "risk_usage", "usage_only", "unused_first")}
    sens = Counter()
    sens_total = 0
    for s in range(seeds):
        g = generate(_gp(n_rules=n_rules, seed=base_seed + s, **gen_kw))
        a = analyse_exact(g.ps)
        evd = ev_mod.evidence_from_generated(g)
        items = scoring.score_items(g.ps, a, evd)
        if not items:
            continue
        lab = scoring.worth_acting(g.ps, evd, items)
        rk = scoring.rankings(items)
        for m, order in rk.items():
            for k in ks:
                v = scoring.precision_at_k(order, lab, k)
                if v is not None:
                    acc[m][k].append(v)
        base = ev_mod.classify_conflicts(g.ps, a, evd)
        for name, order, dis in ev_mod.sensitivity_orders():
            alt = ev_mod.classify_conflicts(g.ps, a, evd, order, dis)
            ch = sum(1 for x, y in zip(base, alt) if x["label"] != y["label"])
            sens[name] += ch
        sens_total += len(base)
        _p(progress, (s + 1) / seeds, f"seed {s}")
    summ = {m: {str(k): {"mean": float(np.mean(v)) if v else None, "values": v} for k, v in d.items()} for m, d in acc.items()}
    comp = {}
    for k in ks:
        for m in ("position", "risk", "unused_first"):
            a1, a2 = acc["risk_usage"][k], acc[m][k]
            if a1 and len(a1) == len(a2):
                comp[f"risk_usage_vs_{m}@{k}"] = stats.paired_summary(a1, a2, seed=k)
    return {"precision_at_k": summ, "comparisons": comp,
            "sensitivity": {n: {"changed": c, "of": sens_total, "share": c / sens_total if sens_total else None}
                            for n, c in sens.items()}}


# ------------------------------------------------------------------------ E6
def e6_case_study(ps: PolicySet, ev: ev_mod.Evidence, n_flows: int = 100000, use_z3: bool = True, progress: Progress = None) -> dict:
    _p(progress, 0.05, "analysis")
    a = analyse_exact(ps)
    cl = ev_mod.classify_conflicts(ps, a, ev)
    _p(progress, 0.3, "ranking")
    items = scoring.score_items(ps, a, ev) if ev.has_hits() else []
    _p(progress, 0.4, "reduction")
    res = reduce_policy(ps, a, n_flows=n_flows, use_z3=use_z3, progress=lambda x, m: _p(progress, 0.4 + 0.55 * x, m))
    rules = ps.active()
    return {"name": ps.name, "rules": len(rules), "opaque": sum(1 for r in rules if not r.is_exact),
            "opaque_share": ps.opaque_share(), "anomalies": a.count_by_type(),
            "classification": dict(Counter(c["label"] for c in cl)),
            "by_rule": dict(Counter(c["rule"] for c in cl)),
            "zero_hit": sum(1 for r in rules if ev.hits and ev.hits.get(r.id, 0) == 0),
            "backups_ok": ev_mod.backups_ok(ev), "n_backups": len(ev.history), "window_days": ev.window_days,
            "items_scored": len(items), "reduction": {"before": res["n_before"], "after": res["n_after"],
                                                      "removed": res["removed"], "merged": res["merged"],
                                                      "final": res["final"]["verdict"] if res["final"] else "no-change"}}
