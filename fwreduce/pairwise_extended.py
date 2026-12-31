"""Extended pairwise baseline (thesis Section 5.3).

The plain pairwise method compares each rule with each earlier rule only.
This variant adds two things that need no region computation:
  * the implicit deny, treated as a final rule that matches every flow, and
  * opaque rules, compared through their outer bounds (their conflicts are
    reported, as in the exact method, but they are never declared redundant).
It returns a set of (type, rule_id, other_id) tuples; other_id is None for
redundancy and shadowing findings.
"""
from .model import box_inter, box_subset, box_overlaps, box_is_empty


def analyse_pairwise_extended(ps):
    rules = ps.active(); n = len(rules)
    boxes = [r.outer for r in rules]; ex = [r.is_exact for r in rules]
    out = set()

    def pseudo(k):
        return rules[k].raw.get("pseudo")

    for k in range(n + 1):
        for j in range(k):
            if box_is_empty(boxes[j]):
                continue
            if k == n:  # implicit deny
                if rules[j].action != "deny" or not ex[j] or pseudo(j):
                    continue
                blocked = any(rules[m].action != "deny" and box_overlaps(boxes[m], boxes[j])
                              for m in range(j + 1, n) if not box_is_empty(boxes[m]))
                if not blocked:
                    out.add(("redundancy_down", rules[j].id, None))
                continue
            if box_is_empty(boxes[k]) or box_inter(boxes[j], boxes[k]) is None:
                continue
            kj = box_subset(boxes[k], boxes[j]); jk = box_subset(boxes[j], boxes[k])
            both_exact = ex[j] and ex[k]
            if rules[j].action == rules[k].action:
                if not both_exact:
                    continue
                if kj and not pseudo(k):
                    out.add(("redundancy_up", rules[k].id, None))
                elif jk and not pseudo(j):
                    blocked = any(rules[m].action != rules[j].action and box_overlaps(boxes[m], boxes[j])
                                  for m in range(j + 1, k))
                    if not blocked:
                        out.add(("redundancy_down", rules[j].id, None))
            else:
                if pseudo(k):
                    continue
                if kj:
                    out.add(("shadowing", rules[k].id, None) if both_exact else ("correlation", rules[k].id, rules[j].id))
                elif jk:
                    out.add(("generalisation", rules[k].id, rules[j].id))
                else:
                    out.add(("correlation", rules[k].id, rules[j].id))
    return out
