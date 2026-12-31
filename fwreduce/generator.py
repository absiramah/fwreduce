"""Synthetic policy generator with injected anomalies and known ground truth.

The generator builds a FortiOS-style config tree (address objects, groups,
services, policies), so the policy goes through exactly the same reader as a
real export.  The tree can also be rendered as a ``.conf`` file, which can be
loaded into a test unit.  Hit counts, backup history and the "worth acting on"
reference labels are simulated here, separately from any ranking code.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import math
import random
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional, Tuple

from . import intervals as iv
from .confparse import BUILTIN_SERVICES, Node, build_policyset, dump_tree
from .intervals import IvSet
from .model import IP_MAX, PolicySet, int_to_ip, svc_value

COMMON_SERVICES = ["HTTP", "HTTPS", "DNS", "SSH", "SMTP", "NTP", "RDP", "SMB", "FTP", "TELNET",
                   "PING", "SNMP", "LDAP", "IMAPS", "MYSQL", "SYSLOG"]
DEFAULT_ANOMALIES = {"shadowing": 0.04, "redundancy_up": 0.03, "redundancy_down": 0.04,
                     "generalisation": 0.05, "correlation": 0.04}


@dataclass
class GenParams:
    n_rules: int = 100
    seed: int = 42
    n_ifaces: int = 4
    domain: str = "full"               # 'full' or 'reduced' (small enumerable domain)
    accept_share: float = 0.6
    overlap: float = 0.5               # propensity to nest/reuse address objects (0..1)
    nesting: int = 2                   # address-group nesting depth
    opaque_share: float = 0.0
    comment_share: float = 0.3
    disabled_share: float = 0.02
    anomalies: Dict[str, float] = field(default_factory=lambda: dict(DEFAULT_ANOMALIES))
    hits_zero_share: float = 0.2
    backups: int = 8
    backup_months: int = 18
    window_days: int = 180

    @staticmethod
    def from_dict(d: dict) -> "GenParams":
        p = GenParams()
        for k, v in (d or {}).items():
            if k == "anomalies":
                p.anomalies = {**DEFAULT_ANOMALIES, **{a: float(b) for a, b in v.items()}}
            elif hasattr(p, k):
                setattr(p, k, type(getattr(p, k))(v) if not isinstance(getattr(p, k), dict) else v)
        return p


@dataclass
class Generated:
    ps: PolicySet
    params: GenParams
    tree: Node
    injected: List[dict]
    hits: Dict[int, int]
    history: List[dict]
    labels: Dict[str, str]               # injection key -> 'probable_error' | 'intended_exception'
    domain_values: Optional[dict] = None  # enumerable domain for the reduced case
    comments_added: Dict[int, str] = field(default_factory=dict)

    def conf_text(self) -> str:
        head = f"#config-version=FGT30G-8.0.0-FW-build0000-000000:opmode=0:vdom=0:user=generator\n"
        return head + dump_tree(self.tree)


# --------------------------------------------------------------------- builder
class _Builder:
    def __init__(self, p: GenParams):
        self.p = p
        self.rng = random.Random(p.seed)
        self.addr: Dict[str, tuple] = {}       # name -> ('subnet', lo, hi, plen) | ('range', lo, hi) | ('group', [names]) | ('fqdn',)
        self.svc: Dict[str, tuple] = {}        # name -> ('svc', proto, [(lo,hi)...]) | ('group', [names])
        self.n_addr = 0
        self.n_svc = 0
        self.n_grp = 0

    # ---- helpers ----------------------------------------------------------
    def new_addr_name(self, prefix="addr") -> str:
        self.n_addr += 1
        return f"{prefix}-{self.n_addr}"

    def aset(self, name: str) -> IvSet:
        o = self.addr[name]
        if o[0] in ("subnet", "range"):
            return ((o[1], o[2]),)
        if o[0] == "group":
            s: IvSet = ()
            for m in o[1]:
                s = iv.union(s, self.aset(m))
            return s
        return ()

    def sset(self, name: str) -> IvSet:
        if name in BUILTIN_SERVICES:
            return BUILTIN_SERVICES[name]
        o = self.svc[name]
        if o[0] == "svc":
            pr = {"tcp": 6, "udp": 17}[o[1]]
            return iv.norm([(svc_value(pr, a), svc_value(pr, b)) for a, b in o[2]])
        s: IvSet = ()
        for m in o[1]:
            s = iv.union(s, self.sset(m))
        return s

    def add_subnet(self, lo: int, plen: int, prefix="net") -> str:
        size = 1 << (32 - plen)
        lo = lo - (lo % size)
        name = self.new_addr_name(prefix)
        self.addr[name] = ("subnet", lo, lo + size - 1, plen)
        return name

    def add_range(self, lo: int, hi: int, prefix="rng") -> str:
        name = self.new_addr_name(prefix)
        self.addr[name] = ("range", lo, hi)
        return name

    def add_group(self, members: List[str], prefix="grp") -> str:
        self.n_grp += 1
        name = f"{prefix}-{self.n_grp}"
        self.addr[name] = ("group", list(members))
        return name

    # ---- pools ------------------------------------------------------------
    def build_pools(self):
        p, r = self.p, self.rng
        n_obj = max(12, min(900, p.n_rules // 2))
        if p.domain == "reduced":
            base = int(ipaddress.IPv4Address("10.0.0.0"))
            self.base_nets = [(base, 26)]
            plens = [26, 27, 28, 29, 30, 32]
            wts = [1, 2, 3, 3, 2, 3]
        else:
            self.base_nets = []
            for _ in range(5):
                self.base_nets.append((int(ipaddress.IPv4Address(
                    f"10.{r.randrange(0, 255)}.0.0")), 16))
            self.base_nets.append((int(ipaddress.IPv4Address("172.16.0.0")), 16))
            self.base_nets.append((int(ipaddress.IPv4Address("192.168.0.0")), 16))
            plens = [16, 20, 24, 28, 32]
            wts = [1, 2, 8, 2, 3]
        subnets: List[str] = []
        for i in range(n_obj):
            if subnets and r.random() < p.overlap:
                par = self.addr[r.choice(subnets)]
                if par[3] < 32:
                    plen = min(32, par[3] + r.choice([1, 2, 3, 4, 8]))
                    off = r.randrange(0, 1 << (32 - par[3]))
                    nm = self.add_subnet(par[1] + off, plen)
                    subnets.append(nm)
                    continue
            b, bl = r.choice(self.base_nets)
            plen = r.choices(plens, wts)[0]
            plen = max(plen, bl)
            off = r.randrange(0, 1 << (32 - bl))
            subnets.append(self.add_subnet(b + off, plen))
        # ranges
        for _ in range(max(1, n_obj // 10)):
            b, bl = r.choice(self.base_nets)
            size = 1 << (32 - bl)
            off = r.randrange(0, max(1, size - 4))
            max_span = max(2, min(200, size - off - 1))
            span = r.randrange(1, max_span + 1)
            self.add_range(b + off, min(b + off + span, b + size - 1))
        # groups with nesting
        leaf = [n for n in self.addr]
        groups: List[str] = []
        for level in range(max(1, p.nesting)):
            src = leaf if level == 0 else groups[-max(2, len(groups) // 2):] + leaf[:4]
            for _ in range(max(2, n_obj // 8)):
                mem = r.sample(src, min(len(src), r.choice([2, 3, 4])))
                groups.append(self.add_group(mem))
        # opaque objects
        self.opaque_names = []
        if p.opaque_share > 0:
            for k in range(3):
                nm = self.new_addr_name("fqdn")
                self.addr[nm] = ("fqdn", f"host{k}.example.org")
                self.opaque_names.append(nm)
        self.addr_pool = [n for n in self.addr if self.addr[n][0] in ("subnet", "range", "group")]
        # services
        self.svc_pool: List[str] = list(COMMON_SERVICES) + ["ALL_TCP", "ALL_UDP"]
        if p.domain == "reduced":
            self.svc_pool = []
            for pr in ("tcp", "udp"):
                for a, b in [(1, 1), (2, 2), (3, 3), (1, 4), (5, 8), (2, 6), (4, 4), (7, 8)]:
                    self.n_svc += 1
                    nm = f"svc-{self.n_svc}"
                    self.svc[nm] = ("svc", pr, [(a, b)])
                    self.svc_pool.append(nm)
            self.svc_pool.append("PING")
        else:
            for _ in range(max(6, p.n_rules // 12)):
                self.n_svc += 1
                nm = f"svc-{self.n_svc}"
                pr = r.choice(["tcp", "tcp", "udp"])
                if r.random() < 0.5:
                    a = r.choice([80, 443, 8080, 8443, 3000, 5000, 9000, 1521, 5432, 6379, 27017])
                    rng_ = [(a, a)]
                else:
                    a = r.randrange(1024, 60000)
                    rng_ = [(a, a + r.randrange(2, 400))]
                self.svc[nm] = ("svc", pr, rng_)
                self.svc_pool.append(nm)
            for _ in range(max(2, p.n_rules // 40)):
                self.n_svc += 1
                nm = f"svcgrp-{self.n_svc}"
                self.svc[nm] = ("group", r.sample(self.svc_pool, 3))
                self.svc_pool.append(nm)

    # ---- derived objects used by anomaly injection -----------------------
    def sub_addr(self, name: str) -> str:
        s = self.aset(name)
        n = iv.size(s)
        if n == 1:
            return name
        a = iv.nth(s, self.rng.randrange(0, n))
        b_ = a
        for l, h in s:
            if l <= a <= h:
                b_ = min(h, a + self.rng.randrange(0, max(1, (h - l) // 2) + 1))
                break
        return self.add_range(a, b_, "sub")

    def super_addr(self, name: str) -> str:
        other = self.rng.choice(self.addr_pool)
        return self.add_group([name, other], "sup")

    def overlap_addr(self, name: str) -> Optional[str]:
        s = self.aset(name)
        n = iv.size(s)
        if n < 2:
            return None
        m = iv.nth(s, n // 2)
        hi = s[-1][1]
        ext = self.rng.randrange(1, 8)
        top = hi + ext
        if self.p.domain == "reduced":
            top = min(top, int(ipaddress.IPv4Address("10.0.0.63")))
            if top <= hi:
                return None
        return self.add_range(m, min(top, IP_MAX), "ov")

    def sub_svc(self, name: str) -> str:
        s = self.sset(name)
        n = iv.size(s)
        if n <= 1:
            return name
        # pick one TCP/UDP port inside
        k = iv.nth(s, self.rng.randrange(0, n))
        pr, port = k // 65536, k % 65536
        if pr not in (6, 17):
            return name
        self.n_svc += 1
        nm = f"svc-{self.n_svc}"
        self.svc[nm] = ("svc", "tcp" if pr == 6 else "udp", [(port, port)])
        return nm


@dataclass
class _Spec:
    id: int
    src: List[str]
    dst: List[str]
    svc: List[str]
    sif: List[str]
    dif: List[str]
    action: str
    comment: str = ""
    enabled: bool = True
    schedule: str = "always"
    added_t: int = 0
    tag: str = ""


def _mask(plen: int) -> str:
    return str(ipaddress.IPv4Address((0xFFFFFFFF << (32 - plen)) & 0xFFFFFFFF)) if plen else "0.0.0.0"


def generate(params: GenParams) -> Generated:
    p = params
    b = _Builder(p)
    r = b.rng
    ifaces = [f"port{i + 1}" for i in range(p.n_ifaces)]
    b.build_pools()
    # ---- base rules
    n_inj = {k: int(round(v * p.n_rules)) for k, v in p.anomalies.items()}
    n_base = max(3, p.n_rules - sum(n_inj.values()))
    specs: List[_Spec] = []
    next_id = [1]

    def pick(pool, k):
        return r.sample(pool, min(len(pool), k))

    def new_spec(src, dst, svc, action, sif=None, dif=None, tag="") -> _Spec:
        sp = _Spec(next_id[0], src, dst, svc,
                   sif if sif else pick(ifaces, r.choice([1, 1, 2])),
                   dif if dif else pick(ifaces, r.choice([1, 1, 2])), action, tag=tag)
        next_id[0] += 1
        return sp

    for _ in range(n_base):
        action = "accept" if r.random() < p.accept_share else "deny"
        sp = new_spec(pick(b.addr_pool, r.choice([1, 1, 2])), pick(b.addr_pool, r.choice([1, 1, 2])),
                      pick(b.svc_pool, r.choice([1, 1, 2])), action)
        specs.append(sp)
    # opaque variants
    if p.opaque_share > 0:
        for sp in r.sample(specs, int(round(p.opaque_share * len(specs)))):
            c = r.choice(["fqdn", "schedule", "fqdn"])
            if c == "fqdn" and b.opaque_names:
                sp.dst = [r.choice(b.opaque_names)]
            else:
                sp.schedule = "workhours"
    injected: List[dict] = []
    labels: Dict[str, str] = {}

    def exact_candidates():
        return [i for i, s in enumerate(specs) if s.enabled and s.schedule == "always"
                and all(b.addr[n][0] != "fqdn" for n in s.dst + s.src)]

    def insert_after(i: int, sp: _Spec):
        pos = r.randrange(i + 1, len(specs) + 1)
        specs.insert(pos, sp)
        return pos

    for kind, cnt in n_inj.items():
        for _ in range(cnt):
            cands = exact_candidates()
            if not cands:
                break
            i = r.choice(cands)
            X = specs[i]
            opp = "deny" if X.action == "accept" else "accept"
            if kind == "shadowing":
                Y = new_spec(list(X.src), list(X.dst), [b.sub_svc(s) for s in X.svc], opp,
                             list(X.sif), list(X.dif), tag="shadowing")
                insert_after(i, Y)
            elif kind == "redundancy_up":
                Y = new_spec(list(X.src), [b.sub_addr(n) for n in X.dst], list(X.svc), X.action,
                             list(X.sif), list(X.dif), tag="redundancy_up")
                insert_after(i, Y)
            elif kind == "redundancy_down":
                Y = new_spec([b.sub_addr(n) for n in X.src], list(X.dst), list(X.svc), X.action,
                             list(X.sif), list(X.dif), tag="redundancy_down")
                specs.insert(i, Y)
            elif kind == "generalisation":
                # broad rule Y after narrow X, different action
                Y = new_spec([b.super_addr(X.src[0])] + X.src[1:], list(X.dst), list(X.svc), opp,
                             list(X.sif), list(X.dif), tag="generalisation")
                insert_after(i, Y)
            elif kind == "correlation":
                ov = None
                for n in X.dst:
                    ov = b.overlap_addr(n)
                    if ov:
                        break
                if not ov:
                    continue
                Y = new_spec(list(X.src), [ov], list(X.svc), opp, list(X.sif), list(X.dif),
                             tag="correlation")
                insert_after(i, Y)
            else:
                continue
            key = f"{kind}:{Y.id}:{X.id}"
            injected.append({"type": kind, "rule": Y.id, "other": X.id, "key": key})
    # top up with ordinary rules so that the policy has exactly n_rules rules
    while len(specs) < p.n_rules:
        action = "accept" if r.random() < p.accept_share else "deny"
        sp = new_spec(pick(b.addr_pool, r.choice([1, 1, 2])), pick(b.addr_pool, r.choice([1, 1, 2])),
                      pick(b.svc_pool, r.choice([1, 1, 2])), action)
        specs.insert(r.randrange(0, len(specs) + 1), sp)
    # comments, names, disabled
    for sp in specs:
        if r.random() < p.disabled_share:
            sp.enabled = False
    comments: Dict[int, str] = {}
    for sp in specs:
        if r.random() < p.comment_share:
            sp.comment = f"{r.choice(['Allow', 'Block', 'Temporary', 'Ticket', 'Vendor access'])} {sp.id}"
    # ---- history: when was each rule added (month index)
    T = max(2, p.backups)
    order_idx = {sp.id: k for k, sp in enumerate(specs)}
    for sp in specs:
        sp.added_t = r.randrange(0, T)
    for inj in injected:
        Y = next(s for s in specs if s.id == inj["rule"])
        X = next(s for s in specs if s.id == inj["other"])
        lab = r.choice(["probable_error", "intended_exception"])
        inj["label"] = lab
        labels[inj["key"]] = lab
        flip = r.random() < 0.1
        want_intended = (lab == "intended_exception") != flip
        if inj["type"] == "generalisation":
            # X narrow (earlier), Y broad.  intended: narrow added after broad (or commented)
            if want_intended:
                Y.added_t = r.randrange(0, T - 1)
                X.added_t = r.randrange(Y.added_t + 1, T)
                if r.random() < 0.5:
                    X.comment = X.comment or "Exception approved"
            else:
                X.added_t = r.randrange(0, T - 1)
                Y.added_t = r.randrange(X.added_t, T)
                X.comment = ""
        elif inj["type"] == "shadowing":
            # X shadows Y.  error: shadowing rule X added after Y
            if not want_intended:
                Y.added_t = r.randrange(0, T - 1)
                X.added_t = r.randrange(Y.added_t + 1, T)
            else:
                X.added_t = r.randrange(0, T - 1)
                Y.added_t = r.randrange(X.added_t, T)
    # ---- build the config tree
    root = Node("root")
    cfg = Node("config", path=("system", "interface"))
    for k, nm in enumerate(ifaces):
        cfg.children.append(Node("edit", nm, sets={"ip": [f"10.{200 + k}.0.1", "255.255.255.0"],
                                                   "type": ["physical"]}))
    root.children.append(cfg)
    ca = Node("config", path=("firewall", "address"))
    cg = Node("config", path=("firewall", "addrgrp"))
    for nm, o in b.addr.items():
        if o[0] == "subnet":
            ca.children.append(Node("edit", nm, sets={"subnet": [int_to_ip(o[1]), _mask(o[3])]}))
        elif o[0] == "range":
            ca.children.append(Node("edit", nm, sets={"type": ["iprange"], "start-ip": [int_to_ip(o[1])],
                                                      "end-ip": [int_to_ip(o[2])]}))
        elif o[0] == "fqdn":
            ca.children.append(Node("edit", nm, sets={"type": ["fqdn"], "fqdn": [o[1]]}))
        else:
            cg.children.append(Node("edit", nm, sets={"member": list(o[1])}))
    root.children += [ca, cg]
    cs = Node("config", path=("firewall", "service", "custom"))
    cgs = Node("config", path=("firewall", "service", "group"))
    for nm, o in b.svc.items():
        if o[0] == "svc":
            key = f"{o[1]}-portrange"
            cs.children.append(Node("edit", nm, sets={
                "protocol": ["TCP/UDP/SCTP"],
                key: [f"{a}" if a == bb else f"{a}-{bb}" for a, bb in o[2]]}))
        else:
            cgs.children.append(Node("edit", nm, sets={"member": list(o[1])}))
    root.children += [cs, cgs]
    cp = Node("config", path=("firewall", "policy"))
    for sp in specs:
        sets = {"name": [f"rule-{sp.id}"], "srcintf": list(sp.sif), "dstintf": list(sp.dif),
                "srcaddr": list(sp.src), "dstaddr": list(sp.dst), "service": list(sp.svc),
                "schedule": [sp.schedule]}
        if sp.action == "accept":
            sets["action"] = ["accept"]
            sets["logtraffic"] = ["all"]
        if sp.comment:
            sets["comments"] = [sp.comment]
        if not sp.enabled:
            sets["status"] = ["disable"]
        cp.children.append(Node("edit", str(sp.id), sets=sets))
    root.children.append(cp)
    ps = build_policyset([root], f"synthetic-{p.seed}-{p.n_rules}",
                         {"model": "FGT30G", "version": "8.0.0", "vdom": "root", "build": "0"})
    ps.meta["generated"] = True
    # ---- hits (heavy tailed)
    hr = random.Random(p.seed * 7919 + 13)
    hits: Dict[int, int] = {}
    for sp in specs:
        if hr.random() < p.hits_zero_share:
            hits[sp.id] = 0
        else:
            hits[sp.id] = max(1, int(math.exp(hr.gauss(7.0, 2.2))))
    # ---- history snapshots
    start = dt.date(2025, 1, 1)
    history = []
    ids_in_order = [sp.id for sp in specs]
    hash_of = {r_.id: r_.body_hash for r_ in ps.all_rules}
    month_len = max(1, int(round(p.backup_months * 30 / T)))
    for t in range(T):
        present = [sp.id for sp in specs if sp.added_t <= t]
        history.append({"date": (start + dt.timedelta(days=t * month_len)).isoformat(),
                        "label": f"backup-{t + 1}", "order": present,
                        "hashes": {i: hash_of.get(i, "") for i in present}})
    dom = None
    if p.domain == "reduced":
        base = int(ipaddress.IPv4Address("10.0.0.0"))
        vals = []
        for pr in (6, 17):
            for port in range(1, 9):
                vals.append(svc_value(pr, port))
        vals += [svc_value(1, 8 * 256), svc_value(1, 0)]
        dom = {"ifaces": list(range(len(ps.ifaces))), "src": list(range(base, base + 64)),
               "dst": list(range(base, base + 64)), "svc": vals}
    return Generated(ps=ps, params=p, tree=root, injected=injected, hits=hits, history=history,
                     labels=labels, domain_values=dom)
