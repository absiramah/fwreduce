"""Reader of FortiOS configuration exports (``.conf`` backups).

The reader builds a generic config tree, resolves address, service, zone and
interface objects recursively and returns one :class:`PolicySet` per VDOM.
Features that the model cannot capture exactly (Table 3 of the proposal) make a
rule *opaque*; the reason is recorded.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from . import intervals as iv
from .intervals import IvSet
from .model import (EMPTY_BOX, IP_MAX, SVC_MAX, PolicySet, Rule, cidr_to_iv, ip_to_int,
                    svc_value)

# ------------------------------------------------------------------ tokenizer


@dataclass
class Node:
    kind: str                       # 'root' | 'config' | 'edit'
    name: str = ""
    path: Tuple[str, ...] = ()
    sets: Dict[str, List[str]] = field(default_factory=dict)
    children: List["Node"] = field(default_factory=list)

    def get(self, key: str, default=None):
        v = self.sets.get(key)
        return v if v is not None else default

    def first(self, key: str, default: str = "") -> str:
        v = self.sets.get(key)
        return v[0] if v else default

    def configs(self, *path: str) -> List["Node"]:
        return [c for c in self.children if c.kind == "config" and c.path == tuple(path)]

    def edits(self) -> List["Node"]:
        return [c for c in self.children if c.kind == "edit"]


def tokenize(text: str):
    """Split text into statements (token lists); returns (statements, header)."""
    stmts: List[List[str]] = []
    header = ""
    i, n = 0, len(text)
    toks: List[str] = []
    buf: List[str] = []
    in_tok = False
    while i < n:
        c = text[i]
        if c == "\r":
            i += 1
            continue
        if c == "#" and not toks and not in_tok:
            j = text.find("\n", i)
            j = n if j < 0 else j
            line = text[i:j]
            if line.startswith("#config-version") or line.startswith("#conf_file_ver"):
                header = header or line
            i = j + 1
            continue
        if c == '"':
            i += 1
            qb = []
            while i < n:
                ch = text[i]
                if ch == "\\" and i + 1 < n:
                    qb.append(text[i + 1])
                    i += 2
                    continue
                if ch == '"':
                    break
                qb.append(ch)
                i += 1
            buf = []
            toks.append("".join(qb))
            in_tok = False
            i += 1
            continue
        if c == "\n":
            if in_tok:
                toks.append("".join(buf))
                buf = []
                in_tok = False
            if toks:
                stmts.append(toks)
                toks = []
            i += 1
            continue
        if c in " \t":
            if in_tok:
                toks.append("".join(buf))
                buf = []
                in_tok = False
            i += 1
            continue
        buf.append(c)
        in_tok = True
        i += 1
    if in_tok:
        toks.append("".join(buf))
    if toks:
        stmts.append(toks)
    return stmts, header


def build_tree(text: str):
    stmts, header = tokenize(text)
    root = Node("root")
    stack = [root]
    for st in stmts:
        cmd = st[0]
        top = stack[-1]
        if cmd == "config":
            nd = Node("config", path=tuple(st[1:]), name=" ".join(st[1:]))
            top.children.append(nd)
            stack.append(nd)
        elif cmd == "edit":
            nd = Node("edit", name=st[1] if len(st) > 1 else "")
            top.children.append(nd)
            stack.append(nd)
        elif cmd in ("next", "end"):
            if len(stack) > 1:
                stack.pop()
        elif cmd == "set":
            if len(st) >= 2:
                top.sets[st[1]] = st[2:]
        elif cmd == "append":
            if len(st) >= 2:
                top.sets.setdefault(st[1], []).extend(st[2:])
        elif cmd == "unset":
            if len(st) >= 2:
                top.sets.pop(st[1], None)
    return root, header


def parse_header(header: str) -> dict:
    out = {"raw": header}
    m = re.match(r"#config-version=([^:]*)((?::[^:]+)*)", header)
    if m:
        parts = m.group(1).split("-")
        out["model"] = parts[0] if parts else ""
        if len(parts) > 1:
            out["version"] = parts[1]
        for p in parts:
            if p.lower().startswith("build"):
                out["build"] = p[5:].lstrip("0") or "0"
        for kv in m.group(2).split(":"):
            if "=" in kv:
                k, v = kv.split("=", 1)
                out[k] = v
    return out


# ------------------------------------------------------------------ built-ins
def _tcp(*ports):
    return _svc(6, ports)


def _udp(*ports):
    return _svc(17, ports)


def _svc(proto: int, ports) -> IvSet:
    pairs = []
    for p in ports:
        lo, hi = (p, p) if isinstance(p, int) else p
        pairs.append((svc_value(proto, lo), svc_value(proto, hi)))
    return iv.norm(pairs)


_ALL_PORTS = (0, 65535)
BUILTIN_SERVICES: Dict[str, IvSet] = {
    "ALL": ((0, SVC_MAX),),
    "ALL_TCP": _tcp(_ALL_PORTS),
    "ALL_UDP": _udp(_ALL_PORTS),
    "ALL_ICMP": ((svc_value(1, 0), svc_value(1, 65535)),),
    "PING": ((svc_value(1, 8 * 256), svc_value(1, 8 * 256)),),
    "TRACEROUTE": _udp((33434, 33535)),
    "HTTP": _tcp(80), "HTTPS": _tcp(443), "SSH": _tcp(22), "TELNET": _tcp(23), "FTP": _tcp(21),
    "SMTP": _tcp(25), "SMTPS": _tcp(465), "POP3": _tcp(110), "POP3S": _tcp(995),
    "IMAP": _tcp(143), "IMAPS": _tcp(993), "RDP": _tcp(3389), "SMB": _tcp(445),
    "LDAP": _tcp(389), "LDAP_UDP": _udp(389), "LDAPS": _tcp(636), "MYSQL": _tcp(3306),
    "MS-SQL": _tcp(1433), "BGP": _tcp(179), "NNTP": _tcp(119), "TFTP": _udp(69),
    "DNS": iv.union(_tcp(53), _udp(53)),
    "NTP": iv.union(_tcp(123), _udp(123)),
    "SNMP": iv.union(_tcp((161, 162)), _udp((161, 162))),
    "SYSLOG": _udp(514), "DHCP": _udp((67, 68)),
    "KERBEROS": iv.union(_tcp(88), _udp(88)),
    "RADIUS": _udp(1812, 1813), "IKE": _udp(500, 4500),
    "GRE": ((svc_value(47, 0), svc_value(47, 65535)),),
    "ESP": ((svc_value(50, 0), svc_value(50, 65535)),),
    "AH": ((svc_value(51, 0), svc_value(51, 65535)),),
    "SIP": iv.union(_tcp(5060), _udp(5060)),
    "NetBIOS": iv.union(_tcp(139), _udp((137, 138))),
}
BUILTIN_SERVICE_GROUPS: Dict[str, List[str]] = {
    "Email Access": ["DNS", "IMAP", "IMAPS", "POP3", "POP3S", "SMTP", "SMTPS"],
    "Web Access": ["DNS", "HTTP", "HTTPS"],
    "File Access": ["FTP", "SMB"],
}
POLICY_ATTR_KEYS = (
    "nat", "ippool", "poolname", "natip", "utm-status", "av-profile", "webfilter-profile",
    "dnsfilter-profile", "ips-sensor", "application-list", "ssl-ssh-profile",
    "profile-protocol-options", "profile-type", "profile-group", "logtraffic",
    "logtraffic-start", "traffic-shaper", "traffic-shaper-reverse", "per-ip-shaper",
    "voip-profile", "dlp-profile", "dlp-sensor", "emailfilter-profile", "file-filter-profile",
    "waf-profile", "capture-packet", "session-ttl", "vpntunnel", "natinbound", "natoutbound",
    "inbound", "outbound", "diffserv-forward", "diffserv-reverse", "fixedport",
)
FULL_IP: IvSet = ((0, IP_MAX),)
FULL_SVC: IvSet = ((0, SVC_MAX),)


# ------------------------------------------------------------------- resolver
class Resolver:
    def __init__(self, scopes: List[Node]):
        self.scopes = scopes
        self.addr: Dict[str, Node] = {}
        self.grp: Dict[str, Node] = {}
        self.vip: Dict[str, Node] = {}
        self.svc: Dict[str, Node] = {}
        self.svcgrp: Dict[str, Node] = {}
        self.zone: Dict[str, List[str]] = {}
        self.sdwan_zone: Dict[str, List[str]] = {}
        self.intrazone: Dict[str, bool] = {}
        self.iface_ip: Dict[str, str] = {}
        self.iface_names: List[str] = []
        for sc in scopes:
            for c in sc.configs("firewall", "address"):
                for e in c.edits():
                    self.addr.setdefault(e.name, e)
            for c in sc.configs("firewall", "addrgrp"):
                for e in c.edits():
                    self.grp.setdefault(e.name, e)
            for pth in (("firewall", "vip"), ("firewall", "vipgrp")):
                for c in sc.configs(*pth):
                    for e in c.edits():
                        self.vip.setdefault(e.name, e)
            for c in sc.configs("firewall", "service", "custom"):
                for e in c.edits():
                    self.svc.setdefault(e.name, e)
            for c in sc.configs("firewall", "service", "group"):
                for e in c.edits():
                    self.svcgrp.setdefault(e.name, e)
            for c in sc.configs("system", "zone"):
                for e in c.edits():
                    self.zone.setdefault(e.name, list(e.get("interface", [])))
                    self.intrazone.setdefault(e.name, e.first("intrazone", "deny") == "allow")
            for c in sc.configs("system", "interface"):
                for e in c.edits():
                    if e.name not in self.iface_names:
                        self.iface_names.append(e.name)
                    ip = e.get("ip")
                    if ip and len(ip) >= 2:
                        self.iface_ip.setdefault(e.name, f"{ip[0]}/{ip[1]}")
            for c in sc.configs("system", "sdwan"):
                for z in c.configs("zone"):
                    for e in z.edits():
                        self.sdwan_zone.setdefault(e.name, [])
                for m in c.configs("members"):
                    for e in m.edits():
                        zone = e.first("zone", "virtual-wan-link")
                        ifc = e.first("interface")
                        if ifc:
                            self.sdwan_zone.setdefault(zone, []).append(ifc)
        self._addr_cache: Dict[str, Tuple[IvSet, IvSet, List[str]]] = {}
        self._svc_cache: Dict[str, Tuple[IvSet, IvSet, List[str]]] = {}

    # addresses -------------------------------------------------------------
    def resolve_addr(self, name: str, stack: Tuple[str, ...] = ()) -> Tuple[IvSet, IvSet, List[str]]:
        if name in self._addr_cache:
            return self._addr_cache[name]
        res = self._resolve_addr(name, stack)
        self._addr_cache[name] = res
        return res

    def _resolve_addr(self, name, stack):
        if name in stack:
            return (), FULL_IP, [f"cycle:{name}"]
        if name in self.addr:
            e = self.addr[name]
            typ = e.first("type", "ipmask")
            if typ == "ipmask":
                sub = e.get("subnet")
                if not sub:
                    # FortiOS omits default values from exports: an ipmask address with no
                    # 'subnet' line has the default subnet 0.0.0.0 0.0.0.0 (this is how the
                    # built-in object "all" appears). Treat it as the whole IPv4 space.
                    return FULL_IP, FULL_IP, []
                try:
                    ip = sub[0]
                    mask = sub[1] if len(sub) > 1 else "255.255.255.255"
                    if "/" in ip:
                        lo, hi = cidr_to_iv(ip)
                    else:
                        net = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
                        if str(net.netmask) != str(ipaddress.IPv4Address(mask)) and "." in mask:
                            return (), FULL_IP, [f"wildcard-mask:{name}"]
                        lo, hi = int(net.network_address), int(net.broadcast_address)
                    s = ((lo, hi),)
                    return s, s, []
                except Exception:
                    return (), FULL_IP, [f"bad-subnet:{name}"]
            if typ == "iprange":
                try:
                    lo = ip_to_int(e.first("start-ip"))
                    hi = ip_to_int(e.first("end-ip"))
                    s = ((lo, hi),) if lo <= hi else ()
                    return s, s, []
                except Exception:
                    return (), FULL_IP, [f"bad-range:{name}"]
            if typ == "interface-subnet":
                ifc = e.first("interface")
                if ifc in self.iface_ip:
                    try:
                        lo, hi = cidr_to_iv(self.iface_ip[ifc])
                        s = ((lo, hi),)
                        return s, s, []
                    except Exception:
                        pass
                return (), FULL_IP, [f"interface-subnet:{name}"]
            tag = {"fqdn": "fqdn", "geography": "geography", "wildcard": "wildcard",
                   "wildcard-fqdn": "fqdn", "dynamic": "dynamic", "mac": "mac"}.get(typ, typ)
            return (), FULL_IP, [f"{tag}:{name}"]
        if name in self.grp:
            e = self.grp[name]
            inner: IvSet = ()
            outer: IvSet = ()
            reasons: List[str] = []
            if e.first("exclude", "disable") == "enable":
                reasons.append(f"group-exclude:{name}")
                return (), FULL_IP, reasons
            for m in e.get("member", []):
                a, b, r = self.resolve_addr(m, stack + (name,))
                inner = iv.union(inner, a)
                outer = iv.union(outer, b)
                reasons += r
            return inner, outer, reasons
        if name in self.vip:
            return (), FULL_IP, [f"vip:{name}"]
        if name == "all":
            return FULL_IP, FULL_IP, []
        if name == "none":
            return (), (), []
        return (), FULL_IP, [f"unknown-address:{name}"]

    # services --------------------------------------------------------------
    def resolve_svc(self, name: str, stack: Tuple[str, ...] = ()) -> Tuple[IvSet, IvSet, List[str]]:
        if name in self._svc_cache:
            return self._svc_cache[name]
        res = self._resolve_svc(name, stack)
        self._svc_cache[name] = res
        return res

    def _resolve_svc(self, name, stack):
        if name in stack:
            return (), FULL_SVC, [f"cycle:{name}"]
        if name in self.svc:
            return self._custom_service(self.svc[name])
        if name in self.svcgrp:
            inner: IvSet = ()
            outer: IvSet = ()
            reasons: List[str] = []
            for m in self.svcgrp[name].get("member", []):
                a, b, r = self.resolve_svc(m, stack + (name,))
                inner = iv.union(inner, a)
                outer = iv.union(outer, b)
                reasons += r
            return inner, outer, reasons
        if name in BUILTIN_SERVICES:
            s = BUILTIN_SERVICES[name]
            return s, s, []
        if name in BUILTIN_SERVICE_GROUPS:
            inner = outer = ()
            reasons = []
            for m in BUILTIN_SERVICE_GROUPS[name]:
                a, b, r = self.resolve_svc(m, stack + (name,))
                inner = iv.union(inner, a)
                outer = iv.union(outer, b)
                reasons += r
            return inner, outer, reasons
        return (), FULL_SVC, [f"unknown-service:{name}"]

    def _custom_service(self, e: Node):
        name = e.name
        proto = e.first("protocol", "TCP/UDP/SCTP").upper()
        reasons: List[str] = []
        inner: IvSet = ()
        outer: IvSet = ()
        if e.first("iprange") or e.first("fqdn"):
            reasons.append(f"service-addr-restricted:{name}")
        src_restricted = False

        def ports(key, p):
            nonlocal src_restricted
            pairs = []
            for tok in e.get(key, []):
                dst, _, src = tok.partition(":")
                if src and src not in ("0-65535", "1-65535", ""):
                    src_restricted = True
                try:
                    if "-" in dst:
                        a, b = dst.split("-", 1)
                        pairs.append((svc_value(p, int(a)), svc_value(p, int(b))))
                    elif dst:
                        pairs.append((svc_value(p, int(dst)), svc_value(p, int(dst))))
                except ValueError:
                    reasons.append(f"bad-port:{name}")
            return iv.norm(pairs)

        s: IvSet = ()
        if proto in ("TCP/UDP/SCTP", "TCP", "UDP", "SCTP"):
            if proto in ("TCP/UDP/SCTP", "TCP"):
                s = iv.union(s, ports("tcp-portrange", 6))
            if proto in ("TCP/UDP/SCTP", "UDP"):
                s = iv.union(s, ports("udp-portrange", 17))
            if proto in ("TCP/UDP/SCTP", "SCTP"):
                s = iv.union(s, ports("sctp-portrange", 132))
        elif proto == "ICMP":
            t = e.first("icmptype")
            c = e.first("icmpcode")
            if t != "":
                tt = int(t)
                if c != "":
                    s = ((svc_value(1, tt * 256 + int(c)),) * 2,)
                else:
                    s = ((svc_value(1, tt * 256), svc_value(1, tt * 256 + 255)),)
            else:
                s = ((svc_value(1, 0), svc_value(1, 65535)),)
        elif proto == "IP":
            pn = int(e.first("protocol-number", "0") or 0)
            s = ((svc_value(pn, 0), svc_value(pn, 65535)),) if pn else FULL_SVC
        else:
            reasons.append(f"protocol:{proto}:{name}")
            return (), FULL_SVC, reasons
        if src_restricted:
            reasons.append(f"src-port-service:{name}")
            return (), s, reasons
        if reasons:
            return (), s, reasons
        return s, s, []

    # interfaces ------------------------------------------------------------
    def resolve_iface(self, name: str, all_ifaces: List[str]) -> Tuple[List[str], List[str]]:
        if name == "any":
            return list(all_ifaces), []
        if name in self.zone:
            return list(self.zone[name]), []
        if name in self.sdwan_zone:
            mem = self.sdwan_zone[name]
            if mem:
                return list(mem), []
            return list(all_ifaces), [f"sdwan-zone:{name}"]
        return [name], []


def _digest(parts) -> str:
    return hashlib.sha1(repr(parts).encode("utf-8")).hexdigest()[:12]


# ---------------------------------------------------------------- policy build
def build_policyset(scopes: List[Node], name: str, meta: Optional[dict] = None) -> PolicySet:
    res = Resolver(scopes)
    pol_nodes: List[Node] = []
    for sc in scopes[:1]:
        for c in sc.configs("firewall", "policy"):
            pol_nodes.extend(c.edits())
    # interface universe
    ifaces: List[str] = list(res.iface_names)
    for z, mem in list(res.zone.items()) + list(res.sdwan_zone.items()):
        for m in mem:
            if m not in ifaces:
                ifaces.append(m)
    for e in pol_nodes:
        for key in ("srcintf", "dstintf"):
            for nm in e.get(key, []):
                if nm in ("any",) or nm in res.zone or nm in res.sdwan_zone:
                    continue
                if nm not in ifaces:
                    ifaces.append(nm)
    if not ifaces:
        ifaces = ["any"]
    iface_idx = {n: i for i, n in enumerate(ifaces)}

    def iface_set(names: List[str]):
        inner_names: List[str] = []
        reasons: List[str] = []
        outer_names: List[str] = []
        for nm in names:
            members, r = res.resolve_iface(nm, ifaces)
            reasons += r
            for m in members:
                if m not in iface_idx:
                    r.append(f"unknown-interface:{m}")
                    continue
                outer_names.append(m)
                if not r:
                    inner_names.append(m)
        inner = iv.norm([(iface_idx[m], iface_idx[m]) for m in inner_names])
        outer = iv.norm([(iface_idx[m], iface_idx[m]) for m in outer_names])
        return inner, outer, reasons

    rules: List[Rule] = []
    for pos, e in enumerate(pol_nodes):
        try:
            pid = int(e.first("policyid", e.name))
        except ValueError:
            pid = pos + 1
        reasons: List[str] = []
        dims_in: List[IvSet] = []
        dims_out: List[IvSet] = []

        def dim(inner_outer):
            a, b, r = inner_outer
            dims_in.append(a)
            dims_out.append(b)
            reasons.extend(r)

        dim(iface_set(e.get("srcintf", ["any"])))
        dim(iface_set(e.get("dstintf", ["any"])))

        def addr_dim(key, neg_key, isvc_key):
            if e.first(isvc_key, "disable") == "enable":
                dims_in.append(())
                dims_out.append(FULL_IP)
                reasons.append(f"internet-service:{key}")
                return
            inner: IvSet = ()
            outer: IvSet = ()
            rs: List[str] = []
            names = e.get(key, [])
            if not names:
                rs.append(f"no-{key}")
                dims_in.append(())
                dims_out.append(FULL_IP)
                reasons.extend(rs)
                return
            for nm in names:
                a, b, r = res.resolve_addr(nm)
                inner = iv.union(inner, a)
                outer = iv.union(outer, b)
                rs += r
            if e.first(neg_key, "disable") == "enable":
                rs.append(f"negate:{key}")
                inner, outer = (), FULL_IP
            dims_in.append(inner)
            dims_out.append(outer)
            reasons.extend(rs)

        addr_dim("srcaddr", "srcaddr-negate", "internet-service-src")
        addr_dim("dstaddr", "dstaddr-negate", "internet-service")

        # service
        if e.first("internet-service", "disable") == "enable" and not e.get("service"):
            dims_in.append(())
            dims_out.append(FULL_SVC)
        else:
            inner = ()
            outer = ()
            rs = []
            for nm in e.get("service", []):
                a, b, r = res.resolve_svc(nm)
                inner = iv.union(inner, a)
                outer = iv.union(outer, b)
                rs += r
            if not e.get("service"):
                rs.append("no-service")
                outer = FULL_SVC
            if e.first("service-negate", "disable") == "enable":
                rs.append("negate:service")
                inner, outer = (), FULL_SVC
            dims_in.append(inner)
            dims_out.append(outer)
            reasons.extend(rs)

        schedule = e.first("schedule", "always")
        if schedule != "always":
            reasons.append(f"schedule:{schedule}")
        for key in ("users", "groups", "fsso-groups", "devices", "internet-service-name",
                    "internet-service-group", "internet-service-src-name", "internet-service-src-group"):
            if e.get(key):
                reasons.append(f"identity-or-isdb:{key}")
        action = e.first("action", "deny")
        if action == "ipsec":
            reasons.append("ipsec-action")
            action = "accept"
        if action not in ("accept", "deny"):
            action = "deny"
        enabled = e.first("status", "enable") != "disable"

        outer_box = tuple(dims_out)
        inner_box = tuple(dims_in)
        # features that keep the match set but make "certain" membership false
        hard = [r for r in reasons if r.split(":")[0] in
                ("schedule", "identity-or-isdb", "ipsec-action")]
        if hard:
            inner_box = EMPTY_BOX
        exact = (not reasons) and inner_box == outer_box
        if not exact and not reasons:
            reasons.append("unresolved")
        attrs = tuple(sorted((k, tuple(e.sets[k])) for k in POLICY_ATTR_KEYS if k in e.sets))
        body = _digest(sorted((k, tuple(v)) for k, v in e.sets.items()
                              if k not in ("uuid", "comments")))
        rules.append(Rule(
            pos=pos, id=pid, name=e.first("name"), action=action, enabled=enabled,
            comment=e.first("comments"), inner=inner_box, outer=outer_box,  # type: ignore[arg-type]
            status="exact" if exact else "opaque", opaque_reasons=sorted(set(reasons)),
            attrs=attrs, raw={k: list(e.sets.get(k, [])) for k in
                              ("srcintf", "dstintf", "srcaddr", "dstaddr", "service", "schedule")},
            body_hash=body))
    # FortiOS 'set intrazone allow': traffic between (and within) the member interfaces of a zone that no
    # policy decides is accepted; the unit reports it as policy id 4294967295 (validated on FortiOS 7.6.7, E1).
    # Modelled as an accept pseudo-rule after all policies; never reported as a finding or proposed for change.
    for z, allow in res.intrazone.items():
        mem = [iface_idx[m] for m in res.zone.get(z, []) if m in iface_idx]
        if not allow or not mem:
            continue
        ivs = iv.norm([(i, i) for i in mem])
        box = (ivs, ivs, ((0, IP_MAX),), ((0, IP_MAX),), ((0, SVC_MAX),))
        rules.append(Rule(pos=len(rules), id=4294967295, name=f"intrazone-allow:{z}", action="accept", enabled=True,
                          comment="", inner=box, outer=box, status="exact", opaque_reasons=[], attrs=(),
                          raw={"pseudo": ["intrazone"], "zone": [z]}, body_hash=_digest([("intrazone", z)])))
    ps = PolicySet(name, rules, ifaces, meta or {})
    return ps


def parse_conf(text: str, name: str = "firewall", vdom: Optional[str] = None) -> List[PolicySet]:
    """Parse an export; returns one PolicySet per VDOM (or one for single-VDOM)."""
    root, header = build_tree(text)
    meta = parse_header(header)
    sysc = None
    for sc in [root] + [c for c in root.children if c.kind == "config" and c.path == ("global",)]:
        for c in sc.configs("system", "settings"):
            sysc = c
    meta["central_nat"] = (sysc.first("central-nat", "disable") if sysc else "disable")
    meta["gui_policy_mode"] = (sysc.first("gui-advanced-policy", "") if sysc else "")
    vdom_nodes = [c for c in root.children if c.kind == "config" and c.path == ("vdom",)]
    glob = [c for c in root.children if c.kind == "config" and c.path == ("global",)]
    out: List[PolicySet] = []
    if vdom_nodes:
        for vn in vdom_nodes:
            for e in vn.edits():
                if vdom and e.name != vdom:
                    continue
                scopes = [e] + glob + [root]
                m = dict(meta)
                m["vdom"] = e.name
                ps = build_policyset(scopes, name if len(vn.edits()) == 1 else f"{name}/{e.name}", m)
                if ps.all_rules or not out:
                    out.append(ps)
    if not out:
        meta["vdom"] = "root"
        out.append(build_policyset([root] + glob, name, meta))
    return out


def audit(ps: PolicySet) -> dict:
    act = ps.active()
    n = len(ps.all_rules)
    return {
        "name": ps.name,
        "model": ps.meta.get("model", ""),
        "version": ps.meta.get("version", ""),
        "build": ps.meta.get("build", ""),
        "vdom": ps.meta.get("vdom", ""),
        "central_nat": ps.meta.get("central_nat", "disable"),
        "rules_total": n,
        "rules_enabled": len(act),
        "rules_disabled": n - len(act),
        "opaque": sum(1 for r in act if not r.is_exact),
        "opaque_share": ps.opaque_share(),
        "with_comment": sum(1 for r in act if r.comment),
        "with_name": sum(1 for r in act if r.name),
        "interfaces": len(ps.ifaces),
        "opaque_reasons": _count_reasons(act),
    }


def _count_reasons(rules) -> dict:
    c: Dict[str, int] = {}
    for r in rules:
        for x in r.opaque_reasons:
            k = x.split(":")[0]
            c[k] = c.get(k, 0) + 1
    return c


# --------------------------------------------------------------------- secrets
_SECRET_KEYS = (
    "password", "passwd", "psksecret", "psksecret-remote", "secret", "private-key",
    "certificate", "ca", "key", "passphrase", "community", "auth-pwd", "priv-pwd",
    "ldap-password", "radius-secret", "server-secret", "psk", "ppk-secret", "token",
    "apikey", "api-key", "csr", "sid", "auth-password", "enc-password",
)


def strip_secrets(text: str) -> Tuple[str, int]:
    """Remove credentials, keys and certificates from an export; returns (text, count)."""
    root, header = build_tree(text)
    count = 0

    def walk(nd: Node):
        nonlocal count
        for k in list(nd.sets):
            kl = k.lower()
            if kl in _SECRET_KEYS or kl.endswith("-password") or kl.endswith("-secret") or "psk" in kl:
                nd.sets[k] = ["<removed>"]
                count += 1
            elif any(("ENC " in v or "-----BEGIN" in v) for v in nd.sets[k]):
                nd.sets[k] = ["<removed>"]
                count += 1
        for c in nd.children:
            walk(c)

    walk(root)
    return dump_tree(root, header), count


def dump_tree(root: Node, header: str = "") -> str:
    out: List[str] = []
    if header:
        out.append(header)

    def q(v: str) -> str:
        if v == "" or re.search(r"[\s\"]", v):
            return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'
        return v

    def walk(nd: Node, ind: int):
        pad = "    " * ind
        for k, vs in nd.sets.items():
            out.append(f"{pad}set {k} " + " ".join(q(v) for v in vs))
        for c in nd.children:
            if c.kind == "config":
                out.append(f"{pad}config {' '.join(c.path)}")
                walk(c, ind + 1)
                out.append(f"{pad}end")
            else:
                out.append(f"{pad}edit {q(c.name)}")
                walk(c, ind + 1)
                out.append(f"{pad}next")

    walk(root, 0)
    return "\n".join(out) + "\n"
