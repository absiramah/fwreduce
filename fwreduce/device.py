"""Sources of device answers for experiment E1 (read-only).

* ``simulated_device``: a SELF-CHECK only.  It re-parses the exported configuration text and
  answers from that second parse (optionally with deliberately altered rules).  It tests the
  model against the parser round trip; it is NOT evidence about a real device.
* ``parse_answers_csv``: answers collected from a real device by the operator (policy lookups).
* ``RestDevice``: read-only GET requests to a FortiGate.  The policy-lookup parameters differ
  between FortiOS releases and have not been verified (the CLI lookup below was verified on FortiOS 7.6.7); they are therefore configurable.
"""
from __future__ import annotations

import csv
import io
import json
import ssl
import urllib.parse
import urllib.request
from typing import Dict, List, Optional, Sequence

import numpy as np

from .model import PolicySet, ip_to_int, int_to_ip, svc_value, svc_decode, PROTO_NAMES

PROTO_NUM = {"tcp": 6, "udp": 17, "icmp": 1}


def device_decisions(ps: PolicySet, flows: np.ndarray):
    """Decision and matching rule id per flow from a policy set."""
    ev = ps.evaluator()
    acc, cert, idx = ev.decisions(flows)
    rules = ps.active()
    ids = np.array([rules[i].id if i >= 0 else 0 for i in idx], dtype=np.int64)
    return acc, ids


def simulated_device(conf_text: str, name: str, vdom: str, flows: np.ndarray, alter_rules: int = 0, seed: int = 0):
    from .confparse import parse_conf
    sets = parse_conf(conf_text, name, vdom)
    ps = list(sets.values())[0] if isinstance(sets, dict) else sets[0]
    rules = ps.active()
    if alter_rules:
        import dataclasses
        rng = np.random.default_rng(seed)
        pick = set(rng.choice(len(rules), size=min(alter_rules, len(rules)), replace=False).tolist())
        new = []
        for r in ps.all_rules:
            if r.enabled and rules.index(r) in pick:
                r = dataclasses.replace(r, action="deny" if r.action == "accept" else "accept")
            new.append(r)
        ps = ps.copy_with(new)
    acc, ids = device_decisions(ps, flows)
    return {"accept": acc, "rule_id": ids, "altered": alter_rules}


def flows_to_rows(ps: PolicySet, flows: np.ndarray) -> List[dict]:
    rows = []
    for f in flows:
        p, port = svc_decode(int(f[4]))
        rows.append({"in": ps.ifaces[int(f[0])], "out": ps.ifaces[int(f[1])], "src": int_to_ip(f[2]),
                     "dst": int_to_ip(f[3]), "proto": PROTO_NAMES.get(p, str(p)), "port": port})
    return rows


def probes_csv(ps: PolicySet, flows: np.ndarray) -> str:
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["n", "in_iface", "out_iface", "src", "dst", "proto", "dport", "device_action", "device_policyid"])
    for i, r in enumerate(flows_to_rows(ps, flows)):
        w.writerow([i, r["in"], r["out"], r["src"], r["dst"], r["proto"], r["port"], "", ""])
    return out.getvalue()


def parse_answers_csv(text: str, ps: PolicySet):
    """Rows: n (or the five fields), device_action (accept/deny), device_policyid (optional).
    Returns (flows, accept, rule_id)."""
    rd = csv.DictReader(io.StringIO(text))
    flows, acc, ids = [], [], []
    for row in rd:
        act = (row.get("device_action") or "").strip().lower()
        if act not in ("accept", "allow", "deny", "drop", "block"):
            continue
        try:
            fi, fo = ps.ifaces.index(row["in_iface"].strip()), ps.ifaces.index(row["out_iface"].strip())
            pr = row["proto"].strip().lower()
            p = PROTO_NUM.get(pr, int(pr) if pr.isdigit() else -1)
            if p < 0:
                continue
            flows.append([fi, fo, ip_to_int(row["src"].strip()), ip_to_int(row["dst"].strip()),
                          svc_value(p, int(row["dport"]))])
        except Exception:
            continue
        acc.append(act in ("accept", "allow"))
        try:
            ids.append(int(row.get("device_policyid") or 0))
        except ValueError:
            ids.append(0)
    return np.array(flows, dtype=np.int64).reshape(-1, 5), np.array(acc, dtype=bool), np.array(ids, dtype=np.int64)


class RestDevice:
    """Read-only client.  Only GET requests are made.  ``lookup_path`` and ``param_names`` are
    settings because the policy-lookup API differs between releases."""

    def __init__(self, host: str, token: str, vdom: str = "root", verify_tls: bool = True,
                 lookup_path: str = "/api/v2/monitor/firewall/policy-lookup",
                 param_names: Optional[Dict[str, str]] = None, timeout: float = 10.0):
        self.host, self.token, self.vdom, self.timeout = host.rstrip("/"), token, vdom, timeout
        self.lookup_path = lookup_path
        self.params = param_names or {"srcintf": "srcintf", "sourceip": "sourceip", "dest": "dest",
                                      "protocol": "protocol", "destport": "destport"}
        ctx = ssl.create_default_context()
        if not verify_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        self._ctx = ctx

    def _get(self, path: str, query: Dict[str, str]):
        q = urllib.parse.urlencode({**query, "vdom": self.vdom})
        url = self.host + path + "?" + q
        req = urllib.request.Request(url, method="GET", headers={"Authorization": f"Bearer {self.token}"})
        with urllib.request.urlopen(req, timeout=self.timeout, context=self._ctx) as r:
            return json.loads(r.read().decode())

    def test(self) -> dict:
        d = self._get("/api/v2/monitor/system/status", {})
        return {"ok": True, "version": d.get("version"), "serial": d.get("serial")}

    def config_backup(self) -> str:
        """Fetch the running configuration as text (read-only)."""
        url = self.host + "/api/v2/monitor/system/config/backup?scope=vdom&vdom=" + self.vdom
        req = urllib.request.Request(url, method="GET", headers={"Authorization": f"Bearer {self.token}"})
        with urllib.request.urlopen(req, timeout=self.timeout * 3, context=self._ctx) as r:
            return r.read().decode("utf-8", "replace")

    def lookup(self, ps: PolicySet, flow: Sequence[int]) -> Optional[dict]:
        p, port = svc_decode(int(flow[4]))
        q = {self.params["srcintf"]: ps.ifaces[int(flow[0])], self.params["sourceip"]: int_to_ip(flow[2]),
             self.params["dest"]: int_to_ip(flow[3]), self.params["protocol"]: PROTO_NAMES.get(p, str(p)),
             self.params["destport"]: str(port)}
        d = self._get(self.lookup_path, q)
        res = d.get("results", d)
        pid = res.get("policy_id") if isinstance(res, dict) else None
        return {"policy_id": int(pid) if pid not in (None, "") else 0, "raw": res}


# ---------------------------------------------------------------------------------
# Real-device answers from the CLI (verified on FortiGate-30G, FortiOS 7.6.7 build 3704)
#
#   diagnose firewall iprope lookup <src> <sport> <dst> <dport> <tcp|udp> <incoming-interface>
#
# prints either  "... matches policy id: N"  (N = 0 is the implicit deny) or
# "doesn't match any policy ... Return code -49" (the device does not evaluate the flow:
# network/broadcast addresses, the firewall's own addresses, or an interface with no active link).
# The command does not say which interface the flow leaves by, so the model needs the egress
# interface from the routing table (connected subnets + static routes, longest prefix, only
# interfaces that are up).
import re as _re

_CLI_CMD = _re.compile(r"iprope lookup\s+(\S+)\s+(\d+)\s+(\S+)\s+(\d+)\s+(tcp|udp)\s+(\S+)", _re.I)
_CLI_ID = _re.compile(r"matches policy id:\s*(\d+)")


def parse_cli_lookup(text: str) -> List[dict]:
    """Parse pasted terminal output of the lookup command into rows
    {in_iface, src, sport, dst, dport, proto, policy_id} with policy_id = -49 when the device
    returned 'doesn't match any policy'."""
    rows, cur = [], None
    for line in text.splitlines():
        m = _CLI_CMD.search(line)
        if m and "<src" not in line:
            if cur is not None and "policy_id" not in cur:
                cur["policy_id"] = None
            cur = {"src": m.group(1), "sport": int(m.group(2)), "dst": m.group(3), "dport": int(m.group(4)),
                   "proto": m.group(5).lower(), "in_iface": m.group(6)}
            rows.append(cur)
            continue
        if cur is None or "policy_id" in cur:
            continue
        m = _CLI_ID.search(line)
        if m:
            cur["policy_id"] = int(m.group(1))
        elif "doesn't match any policy" in line or "Return code -49" in line:
            cur["policy_id"] = -49
    return [r for r in rows if r.get("policy_id") is not None]


def routing_from_conf(conf_text: str, down: Sequence[str] = ()):
    """Connected subnets and static routes from an export. Interfaces in `down` (no active link,
    e.g. a tunnel whose peer is absent, an unused FortiLink) contribute no route."""
    import ipaddress as ip
    nets = []
    blk = _re.search(r"config system interface\n(.*?)\nend\n", conf_text, _re.S)
    if blk:
        for m in _re.finditer(r'edit "([^"]+)"(.*?)\n    next', blk.group(1), _re.S):
            n, body = m.group(1), m.group(2)
            a = _re.search(r"set ip (\d+\.\d+\.\d+\.\d+) (\d+\.\d+\.\d+\.\d+)", body)
            if a and n not in down and a.group(1) != "0.0.0.0":
                nets.append((ip.IPv4Network((a.group(1), a.group(2)), strict=False), n))
    blk = _re.search(r"config router static\n(.*?)\nend\n", conf_text, _re.S)
    if blk:
        for m in _re.finditer(r"edit \d+(.*?)\n    next", blk.group(1), _re.S):
            body = m.group(1)
            d = _re.search(r"set dst (\d+\.\d+\.\d+\.\d+) (\d+\.\d+\.\d+\.\d+)", body)
            dev_ = _re.search(r'set device "([^"]+)"', body)
            if dev_ and dev_.group(1) not in down:
                net = ip.IPv4Network((d.group(1), d.group(2)), strict=False) if d else ip.IPv4Network("0.0.0.0/0")
                nets.append((net, dev_.group(1)))
    return nets


def egress_of(dst: str, routes) -> Optional[str]:
    import ipaddress as ip
    a = ip.IPv4Address(dst)
    best = None
    for net, n in routes:
        if a in net and (best is None or net.prefixlen > best[0].prefixlen):
            best = (net, n)
    return best[1] if best else None


def cli_to_answers_csv(cli_text: str, conf_text: str, ps: PolicySet, down: Sequence[str] = ()) -> str:
    """Turn pasted device output into the CSV that E1 reads (device_action / device_policyid).
    Flows the device did not evaluate (-49) are left out and counted by the caller as out of
    the model's domain; policy id 0 is the implicit deny."""
    routes = routing_from_conf(conf_text, down)
    byid = {r.id: r for r in ps.all_rules}
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["n", "in_iface", "out_iface", "src", "dst", "proto", "dport", "device_action", "device_policyid"])
    for i, r in enumerate(parse_cli_lookup(cli_text)):
        if r["policy_id"] == -49:
            continue
        eg = egress_of(r["dst"], routes)
        if eg is None:
            continue
        act = "deny" if r["policy_id"] == 0 else ("accept" if byid.get(r["policy_id"]) and byid[r["policy_id"]].action == "accept" else "deny")
        w.writerow([i, r["in_iface"], eg, r["src"], r["dst"], r["proto"], r["dport"], act, r["policy_id"]])
    return out.getvalue()
