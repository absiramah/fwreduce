"""Local web server (standard library only).  Read-only with respect to devices."""
from __future__ import annotations

import csv
import dataclasses
import datetime as dt
import html
import io
import json
import mimetypes
import os
import re
import threading
import time
import traceback
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse, parse_qs, unquote

import numpy as np

from . import confparse, detect, device as dev, evidence as evm, experiments as X, scoring
from .generator import GenParams, generate
from .model import PolicySet, box_to_dict, ip_to_int, svc_value, DIM_NAMES
from .reduce import reduce_policy, RAW_KEYS
from .verify import verify_equivalence, HAVE_Z3

STATIC = Path(__file__).parent / "static"
VERSION = "1.0"
LOCK = threading.RLock()
WS: Dict[str, dict] = {}          # name -> entry
JOBS: Dict[str, dict] = {}


class Cancelled(Exception):
    pass


def jsonable(o: Any):
    if isinstance(o, dict):
        return {str(k): jsonable(v) for k, v in o.items()}
    if isinstance(o, (list, tuple, set)):
        return [jsonable(x) for x in o]
    if isinstance(o, (np.integer,)):
        return int(o)
    if isinstance(o, (np.floating,)):
        v = float(o)
        return None if v != v else v
    if isinstance(o, (np.bool_,)):
        return bool(o)
    if isinstance(o, float):
        return None if (o != o or o in (float("inf"), float("-inf"))) else o
    if isinstance(o, np.ndarray):
        return jsonable(o.tolist())
    if dataclasses.is_dataclass(o):
        return jsonable(dataclasses.asdict(o))
    return o


# ----------------------------------------------------------------- workspace
def new_entry(ps: PolicySet, source: str, conf_text: Optional[str] = None, gen=None) -> dict:
    ev = evm.Evidence()
    e = {"ps": ps, "source": source, "conf": conf_text, "ev": ev, "analysis": None, "gen": gen,
         "created": dt.datetime.now().isoformat(timespec="seconds"), "reduction": None}
    if gen is not None:
        e["ev"] = evm.evidence_from_generated(gen)
    return e


def fw_summary(name: str, e: dict) -> dict:
    ps = e["ps"]
    rules = ps.active()
    ev = e["ev"]
    return {"name": name, "source": e["source"], "model": ps.meta.get("model", ""), "version": ps.meta.get("version", ""),
            "rules": len(rules), "disabled": len(ps.all_rules) - len(rules),
            "opaque": sum(1 for r in rules if not r.is_exact), "ifaces": list(ps.ifaces),
            "hits": len(ev.hits), "backups": len(ev.history), "backups_ok": evm.backups_ok(ev),
            "window_days": ev.window_days, "requirements": len(ev.requirements),
            "analysed": e["analysis"] is not None, "reduced_from": e.get("reduced_from"),
            "synthetic": e["gen"] is not None, "created": e["created"]}


def rule_dict(ps: PolicySet, r, ev: evm.Evidence) -> dict:
    d = box_to_dict(r.outer, ps.ifaces)
    return {"pos": r.pos, "id": r.id, "name": r.name, "action": r.action, "enabled": r.enabled,
            "comment": r.comment, "status": r.status, "reasons": r.opaque_reasons, "hits": ev.hits.get(r.id),
            "last_used": ev.last_used.get(r.id), **d}


def get(name: str) -> dict:
    with LOCK:
        if name not in WS:
            raise KeyError(f"unknown firewall {name}")
        return WS[name]


def unique(name: str) -> str:
    name = re.sub(r"[^\w.\- ]", "", name).strip() or "firewall"
    base, i = name, 2
    while name in WS:
        name = f"{base}-{i}"
        i += 1
    return name


def do_import(body: dict) -> dict:
    text, removed = confparse.strip_secrets(body["text"])
    nm = unique(body.get("name") or Path(body.get("filename", "firewall")).stem)
    sets = confparse.parse_conf(text, nm, body.get("vdom"))
    if not sets:
        raise ValueError("no firewall policy found in the file")
    out = []
    for i, ps in enumerate(sets):
        n2 = nm if len(sets) == 1 else unique(f"{nm}-{ps.name}")
        ps.name = n2
        with LOCK:
            WS[n2] = new_entry(ps, "conf", text)
            snap = evm.snapshot_from_policyset(ps, evm.guess_date(body.get("filename", "")) or dt.date.today().isoformat(), "current")
            WS[n2]["ev"].history.append(snap)
        out.append(fw_summary(n2, WS[n2]))
    return {"imported": out, "secrets_removed": removed}


def do_backup(body: dict) -> dict:
    e = get(body["name"])
    text, _ = confparse.strip_secrets(body["text"])
    sets = confparse.parse_conf(text, "snap", None)
    if not sets:
        raise ValueError("no policy found")
    date = body.get("date") or evm.guess_date(body.get("filename", "")) or dt.date.today().isoformat()
    e["ev"].history.append(evm.snapshot_from_policyset(sets[0], date, body.get("filename", date)))
    e["analysis"] = None
    return fw_summary(body["name"], e)


def do_generate(body: dict) -> dict:
    p = GenParams.from_dict(body.get("params", {}))
    g = generate(p)
    nm = unique(body.get("name") or f"synthetic-{p.n_rules}-{p.seed}")
    g.ps.name = nm
    with LOCK:
        WS[nm] = new_entry(g.ps, "synthetic", g.conf_text(), g)
    return fw_summary(nm, WS[nm])


# --------------------------------------------------------------------- analysis
def finding_dict(ps: PolicySet, f: detect.Finding) -> dict:
    rules = ps.active()
    reg = f.region[0] if f.region else None
    return {"id": f.id, "type": f.type, "kind": f.kind, "rule_id": f.rule_id, "other_id": f.other_id,
            "coverers": [rules[j].id for j in f.coverers], "takeover": [rules[j].id for j in f.takeover],
            "uncertain": f.uncertain, "note": f.note, "boxes": len(f.region),
            "region": box_to_dict(reg, ps.ifaces) if reg else None,
            "action": rules[f.rule].action}


def run_analysis(name: str, progress=None) -> dict:
    e = get(name)
    ps, ev = e["ps"], e["ev"]
    a = detect.analyse_exact(ps, progress=progress)
    e["analysis"] = a
    pw = detect.analyse_pairwise(ps)
    cl = evm.classify_conflicts(ps, a, ev)
    by_f = {c["finding"]: c for c in cl}
    items = scoring.score_items(ps, a, ev) if ev.has_hits() else scoring.score_items(ps, a, ev)
    e["items"] = items
    e["classification"] = cl
    out_f = []
    for f in a.findings:
        d = finding_dict(ps, f)
        c = by_f.get(f.id)
        if c:
            d.update(label=c["label"], label_rule=c["rule"], confidence=c["confidence"], reason=c["reason"],
                     skipped_backups=c["skipped_backups"])
        out_f.append(d)
    rules = ps.active()
    rk = []
    for k, r in enumerate(rules):
        inf = a.info[k]
        rk.append({"pos": k, "id": r.id, "status": inf.status, "e_boxes": inf.e_boxes, "empty": inf.effective_empty,
                   "hits": ev.hits.get(r.id)})
    return {"counts": a.count_by_type(), "pairwise_counts": pw.count_by_type(), "seconds": a.seconds,
            "pairwise_seconds": pw.seconds, "findings": out_f, "rules": rk, "unresolved": a.unresolved,
            "opaque": a.opaque, "max_boxes": a.max_boxes,
            "classification_counts": dict(__import__("collections").Counter(c["label"] for c in cl))}


def ranking_payload(name: str, w_r: float = 0.5) -> dict:
    e = get(name)
    if e["analysis"] is None:
        run_analysis(name)
    ps, ev = e["ps"], e["ev"]
    items = scoring.score_items(ps, e["analysis"], ev, w_r, 1 - w_r)
    rk = scoring.rankings(items)
    rules = ps.active()
    out = []
    for i, it in enumerate(items):
        out.append({"i": i, "type": it["type"], "kind": it["kind"], "rule_ids": it["rule_ids"], "A": it["A"],
                    "B": it["B"], "T": it["T"], "R": it["R"], "U": it["U"], "P": it["P"],
                    "later_id": rules[it["later"]].id})
    return {"items": out, "orders": rk, "has_hits": ev.has_hits(), "w_r": w_r}


def plan_text(ps_before: PolicySet, res: dict) -> str:
    """Review-only change plan (CLI commands).  The program never sends it to a device."""
    out = ["# Review-only change plan generated by FWReduce. Nothing has been sent to any device.",
           "# Apply, if at all, manually after review and after a configuration backup.", "config firewall policy"]
    act = ps_before.active()
    for r in res["results"]:
        if r.status != "accepted":
            continue
        p = r.proposal
        if p.type == "merge":
            ra, rb = act[p.pos[0]], act[p.pos[1]]
            key = RAW_KEYS[p.merged_dim]
            names = list(dict.fromkeys(ra.raw.get(key, []) + rb.raw.get(key, [])))
            out.append(f"    edit {ra.id}")
            out.append(f"        set {key} " + " ".join(f'"{n}"' for n in names))
            out.append("    next")
            out.append(f"    delete {rb.id}")
        else:
            for i in p.pos:
                out.append(f"    delete {act[i].id}")
    out.append("end")
    return "\n".join(out)


def policy_to_csv(ps: PolicySet, ev: evm.Evidence) -> str:
    o = io.StringIO()
    w = csv.writer(o)
    w.writerow(["pos", "id", "name", "action", "enabled", "status", "in", "out", "src", "dst", "service", "hits", "comment"])
    for r in ps.all_rules:
        d = box_to_dict(r.outer, ps.ifaces)
        w.writerow([r.pos, r.id, r.name, r.action, r.enabled, r.status] + [d[k] for k in DIM_NAMES] + [ev.hits.get(r.id, ""), r.comment])
    return o.getvalue()


def do_reduce(name: str, params: dict, progress=None) -> dict:
    e = get(name)
    if e["analysis"] is None:
        run_analysis(name)
    ps = e["ps"]
    res = reduce_policy(ps, e["analysis"], n_flows=int(params.get("n_flows", 100000)), seed=int(params.get("seed", 0)),
                        use_z3=bool(params.get("use_z3", True)) and HAVE_Z3, progress=progress)
    e["reduction"] = res
    rn = unique(name + "-reduced")
    red = res["reduced"]
    red.name = rn
    ent = new_entry(red, "reduced")
    ent["ev"].hits = {k: v for k, v in e["ev"].hits.items()}
    ent["reduced_from"] = name
    with LOCK:
        WS[rn] = ent
    rows = []
    for r in res["results"]:
        p = r.proposal
        v = r.verification or {}
        rows.append({"id": p.id, "type": p.type, "rule_ids": p.rule_ids, "reason": p.reason, "note": p.note,
                     "status": r.status, "advisory": p.advisory,
                     "v1": (v.get("v1") or {}).get("ok"), "v2": (v.get("v2") or {}).get("ok"),
                     "v3": (v.get("v3") or {}).get("status"), "verdict": v.get("verdict"),
                     "z3": v.get("z3_used"), "cex": v.get("counterexample")})
    fin = res["final"]
    return {"before": res["n_before"], "after": res["n_after"], "removed": res["removed"], "merged": res["merged"],
            "proposals": rows, "reduced_name": rn, "z3_available": HAVE_Z3,
            "final": {"verdict": fin["verdict"], "z3_used": fin["z3_used"], "v2_n": fin["v2"]["n"],
                      "v1": fin["v1"]["ok"], "v2": fin["v2"]["ok"], "v3": fin["v3"]["status"]} if fin else None,
            "plan": plan_text(ps, res)}


def do_lookup(body: dict) -> dict:
    e = get(body["name"])
    ps = e["ps"]
    f = body["flow"]
    pr = {"tcp": 6, "udp": 17, "icmp": 1}.get(str(f["proto"]).lower(), None)
    if pr is None:
        pr = int(f["proto"])
    port = int(f.get("port", 0))
    flow = [ps.ifaces.index(f["in"]) if f["in"] in ps.ifaces else 0, ps.ifaces.index(f["out"]) if f["out"] in ps.ifaces else 0,
            ip_to_int(f["src"]), ip_to_int(f["dst"]), svc_value(pr, port)]
    arr = np.array([flow], dtype=np.int64)
    ev_ = ps.evaluator()
    idx, cert = ev_.first_match(arr)
    rules = ps.active()
    rule = rules[int(idx[0])] if idx[0] >= 0 else None
    shadow = []
    for k, r in enumerate(rules):       # every rule that also matches (outer)
        if ev_._match(arr, k, "outer")[0]:
            shadow.append({"id": r.id, "action": r.action, "winner": rule is not None and r.id == rule.id})
    return {"decision": ("accept" if rule is not None and rule.action == "accept" else "deny"),
            "implicit_deny": rule is None, "rule_id": rule.id if rule else None, "certain": bool(cert[0]),
            "matches": shadow}


def run_experiment(eid: str, params: dict, progress) -> dict:
    gen_kw = params.get("gen", {})
    if eid == "e1":
        e = get(params["name"])
        conf = e["conf"]
        rest = None
        if params.get("source") == "rest":
            r = params["rest"]
            rest = dev.RestDevice(r["host"], r["token"], r.get("vdom", "root"), r.get("verify_tls", True))
        return X.e1_model_vs_device(e["ps"], int(params.get("n", 10000)), int(params.get("seed", 0)),
                                    params.get("source", "simulated"), conf, int(params.get("alter", 0)),
                                    params.get("answers_csv"), rest, progress)
    if eid == "e2":
        return X.e2_exact_vs_pairwise(tuple(params.get("sizes", (50, 100, 200, 500))), int(params.get("seeds", 10)),
                                      int(params.get("enum_seeds", 5)), progress=progress, **gen_kw)
    if eid == "e3":
        return X.e3_classification(int(params.get("n_rules", 150)), int(params.get("seeds", 10)), progress=progress, **gen_kw)
    if eid == "e4":
        return X.e4_reduce_verify(int(params.get("n_rules", 60)), int(params.get("seeds", 5)), n_flows=int(params.get("n_flows", 100000)),
                                  mutations=int(params.get("mutations", 20)), use_z3=bool(params.get("use_z3", True)) and HAVE_Z3,
                                  progress=progress, **gen_kw)
    if eid == "e5":
        return X.e5_ranking(int(params.get("n_rules", 150)), int(params.get("seeds", 10)), progress=progress, **gen_kw)
    if eid == "e6":
        e = get(params["name"])
        return X.e6_case_study(e["ps"], e["ev"], int(params.get("n_flows", 100000)), bool(params.get("use_z3", True)) and HAVE_Z3, progress)
    raise ValueError("unknown experiment")


# ------------------------------------------------------------------------ jobs
def start_job(kind: str, fn, *args) -> str:
    jid = uuid.uuid4().hex[:10]
    job = {"id": jid, "kind": kind, "status": "running", "progress": 0.0, "message": "", "result": None,
           "error": None, "started": time.time(), "cancel": False}
    JOBS[jid] = job

    def prog(x, msg=""):
        if job["cancel"]:
            raise Cancelled()
        job["progress"], job["message"] = float(x), msg

    def run():
        try:
            job["result"] = jsonable(fn(*args, prog))
            job["status"] = "done"
        except Cancelled:
            job["status"] = "cancelled"
        except Exception as ex:
            job["status"] = "error"
            job["error"] = f"{type(ex).__name__}: {ex}"
            job["trace"] = traceback.format_exc()
        job["progress"] = 1.0 if job["status"] == "done" else job["progress"]
        job["seconds"] = time.time() - job["started"]

    threading.Thread(target=run, daemon=True).start()
    return jid


# ------------------------------------------------------------------------- HTTP
def report_html(body: dict) -> str:
    esc = html.escape
    parts = [f"<!doctype html><meta charset=utf-8><title>{esc(body.get('title', 'FWReduce report'))}</title>",
             "<style>body{font:14px system-ui;max-width:900px;margin:2em auto;padding:0 1em}table{border-collapse:collapse;width:100%}"
             "td,th{border:1px solid #ccc;padding:4px 8px;text-align:start}h2{margin-top:1.6em}</style>",
             f"<h1>{esc(body.get('title', 'FWReduce report'))}</h1><p>{esc(dt.datetime.now().isoformat(timespec='seconds'))}</p>"]
    for sec in body.get("sections", []):
        parts.append(f"<h2>{esc(sec.get('title', ''))}</h2>")
        if sec.get("text"):
            parts.append(f"<p>{esc(sec['text'])}</p>")
        if sec.get("table"):
            t = sec["table"]
            parts.append("<table><tr>" + "".join(f"<th>{esc(str(h))}</th>" for h in t["head"]) + "</tr>")
            for row in t["rows"]:
                parts.append("<tr>" + "".join(f"<td>{esc(str(c))}</td>" for c in row) + "</tr>")
            parts.append("</table>")
    return "".join(parts)


class Handler(BaseHTTPRequestHandler):
    server_version = "FWReduce/" + VERSION

    def log_message(self, *a):
        pass

    def _send(self, code: int, data: bytes, ctype: str = "application/json", extra: Optional[dict] = None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _json(self, obj, code: int = 200):
        self._send(code, json.dumps(jsonable(obj), ensure_ascii=False).encode("utf-8"))

    def _body(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        if not n:
            return {}
        return json.loads(self.rfile.read(n).decode("utf-8"))

    def do_GET(self):
        u = urlparse(self.path)
        path = unquote(u.path)
        try:
            if path.startswith("/api/"):
                return self._api_get(path, parse_qs(u.query))
            rel = "index.html" if path in ("/", "") else path.lstrip("/")
            f = (STATIC / rel).resolve()
            if STATIC.resolve() not in f.parents and f != STATIC.resolve():
                return self._send(403, b"forbidden", "text/plain")
            if not f.is_file():
                return self._send(404, b"not found", "text/plain")
            ct = mimetypes.guess_type(str(f))[0] or "application/octet-stream"
            self._send(200, f.read_bytes(), ct + ("; charset=utf-8" if ct.startswith("text") or "javascript" in ct else ""))
        except KeyError as ex:
            self._json({"error": str(ex)}, 404)
        except Exception as ex:
            self._json({"error": f"{type(ex).__name__}: {ex}"}, 500)

    def do_DELETE(self):
        path = unquote(urlparse(self.path).path)
        m = re.match(r"/api/fw/(.+)$", path)
        if m:
            with LOCK:
                WS.pop(m.group(1), None)
            return self._json({"ok": True})
        self._json({"error": "not found"}, 404)

    def do_POST(self):
        path = unquote(urlparse(self.path).path)
        try:
            b = self._body()
            return self._api_post(path, b)
        except KeyError as ex:
            self._json({"error": f"not found: {ex}"}, 404)
        except Exception as ex:
            self._json({"error": f"{type(ex).__name__}: {ex}"}, 400)

    # -------- GET
    def _api_get(self, path, q):
        if path == "/api/state":
            with LOCK:
                fws = [fw_summary(n, e) for n, e in WS.items()]
            return self._json({"version": VERSION, "z3": HAVE_Z3, "firewalls": fws,
                               "jobs": [{k: j[k] for k in ("id", "kind", "status", "progress")} for j in JOBS.values()][-20:]})
        m = re.match(r"/api/job/(\w+)$", path)
        if m:
            j = JOBS.get(m.group(1))
            if not j:
                return self._json({"error": "unknown job"}, 404)
            return self._json({k: v for k, v in j.items() if k != "trace" or True})
        m = re.match(r"/api/fw/([^/]+)/rules$", path)
        if m:
            e = get(m.group(1))
            return self._json({"rules": [rule_dict(e["ps"], r, e["ev"]) for r in e["ps"].all_rules], "ifaces": e["ps"].ifaces})
        m = re.match(r"/api/fw/([^/]+)/ranking$", path)
        if m:
            return self._json(ranking_payload(m.group(1), float(q.get("w", ["0.5"])[0])))
        m = re.match(r"/api/fw/([^/]+)/export/(\w+)$", path)
        if m:
            e = get(m.group(1))
            kind = m.group(2)
            fn = re.sub(r"[^\w.-]", "_", m.group(1))
            if kind == "conf":
                if not e["conf"]:
                    return self._json({"error": "no configuration text for this firewall"}, 404)
                return self._send(200, e["conf"].encode(), "text/plain; charset=utf-8", {"Content-Disposition": f'attachment; filename="{fn}.conf"'})
            if kind == "csv":
                return self._send(200, policy_to_csv(e["ps"], e["ev"]).encode("utf-8-sig"), "text/csv; charset=utf-8",
                                  {"Content-Disposition": f'attachment; filename="{fn}.csv"'})
            if kind == "probes":
                fl = __import__("fwreduce.probes", fromlist=["x"]).generate_probes([e["ps"]], int(q.get("n", ["10000"])[0]), 0)
                return self._send(200, dev.probes_csv(e["ps"], fl).encode(), "text/csv; charset=utf-8",
                                  {"Content-Disposition": f'attachment; filename="{fn}_probes.csv"'})
            if kind == "proposals":
                if not e.get("reduction"):
                    return self._json({"error": "run Reduce & verify first"}, 409)
                from .docx_report import proposals_docx
                lang = q.get("lang", ["en"])[0]
                data = proposals_docx(m.group(1), e["ps"], e["reduction"], lang)
                return self._send(200, data, "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                                  {"Content-Disposition": f'attachment; filename="{fn}_proposals_{lang}.docx"'})
            if kind == "json":
                return self._send(200, json.dumps(jsonable({"summary": fw_summary(m.group(1), e), "rules": [rule_dict(e["ps"], r, e["ev"]) for r in e["ps"].all_rules]}), ensure_ascii=False).encode(),
                                  "application/json", {"Content-Disposition": f'attachment; filename="{fn}.json"'})
        self._json({"error": "not found"}, 404)

    # -------- POST
    def _api_post(self, path, b):
        if path == "/api/import":
            return self._json(do_import(b))
        if path == "/api/backup":
            return self._json(do_backup(b))
        if path == "/api/hits":
            e = get(b["name"])
            h, last = evm.parse_hits_csv(b["csv"])
            e["ev"].hits.update(h)
            e["ev"].last_used.update(last)
            if b.get("window_days"):
                e["ev"].window_days = int(b["window_days"])
            e["ev"].reset_in_window = bool(b.get("reset", False))
            e["analysis"] = None
            return self._json(fw_summary(b["name"], e))
        if path == "/api/settings":
            e = get(b["name"])
            if "window_days" in b:
                e["ev"].window_days = int(b["window_days"]) if b["window_days"] else None
            if "reset" in b:
                e["ev"].reset_in_window = bool(b["reset"])
            e["analysis"] = None
            return self._json(fw_summary(b["name"], e))
        if path == "/api/requirements":
            e = get(b["name"])
            e["ev"].requirements = [evm.Requirement(**{k: v for k, v in r.items() if k in evm.Requirement.__dataclass_fields__})
                                    for r in b.get("requirements", [])]
            e["analysis"] = None
            return self._json({"count": len(e["ev"].requirements)})
        if path == "/api/check_requirements":
            e = get(b["name"])
            if e["analysis"] is None:
                run_analysis(b["name"])
            return self._json({"results": evm.check_requirements(e["ps"], e["analysis"], e["ev"].requirements)})
        if path == "/api/generate":
            return self._json(do_generate(b))
        if path == "/api/lookup":
            return self._json(do_lookup(b))
        if path == "/api/analyse":
            return self._json({"job": start_job("analyse", lambda n, p: run_analysis(n, p), b["name"])})
        if path == "/api/reduce":
            return self._json({"job": start_job("reduce", lambda n, par, p: do_reduce(n, par, p), b["name"], b)})
        if path == "/api/verify":
            ea, eb = get(b["a"]), get(b["b"])
            return self._json({"job": start_job("verify", lambda p: verify_equivalence(ea["ps"], eb["ps"], int(b.get("n_flows", 100000)), 0, bool(b.get("use_z3", True))))})
        if path == "/api/experiment":
            eid = b["id"]
            return self._json({"job": start_job(eid, lambda p: run_experiment(eid, b.get("params", {}), p))})
        m = re.match(r"/api/job/(\w+)/cancel$", path)
        if m:
            j = JOBS.get(m.group(1))
            if j:
                j["cancel"] = True
            return self._json({"ok": True})
        if path == "/api/rest/test":
            r = dev.RestDevice(b["host"], b["token"], b.get("vdom", "root"), b.get("verify_tls", True))
            return self._json(r.test())
        if path == "/api/rest/fetch":
            r = dev.RestDevice(b["host"], b["token"], b.get("vdom", "root"), b.get("verify_tls", True))
            return self._json(do_import({"text": r.config_backup(), "name": b.get("name") or b["host"], "filename": "rest.conf"}))
        if path == "/api/report":
            return self._send(200, report_html(b).encode("utf-8"), "text/html; charset=utf-8",
                              {"Content-Disposition": 'attachment; filename="report.html"'})
        if path == "/api/answers_csv":
            e = get(b["name"])
            fl, acc, ids = dev.parse_answers_csv(b["csv"], e["ps"])
            return self._json({"rows": len(fl)})
        self._json({"error": "not found"}, 404)


def serve(host: str = "127.0.0.1", port: int = 8765, open_browser: bool = True):
    httpd = ThreadingHTTPServer((host, port), Handler)
    url = f"http://{host}:{port}/"
    print(f"FWReduce {VERSION} — {url}   (Ctrl+C to stop)  z3={'yes' if HAVE_Z3 else 'no'}")
    if open_browser:
        try:
            import webbrowser
            threading.Timer(0.8, lambda: webbrowser.open(url)).start()
        except Exception:
            pass
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
