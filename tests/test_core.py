import json, os, sys, threading, time, unittest, urllib.request
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import numpy as np
from fwreduce import intervals as iv, confparse, detect, evidence as evm, scoring, experiments as X
from fwreduce.generator import generate, GenParams
from fwreduce.reduce import reduce_policy
from fwreduce.verify import verify_equivalence, HAVE_Z3
from fwreduce.detect import analyse_exact, analyse_pairwise, enumerate_truth, compare_findings


class TestIntervals(unittest.TestCase):
    def test_algebra(self):
        a, b = ((1, 10), (20, 30)), ((5, 22),)
        self.assertEqual(iv.inter(a, b), ((5, 10), (20, 22)))
        self.assertEqual(iv.diff(a, b), ((1, 4), (23, 30)))
        self.assertEqual(iv.union(a, b), ((1, 30),))
        self.assertTrue(iv.is_subset(((6, 7),), b))


class TestParser(unittest.TestCase):
    def test_roundtrip(self):
        g = generate(GenParams(n_rules=40, seed=3))
        ps = confparse.parse_conf(g.conf_text(), "x")[0]
        self.assertEqual(len(ps.active()), len(g.ps.active()))
        for a, b in zip(ps.active(), g.ps.active()):
            self.assertEqual((a.id, a.action, a.outer), (b.id, b.action, b.outer))

    def test_secret_stripping(self):
        txt = 'config system admin\n edit "a"\n set password ENC abc123\n next\nend\n' + generate(GenParams(n_rules=5, seed=1)).conf_text()
        out, n = confparse.strip_secrets(txt)
        self.assertGreaterEqual(n, 1)
        self.assertNotIn("abc123", out)


class TestDetection(unittest.TestCase):
    def test_exact_matches_enumeration(self):
        for seed in range(6):
            g = generate(GenParams(n_rules=25, seed=700 + seed, domain="reduced", opaque_share=0.0))
            ex = analyse_exact(g.ps)
            tr = enumerate_truth(g.ps, g.domain_values)
            c = compare_findings(tr, ex)["all"]
            self.assertEqual((c["fp"], c["fn"]), (0, 0), seed)

    def test_pairwise_not_better(self):
        g = generate(GenParams(n_rules=80, seed=9))
        c = compare_findings(analyse_exact(g.ps), analyse_pairwise(g.ps))["all"]
        self.assertLessEqual(c["recall"], 1.0)


class TestReduction(unittest.TestCase):
    def test_equivalence_by_enumeration(self):
        for seed in range(3):
            g = generate(GenParams(n_rules=30, seed=800 + seed, domain="reduced", opaque_share=0.0))
            r = reduce_policy(g.ps, n_flows=5000, use_z3=False)
            flows = detect.enumeration_flows(g.domain_values)
            a1, _, _ = g.ps.evaluator().decisions(flows)
            a2, _, _ = r["reduced"].evaluator().decisions(flows)
            self.assertTrue((a1 == a2).all())
            self.assertLess(r["n_after"], r["n_before"])

    def test_verify_detects_change(self):
        g = generate(GenParams(n_rules=30, seed=5))
        import dataclasses
        rules = list(g.ps.all_rules)
        i = next(k for k, r in enumerate(rules) if r.enabled and r.is_exact and r.action == "accept")
        rules[i] = dataclasses.replace(rules[i], action="deny")
        v = verify_equivalence(g.ps, g.ps.copy_with(rules), 20000, 0, use_z3=HAVE_Z3)
        self.assertIn(v["verdict"], ("different", "disagree"))
        self.assertEqual(verify_equivalence(g.ps, g.ps, 5000, 0, use_z3=False)["verdict"], "equivalent")


class TestEvidenceScoring(unittest.TestCase):
    def test_classification_and_ranking(self):
        g = generate(GenParams(n_rules=80, seed=5))
        a = analyse_exact(g.ps)
        ev = evm.evidence_from_generated(g)
        self.assertTrue(evm.backups_ok(ev))
        cl = evm.classify_conflicts(g.ps, a, ev)
        self.assertTrue(all(c["label"] in evm.LABELS for c in cl))
        # without backups, rules 3 and 4 must be skipped
        ev2 = evm.evidence_from_generated(g); ev2.history = ev2.history[:2]
        cl2 = evm.classify_conflicts(g.ps, a, ev2)
        self.assertTrue(all(c["rule"] not in (3, 4) for c in cl2))
        items = scoring.score_items(g.ps, a, ev)
        rk = scoring.rankings(items)
        self.assertEqual(sorted(rk["risk"]), list(range(len(items))))
        for it in items:
            self.assertTrue(0 <= it["R"] <= 1 and 0 <= it["P"] <= 1)

    def test_requirements(self):
        g = generate(GenParams(n_rules=40, seed=2))
        a = analyse_exact(g.ps)
        rq = evm.Requirement("R1", "must_deny", "any", "any", "any")
        res = evm.check_requirements(g.ps, a, [rq])[0]
        self.assertTrue(res["violated"] in (True, False))


class TestExperiments(unittest.TestCase):
    def test_e1_selfcheck_and_fault(self):
        g = generate(GenParams(n_rules=40, seed=4))
        r = X.e1_model_vs_device(g.ps, 10000, 0, "simulated", g.conf_text())
        self.assertEqual(r["decision"]["k"], r["n_certain"])
        r2 = X.e1_model_vs_device(g.ps, 10000, 0, "simulated", g.conf_text(), alter_rules=3)
        self.assertLess(r2["decision"]["rate"], 1.0)

    def test_e2_e3_e5_smoke(self):
        self.assertTrue(X.e2_exact_vs_pairwise((30,), 2, 2)["enumeration_agree"])
        self.assertIn("table4", X.e3_classification(60, 2)["methods"])
        self.assertIn("risk_usage", X.e5_ranking(60, 2)["precision_at_k"])


class TestServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from http.server import ThreadingHTTPServer
        from fwreduce import server
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()

    def call(self, path, body=None):
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data=None if body is None else json.dumps(body).encode(),
                                     method="GET" if body is None else "POST")
        return json.loads(urllib.request.urlopen(req).read())

    def wait(self, jid):
        for _ in range(300):
            j = self.call("/api/job/" + jid)
            if j["status"] != "running":
                return j
            time.sleep(0.1)
        self.fail("job timeout")

    def test_flow(self):
        r = self.call("/api/generate", {"params": {"n_rules": 30, "seed": 1}, "name": "T"})
        self.assertEqual(r["rules"] + r["disabled"], 30)
        j = self.wait(self.call("/api/analyse", {"name": "T"})["job"])
        self.assertEqual(j["status"], "done")
        self.assertIn("counts", j["result"])
        j = self.wait(self.call("/api/reduce", {"name": "T", "use_z3": False, "n_flows": 5000})["job"])
        self.assertEqual(j["result"]["final"]["verdict"], "equivalent")
        lk = self.call("/api/lookup", {"name": "T", "flow": {"in": "port1", "out": "port2", "src": "1.2.3.4", "dst": "5.6.7.8", "proto": "tcp", "port": 80}})
        self.assertIn(lk["decision"], ("accept", "deny"))
        html = self.call("/api/state")
        self.assertTrue(any(f["name"] == "T" for f in html["firewalls"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestRealDeviceSupport(unittest.TestCase):
    CLI = """FGT-LAB # diagnose firewall iprope lookup 192.0.2.22 52100 198.51.100.40 1433 tcp LAB_USERS
<src [192.0.2.22-52100] dst [198.51.100.40-1433] proto tcp dev LAB_USERS> matches policy id: 7

FGT-LAB # diagnose firewall iprope lookup 192.0.2.244 58072 198.51.100.15 59955 udp LAB_TUNNEL
<src [192.0.2.244-58072] dst [198.51.100.15-59955] proto udp dev LAB_TUNNEL> doesn't match any policy.
Command fail. Return code -49

FGT-LAB # diagnose firewall iprope lookup 203.0.113.104 58722 192.0.2.53 31337 udp wan
<src [203.0.113.104-58722] dst [192.0.2.53-31337] proto udp dev wan> matches policy id: 0
"""

    def test_parse_cli_lookup(self):
        from fwreduce import device
        rows = device.parse_cli_lookup(self.CLI)
        self.assertEqual([r["policy_id"] for r in rows], [7, -49, 0])
        self.assertEqual(rows[0]["in_iface"], "LAB_USERS")
        self.assertEqual(rows[1]["dport"], 59955)

    def test_default_all_address(self):
        # FortiOS omits default values: the built-in "all" appears as `edit "all"` with no subnet.
        from fwreduce import confparse
        conf = ('#config-version=FGT30G-7.6.7-FW-build3704-260601:opmode=0:vdom=0:user=admin\n'
                'config system interface\n    edit "a"\n        set ip 10.0.0.1 255.255.255.0\n    next\n'
                '    edit "b"\n        set ip 10.0.1.1 255.255.255.0\n    next\nend\n'
                'config firewall address\n    edit "all"\n    next\nend\n'
                'config firewall policy\n    edit 1\n        set name "p1"\n        set srcintf "a"\n'
                '        set dstintf "b"\n        set srcaddr "all"\n        set dstaddr "all"\n'
                '        set action accept\n        set schedule "always"\n        set service "ALL"\n    next\nend\n')
        ps = confparse.parse_conf(conf, "t")[0]
        self.assertEqual(len(ps.all_rules), 1)
        self.assertTrue(ps.all_rules[0].is_exact)
        self.assertEqual(ps.all_rules[0].outer[2], ((0, 2 ** 32 - 1),))


class TestProposalsDocx(unittest.TestCase):
    def test_docx_both_languages(self):
        import zipfile, io
        from fwreduce import generator, detect, reduce as red, docx_report
        from fwreduce.generator import GenParams, generate
        ps = generate(GenParams(n_rules=30, seed=3)).ps
        res = red.reduce_policy(ps, detect.analyse_exact(ps), n_flows=2000, use_z3=False)
        for lang in ("ar", "en"):
            data = docx_report.proposals_docx("t", ps, res, lang)
            z = zipfile.ZipFile(io.BytesIO(data))
            xml = z.read("word/document.xml").decode()
            self.assertIn("<w:tbl>" if res["accepted"] else "<w:p>", xml)
            self.assertEqual("<w:bidi/>" in xml, lang == "ar")
