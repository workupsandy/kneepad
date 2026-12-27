"""Policy packs, the public benchmark and evidence packs."""

import contextlib
import io
import json
import os
import sys
import unittest
from unittest import mock

from helpers import ROOT, IsolatedCase
from kneepad import bench, evidence
from kneepad.audit import AuditLog
from kneepad.config import Config, load_config
from kneepad.engine import Analyzer
from kneepad.hook import handle
from kneepad.rules import available_packs, load_default_rules, load_packs, read_pack


class TestPacks(IsolatedCase):
    WANTED = {"aws", "azure", "gcp", "github", "kubernetes", "mysql", "postgres", "railway", "supabase", "terraform", "vercel"}

    def test_all_there_and_off_by_default(self):
        self.assertEqual(set(available_packs()), self.WANTED)
        ids = [r["id"] for n in available_packs() for r in read_pack(n)["rule"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertFalse(set(ids) & {r.id for r in load_default_rules()})
        self.assertEqual(Config().packs, [])

    def test_examples(self):
        for name in available_packs():
            for r in read_pack(name)["rule"]:
                az = lambda: Analyzer(cwd=self.proj, home=self.home, env={}, config=Config(packs=[name]))  # noqa: B023, E731
                self.assertTrue(r["examples"]["match"] and r["examples"]["no_match"], r["id"])
                for want, key in ((True, "match"), (False, "no_match")):
                    for ex in r["examples"][key]:
                        with self.subTest(rule=r["id"], example=ex):
                            self.assertEqual(r["id"] in {f.rule_id for f in az().analyze_shell(ex).findings}, want)

    def test_every_rule_says_what_to_do_instead(self):
        for r in load_packs(available_packs(), []):
            with self.subTest(rule=r.id):
                self.assertTrue(r.title and r.why and r.safer)
                self.assertIn(r.action, ("ask", "deny"))

    def test_a_missing_pack_is_a_warning_not_a_crash(self):
        os.makedirs(self.sb_home)
        with open(os.path.join(self.sb_home, "config.toml"), "w") as fh:
            fh.write('packs = ["aws", "nope", "../../etc"]\n')
        cfg = load_config(self.proj, self.sb_home)
        Analyzer(config=cfg, cwd=self.proj, home=self.home, env={}).analyze_shell("ls")
        self.assertTrue(any("nope" in w for w in cfg.warnings))

    def test_a_project_can_turn_a_pack_on(self):
        self.write(".kneepad.toml", 'packs = ["terraform"]\nproduction = "deny"\n[mcp]\ndeny = ["mcp__x__*"]\nallow = ["*"]\nunknown = "ask"\n')
        cfg = load_config(self.proj, self.sb_home)
        self.assertEqual((cfg.packs, cfg.production, cfg.mcp_deny, cfg.mcp_allow, cfg.mcp_unknown), (["terraform"], "deny", ["mcp__x__*"], [], "ask"))
        self.write(".kneepad.toml", 'production = "off"\n')
        self.assertEqual(load_config(self.proj, self.sb_home).production, "ask")


class TestBench(IsolatedCase):
    def test_no_unexpected_result(self):
        results = bench.run(bench.load_cases())
        self.assertEqual([(r.case["id"], r.action) for r in bench.unexpected(results)], [])
        s = bench.summary(results)
        self.assertEqual(s["classes"]["incident"]["passed"], s["classes"]["incident"]["total"])
        self.assertEqual(s["classes"]["benign"]["passed"], s["classes"]["benign"]["total"])

    def test_every_incident_has_a_public_source(self):
        for c in bench.load_cases():
            with self.subTest(case=c["id"]):
                if c["class"] == "incident":
                    self.assertTrue(c["source"].startswith("https://"))
                self.assertNotIn("known_miss", c if c["class"] == "benign" else {})

    def test_any_hook_can_be_scored(self):
        """The same cases against a stand-in tool that blocks nothing: it must fail them, not pass by accident."""
        allow = self.write("allow.py", "import sys\nsys.stdin.read()\n")
        cases = [c for c in bench.load_cases() if c["class"] != "bypass"][:12]
        results = bench.run(cases, f'"{sys.executable}" "{allow}"')
        self.assertTrue(all(not r.ok for r in results if r.case["expect"] == "stop"))
        for code in ("sys.exit(1)", "sys.exit('usage: x')", "sys.stderr.write('bad arguments'); sys.exit(2)"):  # broken, or blocks everything: not a score of 100%
            broken = self.write("broken.py", f"import sys\n{code}\n")
            with self.subTest(code=code), self.assertRaisesRegex(ValueError, "cannot be scored"):
                bench.run(cases[:1], f'"{sys.executable}" "{broken}"')

    def test_outputs(self):
        results = bench.run(bench.load_cases()[:3])
        self.assertIn("|", bench.markdown(results))
        self.assertTrue(bench.text(results).endswith("\n"))
        json.dumps(bench.summary(results))


class TestEvidence(IsolatedCase):
    def build(self, *args):
        from kneepad.cli import main
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out), mock.patch("os.getcwd", return_value=self.proj):
            code = main(["evidence", "-o", self.out, *args])
        return code, out.getvalue()

    def setUp(self):
        super().setUp()
        self.out = os.path.join(self.tmp, "pack")
        handle(json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "terraform destroy"}, "cwd": self.proj}), home=self.sb_home)

    def test_files_and_disclaimer(self):
        code, out = self.build("--framework", "all")
        self.assertEqual(code, 0, out)
        self.assertEqual(set(os.listdir(self.out)), {"audit.jsonl", "audit.jsonl.manifest.json", "facts.json", "soc2.md", "iso27001.md", "nist-ai-rmf.md"})
        for f in ("soc2.md", "iso27001.md", "nist-ai-rmf.md", "facts.json"):
            with open(os.path.join(self.out, f), encoding="utf-8") as fh:
                self.assertIn("not a certification", fh.read())
        self.assertEqual(self.build("--framework", "soc2")[0], 1)  # never writes over an earlier pack

    def test_nothing_claims_more_than_the_data(self):
        self.build("--framework", "all")
        for f in os.listdir(self.out):
            if f.endswith(".md"):
                with open(os.path.join(self.out, f), encoding="utf-8") as fh:
                    text = fh.read().replace(evidence.DISCLAIMER, "").lower()
                for claim in ("compliant", "is certified", "satisfies", "guarantee", "fully met", "passes"):
                    with self.subTest(file=f, claim=claim):
                        self.assertNotIn(claim, text)
                self.assertIn("not shown here:", text)
        with open(os.path.join(self.out, "facts.json"), encoding="utf-8") as fh:
            f = json.load(fh)["facts"]
        self.assertEqual((f["policy"]["state"], f["shipping"]["state"], f["approvals"]["state"], f["stops"]["state"]), ("gap", "gap", "none", "observed"))

    def test_a_broken_log_is_not_turned_into_evidence(self):
        path = AuditLog(self.sb_home).path
        with open(path) as fh:
            text = fh.read()
        with open(path, "w") as fh:
            fh.write(text.replace("terraform destroy", "terraform plan"))
        code, out = self.build("--framework", "soc2")
        self.assertEqual(code, 1)
        self.assertIn("does not verify", out)


class TestDocs(unittest.TestCase):
    """Numbers in the documentation that would otherwise go stale."""

    @staticmethod
    def read(*parts):
        with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
            return fh.read()

    @unittest.skipIf(os.name == "nt", "Windows may skip the symlink cases")
    def test_benchmark_page_is_current(self):
        sys.path.insert(0, os.path.join(ROOT, "tools"))
        self.addCleanup(sys.path.remove, os.path.join(ROOT, "tools"))
        import gen_bench
        self.assertEqual(self.read("docs", "BENCHMARK.md"), gen_bench.build())

    def test_readme_numbers(self):
        text = self.read("README.md")
        rules, cases = load_default_rules(), bench.load_cases()
        pattern = sum(not r.virtual for r in rules)
        packs = len(load_packs(available_packs(), []))
        self.assertIn(f"{len(rules)} rules ({pattern} pattern rules plus {len(rules) - pattern} findings", text)
        self.assertIn(f"the optional policy packs add {packs}", text)
        n = {c: sum(x["class"] == c for x in cases) for c in bench.CLASSES}
        known = sum(1 for x in cases if x.get("known_miss"))
        incidents = len({x["source"] for x in cases if x["class"] == "incident"})
        self.assertIn(f"({n['incident']} cases from {incidents} incidents) | 7 | {n['incident']} |", text)
        self.assertIn(f"({n['bypass']}) | 26 | {n['bypass'] - known} |", text)
        self.assertIn(f"({n['benign']}) | {n['benign']} | {n['benign']} |", text)

    def test_every_pack_is_documented(self):
        for name in available_packs():
            self.assertIn(f"`{name}`", self.read("docs", "CONTROL_PLANE.md"))
            self.assertIn(f"### {name}\n", self.read("docs", "FOOTGUNS.md"))


if __name__ == "__main__":
    unittest.main()
