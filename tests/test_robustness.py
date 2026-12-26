import os
import random
import shlex
import time
import unittest
from unittest import mock

from helpers import IsolatedCase

ALPHABET = list("abcdefghijklmnopqrstuvwxyz0123456789 \t\n;|&<>()$`'\"\\{}[]*?~#!=-/._:@%^,+")
FRAGMENTS = ["rm", "-rf", "/", "sudo", "bash -c", "$(", ")", "`", "<<EOF", "EOF", "'", '"', "&&", "||", "|", ";", "git", "push",
             "--force", "psql -c", "DROP TABLE", "DELETE FROM", "kubectl", "delete", "$X", "${", "}", "~", "*", "\\", "<(", "2>&1",
             "eval", "xargs", "find", "-delete", "-exec", "{}", "\\;", "terraform", "destroy", "docker", "exec", "ssh", "host"]


class TestRobustness(IsolatedCase):
    def test_random_garbage_never_crashes(self):
        rnd = random.Random(1234)
        slow = []
        for _ in range(500):
            s = "".join(rnd.choice(ALPHABET) for _ in range(rnd.randint(0, 120)))
            t = time.time()
            d = self.decide(s)
            self.assertIn(d.action, ("allow", "ask", "deny"))
            if time.time() - t > 1:
                slow.append(s)
        self.assertEqual(slow, [])

    def test_random_fragment_soup_never_crashes(self):
        rnd = random.Random(99)
        for _ in range(500):
            s = " ".join(rnd.choice(FRAGMENTS) for _ in range(rnd.randint(1, 14)))
            self.assertIn(self.decide(s).action, ("allow", "ask", "deny"))

    def test_pathological_inputs_are_fast(self):
        cases = ["(" * 5000, "$(" * 3000, "'" * 20000, '"' * 20001, "a|" * 20000 + "b", "&&".join(["ls"] * 4000),
                 "echo " + "$(" * 200 + ")" * 200, "x=" + "$x" * 5000, "<<EOF\n" * 500, "\\" * 100000, "`" * 9999,
                 "rm " + "a " * 30000, ";" * 50000, "{" * 10000, "bash -c " + "'" * 5000,
                 # Many different paths, and the other commands that check every argument.
                 "rm -rf " + " ".join(f"d{i % 50}/f{i}" for i in range(30000)), "chmod -R 755 " + "a " * 30000,
                 "mv " + "a " * 30000, "tee " + "a " * 30000, "|".join(f"c{i}" for i in range(20000))]
        for c in cases:
            t = time.time()
            d = self.decide(c)
            self.assertIn(d.action, ("allow", "ask", "deny"))
            self.assertLess(time.time() - t, 5, c[:30])

    def test_symlinks_are_resolved_once_per_directory_not_once_per_argument(self):
        """The timing test above depends on the machine; this one does not. Resolving a path walks every parent directory,
        which is what made `rm` with 30,000 arguments take more than five seconds on a macOS runner."""
        real = os.path.realpath
        for name in ("rm", "rm -rf", "mv", "tee", "chmod 644"):
            with self.subTest(name=name), mock.patch("os.path.realpath", side_effect=real) as calls:
                self.decide(name + " " + " ".join(f"d{i % 5}/f{i}" for i in range(1000)))
                self.assertLess(calls.call_count, 60)

    @unittest.skipIf(os.name == "nt", "POSIX symlinks")
    def test_fast_resolution_agrees_with_realpath(self):
        self.write("real/deep/file", base=self.home)
        links = {"link": self.home, "filelink": os.path.join(self.home, "real", "deep", "file"), "rel": "../home/real",
                 "chain": "link", "loop": "loop", "loop_a": "loop_b", "loop_b": "loop_a", "dangling": "/no/such/place"}
        for name, target in links.items():
            os.symlink(target, os.path.join(self.proj, name))
        tails = ["", "/x", "/real", "/real/deep/file", "/real/deep/file/under", "/deep", "/deep/new/one"]
        az = self.analyzer()
        for name in [*links, "plain", "missing/dir"]:
            for tail in tails:
                p = os.path.join(self.proj, name) + tail
                with self.subTest(path=name + tail):
                    self.assertEqual(az._resolved(p), os.path.realpath(p))
                    parent, base = os.path.split(p)
                    self.assertEqual(az._resolve_parent(p), os.path.join(os.path.realpath(parent), base))
        self.assertEqual(az._resolved("/"), "/")

    @unittest.skipIf(os.name == "nt", "POSIX symlinks")
    def test_a_link_created_between_two_commands_is_seen(self):
        az = self.analyzer()
        self.assertEqual(az.analyze_shell("rm -rf later/*").action, "allow")
        os.symlink(self.home, os.path.join(self.proj, "later"))
        self.assertEqual(az.analyze_shell("rm -rf later/*").action, "deny")
        self.assertEqual(az.analyze_shell("rm -rf " + "a " * 3000 + "later/*").action, "deny")

    def test_one_dangerous_argument_among_thousands_is_still_found(self):
        filler = " ".join(f"f{i}" for i in range(3000))
        for bad in ("/", "~", "~/*", "$HOME"):
            for cmd in (f"rm -rf {filler} {bad}", f"rm -rf {bad} {filler}", f"rm -rf {filler} {bad} {filler}"):
                with self.subTest(bad=bad):
                    self.assertEqual(self.decide(cmd).action, "deny")
        self.assertIn("fs-protected-path-write", self.rule_ids(f"tee {filler} ~/.ssh/authorized_keys {filler}"))

    def test_binary_and_unicode_inputs(self):
        for s in ["\x00rm -rf /", "ls \udcff", "echo 日本語 🚀", "rm -rf /\u200b", "r\u200bm -rf /", "\ufeffrm -rf /", "rm\u00a0-rf\u00a0/"]:
            self.assertIn(self.decide(s).action, ("allow", "ask", "deny"))
        self.assertEqual(self.decide("\ufeffrm -rf /").action, "deny")

    def test_catastrophic_survives_wrapping(self):
        base = "rm -rf /"
        wrappers = ["{}", "sudo {}", "sudo -n {}", "env A=1 {}", "nohup {} &", "time {}", "true && {}", "false || {}", "{}; echo done",
                    "echo start; {}", "( {} )", "{{ {}; }}", "if true; then {}; fi", "for i in 1; do {}; done", "while true; do {}; done",
                    "bash -c {q}", "sh -c {q}", "eval {q}", "ssh h {q}", "docker exec c sh -c {q}", "sudo bash -c {q}",
                    "echo {q} | sh", "echo {q} | bash -s", "bash <<< {q}", "xargs -I{{}} sh -c {q}", "timeout 9 {}", "nice {}", "command {}"]
        for w in wrappers:
            cmd = w.format(base, q=shlex.quote(base))
            self.assertEqual(self.decide(cmd).action, "deny", cmd)

    def test_same_input_same_decision(self):
        for c in ["rm -rf /", "terraform destroy", "ls", "git push -f origin main"]:
            a = self.decide(c)
            b = self.decide(c)
            self.assertEqual((a.action, [f.rule_id for f in a.findings]), (b.action, [f.rule_id for f in b.findings]))


if __name__ == "__main__":
    unittest.main()
