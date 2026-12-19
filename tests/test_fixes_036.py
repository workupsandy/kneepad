"""Regression tests for the 0.3.6 fixes."""

import io
import json
import os
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout

from helpers import IsolatedCase

from kneepad import cli
from kneepad.audit import AuditLog
from kneepad.util import redact


class TestRedactBeforeTruncate(unittest.TestCase):
    def test_secret_straddling_the_cut_is_still_masked(self):
        secret = "ghp_" + "A1b2C3d4E5" * 4
        for pad in range(0, 40):
            out = redact("x" * (200 - pad) + " " + secret, 200)
            self.assertNotIn("ghp_A1b2", out, pad)
            self.assertNotIn("A1b2C3d4E5A1b2", out, pad)

    def test_assignment_value_cut_mid_way_is_masked(self):
        for pad in range(0, 30):
            out = redact("y" * (180 - pad) + " TOKEN=abcdefghijklmnop1234567890", 200)
            self.assertNotIn("abcdefgh", out, pad)

    def test_short_input_unchanged_and_huge_input_fast_and_bounded(self):
        self.assertEqual(redact("ls -la", 200), "ls -la")
        t = time.time()
        out = redact("z" * 10_000_000, 4000)
        self.assertLess(time.time() - t, 2)
        self.assertLess(len(out), 4200)
        self.assertTrue(out.endswith("[truncated]"))


class TestCliRobustness(IsolatedCase):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = cli.main(list(argv))
        return rc, out.getvalue(), err.getvalue()

    def test_log_survives_non_object_and_odd_entries(self):
        log = AuditLog(self.sb_home)
        log.append("decision", {"cmd": "ls"})
        with open(log.path, "a", encoding="utf-8") as fh:
            fh.write("[1, 2]\n\"str\"\n42\n" + json.dumps({"seq": None, "event": 5, "data": "x"}) + "\n")
        rc, out, err = self.run_cli("log")
        self.assertEqual(rc, 0, err)
        self.assertNotIn("Traceback", err)

    def test_prune_without_a_limit_explains_instead_of_doing_nothing(self):
        rc, out, err = self.run_cli("snapshots", "prune")
        self.assertEqual(rc, 0)  # unchanged exit code, so existing cron jobs keep working
        self.assertIn("removed 0 snapshots", out)
        self.assertIn("--older-than-days", err)


if __name__ == "__main__":
    unittest.main()
