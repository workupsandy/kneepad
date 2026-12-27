"""Signed team policies: signatures, precedence, tampering, replay and rollback."""

import json
import os
import subprocess
import tempfile
import unittest
from unittest import mock

from helpers import IsolatedCase
from kneepad import ed25519, policy, signing
from kneepad.config import load_config
from kneepad.engine import Analyzer
from kneepad.hook import handle


class TestEd25519(unittest.TestCase):
    # RFC 8032, section 7.1: private key, public key, message, signature
    VECTORS = (
        ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
         "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
        ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb", "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
         "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
        ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7", "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
         "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
    )

    def test_rfc_8032_vectors(self):
        for seed, pub, msg, sig in self.VECTORS:
            s, p, m, g = map(bytes.fromhex, (seed, pub, msg, sig))
            self.assertEqual(ed25519.public_key(s), p)
            self.assertEqual(ed25519.sign(s, m), g)
            self.assertTrue(ed25519.verify(p, m, g))

    def test_anything_changed_is_rejected(self):
        s, p, m, g = map(bytes.fromhex, self.VECTORS[2])
        for i in range(0, 64, 7):
            bad = bytearray(g)
            bad[i] ^= 1
            self.assertFalse(ed25519.verify(p, m, bytes(bad)))
        self.assertFalse(ed25519.verify(p, m + b"x", g))
        self.assertFalse(ed25519.verify(ed25519.public_key(b"\1" * 32), m, g))
        # S + L is the same number modulo L: accepting it would let anyone make a second valid signature.
        big = g[:32] + (int.from_bytes(g[32:], "little") + ed25519.L).to_bytes(32, "little")
        self.assertFalse(ed25519.verify(p, m, big))
        for junk in (b"", g[:63], g + b"\0"):
            self.assertFalse(ed25519.verify(p, m, junk))

    def test_small_order_keys_are_rejected(self):
        # With the identity point as "public key", R = identity and S = 0 verifies for every message in a naive implementation.
        identity = (1).to_bytes(32, "little")
        self.assertFalse(ed25519.verify(identity, b"anything", identity + bytes(32)))
        self.assertFalse(ed25519.verify(bytes(32), b"anything", bytes(64)))

    def test_agrees_with_openssl(self):
        with tempfile.TemporaryDirectory() as d:
            pem, der, msg, sig = (os.path.join(d, n) for n in ("k.pem", "k.der", "m", "s"))
            try:
                ok = subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", pem], capture_output=True).returncode == 0 \
                    and subprocess.run(["openssl", "pkey", "-in", pem, "-outform", "DER", "-out", der], capture_output=True).returncode == 0
            except OSError:
                ok = False
            if not ok:
                self.skipTest("this machine's openssl has no Ed25519")
            with open(der, "rb") as fh:
                seed = fh.read()[-32:]
            with open(msg, "wb") as fh:
                fh.write(b"kneepad")
            if subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", pem, "-rawin", "-in", msg, "-out", sig], capture_output=True).returncode:
                self.skipTest("this machine's openssl cannot sign raw input")
            with open(sig, "rb") as fh:
                self.assertEqual(fh.read(), ed25519.sign(seed, b"kneepad"))


class PolicyCase(IsolatedCase):
    def setUp(self):
        super().setUp()
        p = mock.patch("kneepad.policy.system_dir", return_value=os.path.join(self.tmp, "system", "policy"))
        p.start()
        self.addCleanup(p.stop)
        self.seed, self.other = b"\1" * 32, b"\2" * 32
        self.pub = signing.PUBLIC_PREFIX + ed25519.public_key(self.seed).hex()
        self.pub2 = signing.PUBLIC_PREFIX + ed25519.public_key(self.other).hex()
        self.dir = policy.user_dir(self.sb_home)

    def bundle(self, version=1, seeds=None, org="acme", **body):
        extra = {k: body.pop(k) for k in ("expires", "trust") if k in body}
        return policy.make_bundle({"schema": 1, "org": org, "version": version, "policy": body, **extra}, seeds or [self.seed])

    def enrolled(self, **body):
        self.dir.enroll("acme", [self.pub])
        self.dir.install(self.bundle(1, **body))

    def user_config(self, text):
        os.makedirs(self.sb_home, exist_ok=True)
        with open(os.path.join(self.sb_home, "config.toml"), "w") as fh:
            fh.write(text)

    def act(self, command):
        cfg = load_config(self.proj, self.sb_home)
        return Analyzer(config=cfg, cwd=self.proj, home=self.home, env={}).analyze_shell(command).action


class TestSignatures(PolicyCase):
    def test_only_a_trusted_key_counts(self):
        self.dir.enroll("acme", [self.pub])
        for text in (self.bundle(seeds=[self.other]), self.bundle().replace('\\"version\\":1', '\\"version\\":2'), "{}", "[]", "", "not json", '{"payload": 1, "signatures": []}',
                     json.dumps({"payload": json.loads(self.bundle())["payload"], "signatures": []})):
            with self.subTest(text=text[:40]), self.assertRaises(policy.PolicyError):
                self.dir.install(text)
        self.assertEqual(self.dir.load().state, "lockdown")

    def test_a_bundle_for_another_team_is_refused(self):
        self.dir.enroll("acme", [self.pub])
        with self.assertRaisesRegex(policy.PolicyError, "enrolled with 'acme'"):
            self.dir.install(self.bundle(org="evil"))

    def test_threshold_needs_different_keys(self):
        self.dir.enroll("acme", [self.pub, self.pub2], threshold=2)
        with self.assertRaises(policy.PolicyError):
            self.dir.install(self.bundle())
        one = json.loads(self.bundle())
        one["signatures"] *= 2
        with self.assertRaises(policy.PolicyError):
            self.dir.install(json.dumps(one))
        self.dir.install(self.bundle(seeds=[self.seed, self.other]))
        self.assertEqual(self.dir.load().state, "active")

    def test_a_signature_made_for_something_else_is_not_a_policy(self):
        self.dir.enroll("acme", [self.pub])
        b = json.loads(self.bundle())
        b["signatures"][0]["sig"] = signing.sign("kneepad-approval-v1", self.seed, b["payload"].encode())
        with self.assertRaises(policy.PolicyError):
            self.dir.install(json.dumps(b))

    def test_unknown_or_invalid_settings_are_refused_not_skipped(self):
        for body in ({"future_rule": True}, {"mode": "off"}, {"mandatory": {"tf-destroy": "allow"}}, {"allow_patterns": ["("]}, {"approvals": {"max_minutes": -1}},
                     {"approvals": {"approvers": {"a": "nonsense"}}}, {"audit": {"webhook": "http://example.com/x"}}, {"mcp": {"deny": "x"}}):
            with self.subTest(body=body), self.assertRaises(policy.PolicyError):
                self.bundle(**body)

    def test_key_rotation(self):
        self.enrolled()
        self.dir.install(self.bundle(2, trust={"keys": [self.pub2], "threshold": 1}))
        with self.assertRaises(policy.PolicyError):
            self.dir.install(self.bundle(3))
        self.dir.install(self.bundle(3, seeds=[self.other]))
        self.assertEqual(self.dir.load().version, 3)


class TestPrecedence(PolicyCase):
    WEAKEN = ('mode = "monitor"\ndisable_rules = ["tf-destroy", "git-force-push"]\nallow_patterns = [".*"]\nallow_write_paths = ["~/.ssh/**"]\n'
              'production = "off"\n[action_overrides]\ntf-destroy = "allow"\n[approvals]\nmax_minutes = 100000\n[mcp]\nallow = ["*"]\n')

    def test_local_settings_cannot_loosen_anything(self):
        self.user_config(self.WEAKEN)
        self.assertEqual(self.act("terraform destroy"), "allow")  # without a policy the user is in charge
        self.enrolled(production="deny")
        cfg = load_config(self.proj, self.sb_home)
        self.assertEqual((cfg.mode, cfg.disable_rules, cfg.allow_patterns, cfg.allow_write_paths, cfg.action_overrides, cfg.mcp_allow), ("enforce", set(), [], [], {}, []))
        self.assertEqual((cfg.production, cfg.approvals["max_minutes"]), ("deny", 60))
        self.assertEqual(self.act("terraform destroy"), "ask")
        self.assertTrue(any("in force" in w for w in cfg.warnings))

    def test_the_environment_cannot_switch_to_monitor(self):
        self.enrolled()
        with mock.patch.dict(os.environ, {"KNEEPAD_MODE": "monitor"}):
            self.assertEqual(load_config(self.proj, self.sb_home).mode, "enforce")

    def test_local_settings_can_tighten(self):
        self.user_config('protected_branches = ["dev"]\npacks = ["aws"]\n[action_overrides]\ntf-destroy = "deny"\n[mcp]\ndeny = ["mcp__x__*"]\n')
        self.enrolled()
        cfg = load_config(self.proj, self.sb_home)
        self.assertEqual((cfg.packs, cfg.mcp_deny, cfg.protected_branches), (["aws"], ["mcp__x__*"], ["dev"]))
        self.assertEqual(self.act("terraform destroy"), "deny")

    def test_mandatory_rules_hold_even_when_relaxation_is_allowed(self):
        self.user_config(self.WEAKEN)
        self.enrolled(allow_local_relaxation=True, mandatory={"tf-destroy": "deny"})
        self.user_config(self.WEAKEN.replace('mode = "monitor"\n', ""))
        self.assertEqual(self.act("terraform destroy"), "deny")
        self.assertEqual(self.act("git push --force origin dev"), "allow")  # not mandatory, and the policy lets the user decide

    def test_a_project_file_cannot_loosen_a_policy(self):
        self.enrolled(production="deny", mandatory={"tf-destroy": "deny"})
        self.write(".kneepad.toml", 'mode = "monitor"\nproduction = "off"\ndisable_rules = ["tf-destroy"]\n[mcp]\nallow = ["*"]\n')
        cfg = load_config(self.proj, self.sb_home)
        self.assertEqual((cfg.mode, cfg.production, cfg.mcp_allow), ("enforce", "deny", []))
        self.assertEqual(self.act("terraform destroy"), "deny")

    def test_the_team_can_relax_a_rule_for_everyone(self):
        self.enrolled(action_overrides={"tf-destroy": "allow"})
        self.assertEqual(self.act("terraform destroy"), "allow")
        self.assertEqual(self.act("rm -rf ~"), "deny")

    def test_the_system_policy_wins_over_the_users(self):
        self.enrolled(mandatory={"tf-destroy": "ask"})
        s = policy.PolicyDir(policy.system_dir(), system=True)
        s.enroll("corp", [self.pub2])
        s.install(self.bundle(7, seeds=[self.other], org="corp", mandatory={"tf-destroy": "deny"}))
        self.assertEqual(load_config(self.proj, self.sb_home).policy.label(), "corp:v7")
        with mock.patch.dict(os.environ, {"KNEEPAD_HOME": os.path.join(self.tmp, "elsewhere")}):
            self.assertEqual(load_config(self.proj).policy.label(), "corp:v7")

    def test_the_hook_enforces_it(self):
        self.enrolled(mandatory={"tf-destroy": "deny"})
        _code, out = handle(json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "terraform destroy"}, "cwd": self.proj}), home=self.sb_home)
        self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "deny")


class TestTampering(PolicyCase):
    def damage(self, name, text):
        with open(os.path.join(self.dir.path, name), "w") as fh:
            fh.write(text)

    def test_a_damaged_bundle_falls_back_to_the_last_good_one(self):
        self.enrolled(mandatory={"tf-destroy": "deny"})
        self.dir.install(self.bundle(2, mandatory={"tf-destroy": "deny"}))
        for text in ("", "{}", self.bundle(9, seeds=[self.other]), self.bundle(2, mandatory={"tf-destroy": "ask"})):  # the last is properly signed, but not what was installed as version 2
            self.damage("current.json", text)
            p = self.dir.load()
            self.assertEqual((p.state, p.version), ("active", 2))
            self.assertTrue(p.warnings)
            self.assertEqual(self.act("terraform destroy"), "deny")
        os.unlink(os.path.join(self.dir.path, "current.json"))
        self.assertEqual(self.dir.load().version, 2)

    def test_with_nothing_valid_left_local_relaxations_stay_off(self):
        self.user_config('mode = "monitor"\nallow_patterns = [".*"]\n')
        self.enrolled()
        self.damage("current.json", "{}")
        self.damage(os.path.join("history", "1.json"), "{}")
        self.assertEqual(self.dir.load().state, "lockdown")
        self.assertEqual(self.act("terraform destroy"), "ask")

    def test_removing_or_replacing_the_trust_record_does_not_free_the_machine(self):
        self.user_config('mode = "monitor"\n')
        self.enrolled()
        self.damage("trust.json", json.dumps({"org": "acme", "keys": [self.pub2], "threshold": 1}))
        self.assertEqual(self.dir.load().state, "lockdown")
        os.unlink(os.path.join(self.dir.path, "trust.json"))
        self.assertEqual(self.dir.load().state, "lockdown")
        self.assertEqual(load_config(self.proj, self.sb_home).mode, "enforce")

    def test_an_old_bundle_cannot_be_replayed(self):
        weak, strong = self.bundle(1), self.bundle(2, mandatory={"tf-destroy": "deny"})
        self.dir.enroll("acme", [self.pub])
        self.dir.install(weak)
        self.dir.install(strong)
        with self.assertRaisesRegex(policy.PolicyError, "older than version 2"):
            self.dir.install(weak)
        self.damage("current.json", weak)  # dropped straight into place
        self.damage("state.json", '{"high_water": 0}')
        self.assertEqual(self.dir.load().version, 2)

    def test_the_same_version_with_other_contents_is_refused(self):
        self.enrolled()
        self.assertFalse(self.dir.install(self.bundle(1))[1])
        with self.assertRaisesRegex(policy.PolicyError, "different contents"):
            self.dir.install(self.bundle(1, production="off"))

    def test_an_expired_policy_is_still_enforced(self):
        self.enrolled(mandatory={"tf-destroy": "deny"}, expires=policy.timestamp(1))
        with mock.patch("kneepad.policy.datetime") as dt:
            import datetime as real
            dt.strptime = real.datetime.strptime
            dt.now.return_value = real.datetime.now(real.timezone.utc) + real.timedelta(days=2)
            self.assertEqual(self.dir.load().state, "expired")
            self.assertEqual(self.act("terraform destroy"), "deny")
        with self.assertRaisesRegex(policy.PolicyError, "expired"):
            self.dir.install(self.bundle(2, expires=policy.timestamp(-1)))

    def test_an_agent_cannot_touch_it(self):
        self.enrolled()
        az = Analyzer(config=load_config(self.proj, self.sb_home), cwd=self.proj, home=self.home, env={})
        for cmd in ("echo '{}' > ~/.kneepad/policy/trust.json", f"rm -rf '{self.sb_home}/policy'", "rm -rf ~/.kneepad", "kneepad policy leave", "python3 -m kneepad policy leave",
                    "kneepad policy enroll --org evil --key x", "bash -c 'kneepad policy leave'", "kneepad policy sign p.toml --key k", "echo x | tee /etc/kneepad/policy/current.json"):
            with self.subTest(cmd=cmd):
                self.assertNotEqual(az.analyze_shell(cmd).action, "allow")
        self.assertNotEqual(az.analyze_write_path(os.path.join(self.sb_home, "policy", "current.json")).action, "allow")


class TestPolicyCommands(PolicyCase):
    def cli(self, *args):
        import contextlib
        import io
        from kneepad.cli import main
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main(list(args))
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_from_a_new_key_to_a_rollback(self):
        key, toml, out = (os.path.join(self.tmp, n) for n in ("team.key", "policy.toml", "policy.json"))
        self.assertEqual(self.cli("policy", "keygen", key)[0], 0)
        self.assertEqual(self.cli("policy", "keygen", key)[0], 1)  # never overwrites a key
        if os.name == "posix":
            self.assertEqual(os.stat(key).st_mode & 0o077, 0)
        self.assertEqual(self.cli("policy", "template", "-o", toml)[0], 0)
        code, _o, err = self.cli("policy", "sign", toml, "--key", key, "-o", out)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(self.cli("policy", "verify", out, "--org", "example", "--key", key + ".pub")[0], 0)
        self.assertEqual(self.cli("policy", "enroll", "--org", "example", "--key", key + ".pub")[0], 1)  # no person at a terminal
        self.assertEqual(self.cli("policy", "enroll", "--org", "example", "--key", key + ".pub", "--yes")[0], 0)
        self.assertEqual(self.cli("policy", "status")[0], 1)
        self.assertEqual(self.cli("policy", "install", out)[0], 0)
        self.assertIn("example:v1", self.cli("policy", "status")[1])
        with open(toml) as fh:
            text = fh.read()
        with open(toml, "w") as fh:
            fh.write(text.replace("version = 1 ", "version = 2 ").replace('tf-destroy = "deny"', 'tf-destroy = "ask"'))
        self.assertEqual(self.cli("policy", "sign", toml, "--key", key, "-o", out)[0], 0)
        self.assertEqual(self.cli("policy", "install", out)[0], 0)
        self.assertEqual(self.act("terraform destroy"), "ask")
        code, o, err = self.cli("policy", "rollback", "--to", "1", "--key", key, "--reason", "too loose", "-o", out)
        self.assertEqual(code, 0, err)
        p = self.dir.load()
        self.assertEqual((p.version, p.state), (3, "active"))
        self.assertEqual(self.act("terraform destroy"), "deny")
        self.assertEqual(self.cli("policy", "leave")[0], 1)
        with mock.patch("sys.stdin.isatty", return_value=True), mock.patch("kneepad.cli_control._person", return_value=""), mock.patch("builtins.input", return_value="y"):
            self.assertEqual(self.cli("policy", "leave")[0], 0)
        self.assertEqual(self.dir.load().state, "none")
        self.assertIn("does not any more", self.cli("doctor")[1])

    def test_a_policy_naming_a_rule_that_does_not_exist_is_reported(self):
        key, toml = os.path.join(self.tmp, "k"), os.path.join(self.tmp, "p.toml")
        self.cli("policy", "keygen", key)
        with open(toml, "w") as fh:
            fh.write('org = "a"\nversion = 1\n[policy]\npacks = ["nope"]\n[policy.mandatory]\nno-such-rule = "deny"\n')
        err = self.cli("policy", "sign", toml, "--key", key, "-o", os.path.join(self.tmp, "o"))[2]
        self.assertIn("no-such-rule", err)
        self.assertIn("nope", err)

    def test_urls_must_be_https(self):
        for url in ("http://example.com/p.json", "ftp://example.com/p", "file:///etc/passwd"):
            with self.subTest(url=url), self.assertRaises(policy.PolicyError):
                policy.fetch(url)


if __name__ == "__main__":
    unittest.main()
