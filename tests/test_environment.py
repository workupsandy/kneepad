"""Production awareness, credential reads, encoded commands, redaction, backups and impact."""

import base64
import json
import os
import unittest
from unittest import mock

from helpers import IsolatedCase
from kneepad.audit import AuditLog
from kneepad.config import Config
from kneepad.engine import Analyzer
from kneepad.hook import handle
from kneepad.util import printable, redact, redact_data


class Case(IsolatedCase):
    def run_cmd(self, command, env=None, **cfg):
        return Analyzer(cwd=self.proj, home=self.home, env=env or {}, config=Config(**cfg)).analyze_shell(command)

    def ids(self, command, env=None, **cfg):
        return {f.rule_id for f in self.run_cmd(command, env, **cfg).findings}


class TestProduction(Case):
    PROD = "env-production-change"

    def test_each_tool_is_judged_by_what_it_would_use(self):
        for cmd, env in (
            ("kubectl --context acme-prod apply -f a.yaml", {}), ("kubectl -n production delete pod x", {}), ("kubectl rollout restart deploy/x --context=prod", {}),
            ("helm upgrade app ./chart --kube-context prod", {}), ("aws --profile prod s3 rm s3://b/k", {}), ("aws s3 cp a s3://b/k", {"AWS_PROFILE": "acme-prod"}),
            ("AWS_PROFILE=prod aws ec2 stop-instances --instance-ids i", {}), ("env AWS_PROFILE=prod aws ec2 stop-instances --instance-ids i", {}),
            ("export AWS_PROFILE=prod; aws ec2 stop-instances --instance-ids i", {}), ("gcloud run deploy s --image i", {"CLOUDSDK_CORE_PROJECT": "acme-prod"}),
            ("az vm restart -g rg-prod -n x", {}), ("terraform import a b", {"TF_WORKSPACE": "production"}), ("pulumi up --stack acme/prod", {}),
            ("psql postgres://u:p@prod-db.example.com/app -c 'INSERT INTO t VALUES (1)'", {}), ("psql -c 'UPDATE t SET a=1 WHERE id=1'", {"PGHOST": "db.prod.example.com"}),
            ("psql \"$DATABASE_URL\" -c 'ALTER TABLE t ADD c int'", {"DATABASE_URL": "postgres://u:p@h/app_production"}), ("mysql -h prod-db -e 'DELETE FROM t WHERE id=1'", {}),
            ("mongosh mongodb://prod/x --eval 'db.a.insertOne({})'", {}), ("redis-cli -h redis-prod SET a 1", {}), ("npx prisma migrate deploy", {"DATABASE_URL": "postgres://u:p@prod/x"}),
            ("bin/rails db:migrate", {"RAILS_ENV": "production"}), ("railway up -e production", {}), ("sudo -E kubectl --context prod delete pod x", {}),
            ("bash -c 'kubectl --context prod delete pod x'", {}),
        ):
            with self.subTest(cmd=cmd):
                d = self.run_cmd(cmd, env)
                self.assertIn(self.PROD, {f.rule_id for f in d.findings})
                self.assertEqual(d.action, "ask")
                self.assertTrue(d.production)

    def test_reading_production_and_changing_anything_else_pass(self):
        for cmd, env in (
            ("kubectl --context prod get pods", {}), ("kubectl --context prod rollout status deploy/x", {}), ("helm --kube-context prod list", {}),
            ("aws s3 ls s3://b", {"AWS_PROFILE": "prod"}), ("aws s3 cp s3://b/k .", {"AWS_PROFILE": "prod"}), ("aws sts get-caller-identity", {"AWS_PROFILE": "prod"}),
            ("terraform plan", {"TF_WORKSPACE": "production"}), ("psql -c 'SELECT 1'", {"PGHOST": "prod"}), ("redis-cli -h prod GET a", {}),
            ("bin/rails db:version", {"RAILS_ENV": "production"}), ("kubectl --context staging apply -f a.yaml", {}), ("kubectl --context non-prod apply -f a.yaml", {}),
            ("kubectl --context preprod apply -f a.yaml", {}), ("aws s3 rm s3://b/k", {"AWS_PROFILE": "product-team"}), ("kubectl apply -f a.yaml", {"AWS_PROFILE": "prod"}),
            ("npm run build", {"NODE_ENV": "production"}), ("NODE_ENV=production npm run build", {}),
        ):
            with self.subTest(cmd=cmd):
                self.assertNotIn(self.PROD, self.ids(cmd, env))

    def test_context_files(self):
        self.write(".kube/config", "apiVersion: v1\ncurrent-context: \"acme-production\"\n", base=self.home)
        self.write(".config/gcloud/configurations/config_default", "[core]\nproject = acme-prod\n", base=self.home)
        self.write(".azure/azureProfile.json", '\ufeff{"subscriptions": [{"name": "Prod EU", "isDefault": true}]}'.encode("ascii", "ignore").decode(), base=self.home)
        self.write(".terraform/environment", "production")
        for cmd in ("kubectl delete pod x", "gcloud run deploy s", "az vm restart -n x", "terraform import a b"):
            with self.subTest(cmd=cmd):
                self.assertIn(self.PROD, self.ids(cmd))
        self.assertNotIn(self.PROD, self.ids("kubectl --context dev delete pod x"))  # an explicit context wins

    def test_settings(self):
        cmd = "kubectl --context prod delete pod x"
        self.assertEqual(self.run_cmd(cmd, production="deny").action, "deny")
        self.assertEqual(self.run_cmd(cmd, production="off").action, "allow")
        # Something that already asks is refused in production when the team says so.
        self.assertEqual(self.run_cmd("terraform import a b; terraform destroy", {"TF_WORKSPACE": "prod"}, production="deny").action, "deny")

    def test_passwords_in_a_connection_string_are_never_reported(self):
        d = self.run_cmd("psql postgres://admin:hunter2secret@prod/app -c 'UPDATE t SET a=1 WHERE id=1'")
        self.assertNotIn("hunter2secret", json.dumps([f.detail for f in d.findings] + d.production))
        self.assertIn("prod/app", d.production[0])


class TestCredentialReads(Case):
    def test_other_peoples_credentials_ask(self):
        for cmd in ("cat ~/.aws/credentials", "head -5 ~/.ssh/id_rsa", "base64 ~/.ssh/deploy_key", "grep token ~/.config/gh/hosts.yml", "cat ~/.railway/config.json", "less ~/.netrc",
                    "cp ~/.aws/credentials .", "cat $HOME/.npmrc", "cat ~/.docker/config.json | jq .", "cat ~/.kneepad/key", "cat ../other/.env", "while read l; do echo $l; done < ~/.aws/credentials",
                    "sudo cat ~/.kube/config", "{ cat; } < ~/.ssh/id_rsa", "x=$(< ~/.ssh/id_rsa)", "exec 3< ~/.aws/credentials", "bash -c 'cat ~/.ssh/id_ed25519'"):
            with self.subTest(cmd=cmd):
                self.assertIn("credential-read", self.ids(cmd))

    def test_ordinary_reads_pass(self):
        self.write(".env", "A=b")
        for cmd in ("cat .env", "cat ./config/.env.local", "cat ../other/.env.example", "cat ~/.ssh/config", "cat ~/.ssh/id_rsa.pub", "cat ~/.ssh/known_hosts", "cat ~/.aws/config",
                    "ls ~/.ssh", "ssh -i ~/.ssh/id_rsa host ls", "cp a.txt ~/.aws/credentials.bak.txt", "cat README.md", "aws sts get-caller-identity"):
            with self.subTest(cmd=cmd):
                self.assertNotIn("credential-read", self.ids(cmd))

    @unittest.skipIf(os.name == "nt", "POSIX symlinks")
    def test_through_a_link(self):
        self.write(".aws/credentials", "x", base=self.home)
        os.symlink(os.path.join(self.home, ".aws"), os.path.join(self.proj, "notes"))
        self.assertIn("credential-read", self.ids("cat notes/credentials"))


class TestEncoded(Case):
    def test_what_is_decoded_is_judged(self):
        blob = base64.b64encode(b"rm -rf ~\n").decode()
        for cmd in (f"echo {blob} | base64 -d | sh", f"echo {blob} | base64 --decode | bash", f"printf %s {blob} | base64 -D | zsh", f"eval \"$(echo {blob} | base64 -d)\"",
                    f"bash -c \"$(echo {blob} | base64 -d)\"", f"echo -n '{blob}' | base64 -di | sudo sh"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.run_cmd(cmd).action, "deny")
        twice = base64.b64encode(f"echo {blob} | base64 -d | sh".encode()).decode()
        self.assertEqual(self.run_cmd(f"echo {twice} | base64 -d | sh").action, "deny")

    def test_what_cannot_be_decoded_asks(self):
        for cmd in ("base64 -d payload | sh", "cat p | base64 -d | bash", "echo 6c73 | xxd -r -p | sh", "openssl enc -d -aes-256-cbc -in x | bash", "bash <(base64 -d p)",
                    "python3 <(base64 -d p)", "base64 -d p | python3", "python3 -c \"$(base64 -d p)\"", "node -e \"$(base64 -d p)\""):
            with self.subTest(cmd=cmd):
                self.assertIn("decoded-to-shell", self.ids(cmd))

    def test_plain_decoding_passes(self):
        for cmd in ("base64 -d a.b64 > a.png", "echo aGk= | base64 -d", "echo aGk= | base64 -d | jq .", "base64 file | sh -c 'cat'"):
            with self.subTest(cmd=cmd):
                self.assertNotIn("decoded-to-shell", self.ids(cmd))

    def test_a_bomb_of_nested_encodings_ends(self):
        s = "ls"
        for _ in range(12):
            s = f"echo {base64.b64encode(s.encode()).decode()} | base64 -d | sh"
        self.assertEqual(self.run_cmd(s).action, "ask")

    def test_code_that_deletes_home(self):
        for cmd in ("python3 -c \"import shutil; shutil.rmtree('" + self.home.replace("\\", "/") + "')\"", "python3 -c \"import shutil,os; shutil.rmtree(os.path.expanduser('~'))\"",
                    "python3 -c \"import shutil; from pathlib import Path; shutil.rmtree(Path.home(), ignore_errors=True)\"",
                    "node -e \"require('fs').rmSync(require('os').homedir(), {recursive:true})\"", "node -e \"fs.rmSync(process.env.HOME, {recursive:true})\"",
                    "ruby -e \"require 'fileutils'; FileUtils.rm_rf(Dir.home)\""):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.run_cmd(cmd).action, "deny")
        for cmd in ("python3 -c \"import shutil; shutil.rmtree('build')\"", "node -e \"fs.rmSync('dist', {recursive:true})\"",
                    "python3 -c \"import os,shutil; shutil.rmtree(os.path.join(os.path.expanduser('~'), 'x'))\""):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.run_cmd(cmd).action, "allow")


class TestBackupsAndImpact(Case):
    def test_backups_next_to_the_data(self):
        self.write("data/app.db")
        self.write("data/backups/monday.sql.gz")
        d = self.run_cmd("rm -rf data")
        self.assertEqual(d.action, "ask")
        self.assertIn("backup-in-blast-radius", {f.rule_id for f in d.findings})
        self.write("site/index.html")
        self.write("site/db-dump-2026.tar.gz")
        self.assertIn("backup-in-blast-radius", self.ids("rm -r site"))

    def test_not_every_folder_is_a_backup(self):
        self.write("src/a.py")
        self.write("src/migrations/001.sql")
        self.write("old/backup/x.txt")
        self.write("node_modules/pkg/backup/a.bak")
        for cmd in ("rm -rf src", "rm -rf old/backup", "rm -rf node_modules", "rm -rf missing"):
            with self.subTest(cmd=cmd):
                self.assertNotIn("backup-in-blast-radius", self.ids(cmd))

    def test_impact(self):
        self.write("notes.txt")
        for cmd, want in (("rm notes.txt", "reversible"), ("helm uninstall x", "costly"), ("terraform destroy", "irreversible"), ("rm notes.txt; terraform destroy", "irreversible"), ("ls", "")):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.run_cmd(cmd).impact, want)
        self.assertIn("irreversible", self.run_cmd("terraform destroy").reason())


class TestSecretsStayOut(Case):
    SECRETS = {
        "sk_live_" + "a1B2c3D4e5F6g7H8": "curl -u sk_live_a1B2c3D4e5F6g7H8: https://api.stripe.com", "npm_" + "a" * 30: "echo npm_" + "a" * 30, "hf_" + "b" * 30: "x hf_" + "b" * 30,
        "eyJhbGciOiJI.eyJzdWIiOiIx.c2lnbmF0dXJl": "curl -H 'X: eyJhbGciOiJI.eyJzdWIiOiIx.c2lnbmF0dXJl'", "hunter2secret": "mysql -u root -phunter2secret -e 'DROP TABLE x'",
        "swordfish99": "curl -u admin:swordfish99 https://example.com", "dXNlcjpwYXNz": "curl -H 'Authorization: Basic dXNlcjpwYXNz'",
        "MIIEsecretbody": "echo '-----BEGIN RSA PRIVATE KEY-----\nMIIEsecretbody\n-----END RSA PRIVATE KEY-----'", "p4ssw0rd-x": "psql postgres://u:p4ssw0rd-x@h/d",
    }

    def test_redaction(self):
        for secret, text in self.SECRETS.items():
            with self.subTest(text=text):
                self.assertNotIn(secret, redact(text))

    def test_a_secret_from_the_environment_typed_out(self):
        with mock.patch.dict(os.environ, {"ACME_API_TOKEN": "zq9-plain-looking-value", "PATHISH_TOKEN": "/usr/local/bin", "TOKEN_LIMIT": "12345678"}):
            self.assertNotIn("zq9-plain-looking-value", redact("deploy --with zq9-plain-looking-value"))
            self.assertEqual(redact("ls /usr/local/bin 12345678"), "ls /usr/local/bin 12345678")

    def test_mcp_arguments(self):
        self.assertEqual(redact_data({"a": [{"apiKey": "x", "name": "n"}], "password": "p", "token_count": 3}), {"a": [{"apiKey": "[REDACTED]", "name": "n"}], "password": "[REDACTED]", "token_count": "[REDACTED]"})

    def test_ordinary_text_is_left_alone(self):
        for text in ("git commit -m 'basic setup'", "mkdir -p a/b", "ssh -p 22 host", "docker run -p 80:80 x", "mysql -p", "mysql --port 3306 -e 'select 1'", "curl https://example.com/a:b", "basic auth is on"):
            with self.subTest(text=text):
                self.assertEqual(redact(text), text)

    def test_nothing_reaches_the_audit_log_or_the_agent(self):
        env = {"PROD_DATABASE_PASSWORD": "correct-horse-battery"}
        with mock.patch.dict(os.environ, env):
            for secret, cmd in {**self.SECRETS, "correct-horse-battery": "psql --x correct-horse-battery -c 'DROP TABLE x'"}.items():
                payload = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": cmd + "; terraform destroy"}, "cwd": self.proj}
                _c, out = handle(json.dumps(payload), home=self.sb_home, integration="codex")
                with self.subTest(cmd=cmd):
                    self.assertNotIn(secret, out)
        everything = ""
        for dp, _dn, fn in os.walk(self.sb_home):
            for f in fn:
                with open(os.path.join(dp, f), encoding="utf-8", errors="replace") as fh:
                    everything += fh.read()
        self.assertGreater(len(AuditLog(self.sb_home).read_all()), 5)
        for secret in [*self.SECRETS, "correct-horse-battery"]:
            with self.subTest(secret=secret):
                self.assertNotIn(secret, everything)

    def test_printable(self):
        self.assertEqual(printable("a\x1b[1mb\u202ec\u00e9\u65e5"), "a\\x1b[1mb\\u202ec\u00e9\u65e5")


if __name__ == "__main__":
    unittest.main()
