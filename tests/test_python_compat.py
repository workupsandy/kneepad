"""Python 3.14 and 3.15 support: guards that keep it from regressing.

These run on every supported interpreter and need no 3.14 or 3.15 to be installed. They check what changed between 3.11 and
3.15 and could otherwise slip back in unnoticed: the metadata and the CI matrix agreeing, stdlib calls that 3.12 to 3.15
deprecated or removed, colored `--help` (3.14), and output that must not depend on the locale (3.15 makes UTF-8 the default,
which hides locale bugs that 3.11 to 3.14 still have).
"""

from __future__ import annotations

import ast
import io
import json
import os
import re
import subprocess
import sys
import tomllib
import unittest
import warnings
from unittest import mock

from helpers import ROOT, SRC, IsolatedCase

from kneepad import __version__, cli

WORKFLOWS = os.path.join(ROOT, ".github", "workflows")
ANSI = re.compile(r"\x1b\[[0-9;]*m")
SUPPORTED = ["3.11", "3.12", "3.13", "3.14", "3.15"]


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _py_files(*dirs: str):
    for d in dirs:
        for base, _dirs, files in os.walk(os.path.join(ROOT, d)):
            for name in sorted(files):
                if name.endswith(".py"):
                    yield os.path.join(base, name)


# ---------------------------------------------------------------------------------------------------------------------
# Names the stdlib deprecated or removed between 3.12 and 3.15. Kneepad uses none of them; this keeps it that way.
# ---------------------------------------------------------------------------------------------------------------------
DEPRECATED_ATTRS = {
    "utcnow": "datetime.utcnow (deprecated 3.12)",
    "utcfromtimestamp": "datetime.utcfromtimestamp (deprecated 3.12)",
    "getdefaultlocale": "locale.getdefaultlocale (removal in 3.15)",
    "find_loader": "pkgutil.find_loader (removed in 3.14)",
    "get_loader": "pkgutil.get_loader (removed in 3.14)",
    "ByteString": "collections.abc.ByteString / typing.ByteString (removed in 3.14)",
    "Traversable": "importlib.abc.Traversable (removed in 3.14; use importlib.resources.abc)",
    "get_event_loop_policy": "asyncio event loop policies (deprecated in 3.14)",
    "set_event_loop_policy": "asyncio event loop policies (deprecated in 3.14)",
    "is_reserved": "PurePath.is_reserved (deprecated in 3.13, removal in 3.15)",
}
REMOVED_AST_NODES = {"Num", "Str", "Bytes", "NameConstant", "Ellipsis"}  # ast.Num and friends, removed in 3.14


def find_problems(source: str) -> list:
    """Return (line, what) for every use of a stdlib feature that newer Pythons deprecated or removed."""
    tree = ast.parse(source)
    imports_tarfile = any(
        (isinstance(n, ast.Import) and any(a.name == "tarfile" for a in n.names))
        or (isinstance(n, ast.ImportFrom) and n.module == "tarfile")
        for n in ast.walk(tree)
    )
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            if node.attr in DEPRECATED_ATTRS:
                found.append((node.lineno, DEPRECATED_ATTRS[node.attr]))
            base = node.value
            if isinstance(base, ast.Name) and base.id == "ast" and node.attr in REMOVED_AST_NODES:
                found.append((node.lineno, f"ast.{node.attr} (removed in 3.14)"))
            if isinstance(base, ast.Name) and base.id == "codecs" and node.attr == "open":
                found.append((node.lineno, "codecs.open (deprecated in 3.14; use open)"))
        elif isinstance(node, ast.Call):
            if any(k.arg == "onerror" for k in node.keywords):
                found.append((node.lineno, "shutil.rmtree(onerror=) (deprecated in 3.12; use onexc)"))
            f = node.func
            if imports_tarfile and isinstance(f, ast.Attribute) and f.attr in ("extract", "extractall") \
                    and not any(k.arg == "filter" for k in node.keywords):
                found.append((node.lineno, "tarfile extraction without filter= (the default changed in 3.14)"))
    return sorted(found)


class TestDeprecationChecker(unittest.TestCase):
    """The checker itself must catch what it claims to, or a clean result means nothing."""

    def test_checker_detects_every_category(self):
        bad = (
            "import datetime, locale, pkgutil, ast, codecs, shutil, tarfile, pathlib, typing\n"
            "datetime.datetime.utcnow()\n"
            "datetime.datetime.utcfromtimestamp(0)\n"
            "locale.getdefaultlocale()\n"
            "pkgutil.find_loader('x')\n"
            "ast.Num\n"
            "codecs.open('f')\n"
            "shutil.rmtree('d', onerror=None)\n"
            "tarfile.open('a.tar').extractall('d')\n"
            "typing.ByteString\n"
            "pathlib.PurePath('x').is_reserved()\n"
        )
        kinds = " | ".join(what for _line, what in find_problems(bad))
        for needle in ("utcnow", "utcfromtimestamp", "getdefaultlocale", "find_loader", "ast.Num", "codecs.open",
                       "onerror", "tarfile extraction", "ByteString", "is_reserved"):
            self.assertIn(needle, kinds)

    def test_checker_accepts_the_modern_forms(self):
        good = (
            "import datetime, shutil, tarfile, zipfile\n"
            "datetime.datetime.now(datetime.timezone.utc)\n"
            "shutil.rmtree('d', onexc=None)\n"
            "tarfile.open('a.tar').extractall('d', filter='data')\n"
        )
        self.assertEqual(find_problems(good), [])

    def test_zip_extract_is_not_mistaken_for_tar(self):
        self.assertEqual(find_problems("import zipfile\nzipfile.ZipFile('a.zip').extractall('d')\n"), [])

    def test_kneepad_source_and_tools_use_none_of_them(self):
        problems = []
        for path in _py_files("src", "tools"):
            for line, what in find_problems(_read(path)):
                problems.append(f"{os.path.relpath(path, ROOT)}:{line}: {what}")
        self.assertEqual(problems, [], "\n".join(problems))

    def test_every_module_compiles_without_a_warning(self):
        """Invalid escape sequences and similar are SyntaxWarning now and become errors in a later release."""
        offenders = []
        for path in _py_files("src", "tools", "tests"):
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                try:
                    compile(_read(path), path, "exec", dont_inherit=True)
                except SyntaxError as exc:
                    offenders.append(f"{os.path.relpath(path, ROOT)}: {exc}")
                    continue
            for w in caught:
                if issubclass(w.category, (SyntaxWarning, DeprecationWarning, FutureWarning)):
                    offenders.append(f"{os.path.relpath(path, ROOT)}:{w.lineno}: {w.category.__name__}: {w.message}")
        self.assertEqual(offenders, [], "\n".join(offenders))


# ---------------------------------------------------------------------------------------------------------------------
# Metadata, CI and version stay in step.
# ---------------------------------------------------------------------------------------------------------------------
@unittest.skipUnless(os.path.isdir(WORKFLOWS), "needs the repository checkout (.github/workflows)")
class TestMetadataAndCI(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, "pyproject.toml"), "rb") as fh:
            self.meta = tomllib.load(fh)["project"]

    def test_classifiers_list_every_supported_version(self):
        versions = sorted(c.rsplit("::", 1)[1].strip() for c in self.meta["classifiers"]
                          if re.fullmatch(r"Programming Language :: Python :: 3\.\d+", c))
        self.assertEqual(versions, SUPPORTED)
        self.assertEqual(self.meta["requires-python"], ">=3.11")

    def test_ci_matrix_runs_every_version_the_classifiers_promise(self):
        text = _read(os.path.join(WORKFLOWS, "ci.yml"))
        m = re.search(r"python:\s*\[([^\]]*)\]", text)
        self.assertIsNotNone(m, "no python matrix in ci.yml")
        self.assertEqual(re.findall(r'"([0-9.]+)"', m.group(1)), SUPPORTED)

    def test_prerelease_pythons_can_be_installed_by_ci(self):
        """Without allow-prereleases a matrix entry of "3.15" fails to resolve while 3.15 is in beta."""
        checked = 0
        for name in sorted(os.listdir(WORKFLOWS)):
            if not name.endswith((".yml", ".yaml")):
                continue
            lines = _read(os.path.join(WORKFLOWS, name)).splitlines()
            if not any("3.15" in l for l in lines):
                continue
            for i, line in enumerate(lines):
                if "uses: actions/setup-python@" in line:
                    window = "\n".join(lines[i:i + 6])
                    version = re.search(r"python-version:\s*(.+)", window)
                    # Only steps that can resolve to 3.15 need the flag; a pinned stable version such as "3.14t" does not.
                    if version and ("matrix.python" in version.group(1) or "3.15" in version.group(1)):
                        checked += 1
                        self.assertIn("allow-prereleases: true", window, f"{name}:{i + 1}")
        self.assertGreaterEqual(checked, 3)

    def test_dedicated_workflow_covers_the_new_versions_and_the_guards(self):
        text = _read(os.path.join(WORKFLOWS, "python-compat.yml"))
        for needle in ('"3.14"', '"3.15"', "PYTHONDEVMODE", "PYTHONWARNINGS", "PYTHONUTF8=0", "PYTHONUTF8=1",
                       "schedule:", "workflow_dispatch", "ci_run_tests.py"):
            self.assertIn(needle, text)

    def test_pre_release_python_never_blocks_the_gate(self):
        for name in ("ci.yml", "python-compat.yml"):
            self.assertIn("matrix.python == '3.15'", _read(os.path.join(WORKFLOWS, name)), name)

    def test_no_operating_system_is_exempt_from_the_gate(self):
        """Windows used to be `continue-on-error`, and a fail-open bug its tests had caught was pushed under a green build."""
        text = _read(os.path.join(WORKFLOWS, "ci.yml"))
        exemptions = re.findall(r"^\s*continue-on-error:\s*(.+?)\s*$", text, re.M)
        self.assertEqual(exemptions, ["${{ matrix.python == '3.15' }}"])
        # The whole suite and the end-to-end QA run unconditionally, not behind an `if:` that leaves an OS out.
        steps = re.split(r"^      - ", text, flags=re.M)
        for command in ("run: python tools/ci_run_tests.py\n", "run: python tools/qa_e2e.py"):
            found = [s for s in steps if command in s]
            self.assertEqual(len(found), 1, command)
            self.assertNotIn("if:", found[0])

    def test_version_is_the_same_everywhere(self):
        top = re.search(r"^## (\S+)", _read(os.path.join(ROOT, "CHANGELOG.md")), re.M)
        self.assertEqual(self.meta["version"], __version__)
        self.assertEqual(top.group(1), __version__)


# ---------------------------------------------------------------------------------------------------------------------
# Behavior that differs by Python version.
# ---------------------------------------------------------------------------------------------------------------------
class TestCliAcrossVersions(IsolatedCase):
    def run_cli(self, args, env_extra=None, stdin=None):
        env = dict(os.environ)
        for k in ("FORCE_COLOR", "NO_COLOR", "PYTHON_COLORS", "PYTHONUTF8", "PYTHONIOENCODING", "COLUMNS"):
            env.pop(k, None)
        env["PYTHONPATH"] = SRC
        env.update(env_extra or {})
        p = subprocess.run([sys.executable, "-m", "kneepad", *args], input=stdin, capture_output=True, env=env, cwd=self.proj)
        return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")

    # ---- colored help (3.14) --------------------------------------------------------------------------------------
    def test_help_has_no_escape_codes_when_piped(self):
        for args in (["--help"], ["coverage", "--help"]):
            rc, out, err = self.run_cli(args)
            self.assertEqual(rc, 0, err)
            self.assertNotIn("\x1b", out)

    def test_no_color_wins_over_force_color(self):
        rc, out, _ = self.run_cli(["--help"], {"FORCE_COLOR": "1", "NO_COLOR": "1"})
        self.assertEqual(rc, 0)
        self.assertNotIn("\x1b", out)

    def test_forced_color_help_is_still_complete_and_usable(self):
        rc, out, err = self.run_cli(["coverage", "--help"], {"FORCE_COLOR": "1"})
        self.assertEqual(rc, 0, err)
        plain = ANSI.sub("", out)
        self.assertIn("usage: kneepad coverage", plain)
        for flag in ("--fail-on", "--agent", "--baseline", "--format"):
            self.assertIn(flag, plain)

    def test_version_output_is_exact_even_when_color_is_forced(self):
        rc, out, _ = self.run_cli(["--version"], {"FORCE_COLOR": "1"})
        self.assertEqual(rc, 0)
        self.assertEqual(out.strip(), f"kneepad {__version__}")

    def test_unknown_command_exits_2_on_every_version(self):
        """3.15 adds a "maybe you meant" hint; the exit code and the invalid-choice text must not depend on it."""
        rc, _out, err = self.run_cli(["covrage"])
        self.assertEqual(rc, 2)
        self.assertIn("invalid choice", err)

    # ---- output encoding (3.15 changes the default) ---------------------------------------------------------------
    NON_ASCII = "rm -rf ~/donn\u00e9es-\u65e5\u672c\u8a9e-\u2713 && git push --force origin main"

    def _payload(self) -> bytes:
        return json.dumps({"tool_name": "Bash", "tool_input": {"command": self.NON_ASCII}, "cwd": self.proj,
                           "hook_event_name": "PreToolUse", "session_id": "s1", "tool_use_id": "toolu_1"},
                          ensure_ascii=False).encode("utf-8")

    ASCII_MODE = {"PYTHONUTF8": "0", "LC_ALL": "C", "PYTHONCOERCECLOCALE": "0"}
    UTF8_MODE = {"PYTHONUTF8": "1"}

    def test_hook_log_and_verify_survive_non_ascii_text_in_an_ascii_locale(self):
        rc, out, err = self.run_cli(["hook", "claude"], self.ASCII_MODE, self._payload())
        self.assertEqual(rc, 0, err)
        self.assertIn(json.loads(out)["hookSpecificOutput"]["permissionDecision"], ("ask", "deny"))
        rc, out, err = self.run_cli(["log"], self.ASCII_MODE)
        self.assertEqual(rc, 0, err)
        self.assertNotIn("Traceback", err)
        self.assertIn("donn", out)
        self.assertEqual(self.run_cli(["verify"], self.ASCII_MODE)[0], 0)

    def test_the_log_shows_the_real_text_when_the_output_is_utf8(self):
        self.assertEqual(self.run_cli(["hook", "claude"], self.UTF8_MODE, self._payload())[0], 0)
        rc, out, err = self.run_cli(["log"], self.UTF8_MODE)
        self.assertEqual(rc, 0, err)
        self.assertIn("donn\u00e9es-\u65e5\u672c\u8a9e-\u2713", out)

    def test_the_signed_log_does_not_depend_on_the_locale_that_wrote_it(self):
        """Entries written in an ASCII locale verify in a UTF-8 one and the other way round."""
        self.assertEqual(self.run_cli(["hook", "claude"], self.ASCII_MODE, self._payload())[0], 0)
        self.assertEqual(self.run_cli(["verify"], self.UTF8_MODE)[0], 0)
        self.assertEqual(self.run_cli(["hook", "claude"], self.UTF8_MODE, self._payload())[0], 0)
        self.assertEqual(self.run_cli(["verify"], self.ASCII_MODE)[0], 0)


class TestLosslessOutput(unittest.TestCase):
    """Unit level: the helper keeps the encoding and escapes only what it cannot encode."""

    def _stream(self, encoding):
        raw = io.BytesIO()
        # newline="\n": no translation, so the bytes are the same on Windows (where the default writes \r\n) and elsewhere.
        return raw, io.TextIOWrapper(raw, encoding=encoding, newline="\n")

    def test_unencodable_characters_are_escaped_not_raised(self):
        raw, out = self._stream("ascii")
        _raw_err, err = self._stream("ascii")
        with mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", err):
            cli._lossless_output()
            print("donn\u00e9es \u65e5 ok")
            out.flush()
        self.assertEqual(raw.getvalue(), b"donn\\xe9es \\u65e5 ok\n")

    def test_the_encoding_is_not_changed(self):
        raw, out = self._stream("cp1252")
        with mock.patch.object(sys, "stdout", out):
            cli._lossless_output()
            self.assertEqual(out.encoding, "cp1252")
            print("caf\u00e9")
            out.flush()
        self.assertEqual(raw.getvalue(), "caf\u00e9\n".encode("cp1252"))

    def test_streams_that_cannot_be_reconfigured_are_left_alone(self):
        with mock.patch.object(sys, "stdout", io.StringIO()), mock.patch.object(sys, "stderr", None):
            cli._lossless_output()


if __name__ == "__main__":
    unittest.main()
