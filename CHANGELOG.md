# Changelog

## 0.3.12
Kneepad becomes a control plane: the same checks, plus a way for a team to set them, approve past them and account for them. Existing configs, hooks, logs and
snapshots keep working. Guide and limits: `docs/CONTROL_PLANE.md`. Scores: `docs/BENCHMARK.md`.

**What you may notice after upgrading.** Four things now ask that were allowed before: reading credential files outside the project, changing something in
production, MCP tools whose name says they destroy something, and text decoded straight into a shell. To go back, use `production = "off"`, `[mcp] allow`, or
`disable_rules` with the rule id shown in the message. On every command in the 0.3.11 tests and 14,000 generated ones, on Linux, macOS and Windows path
rules, no decision became weaker, and the only commands that became stricter read a credential file.

- New: signed team policies (`kneepad policy`). Ed25519 signatures, one or several signers, key rotation. Local settings and `KNEEPAD_MODE` can only tighten a
  policy, and `mandatory` rules hold regardless. Changed, unsigned, replayed and unknown-field bundles are refused; the last valid version stays in force.
  `policy rollback` re-signs earlier contents as a new version. `--system` keeps the policy where an ordinary user cannot change it.
- New: approvals (`kneepad approve ID`). Bound to the exact action, the contents of the scripts and SQL files it reads, directory, machine, user, git remote,
  production target, policy version and rules; single use and 15 minutes by default. Agents that cannot ask (Codex, Cursor, Gemini, Copilot, Cline) and CI jobs now
  have a way forward instead of a dead end. Optional signed approvals from named approvers, and an outgoing webhook (JSON or Slack format).
- New: `kneepad break-glass`, limited in time, project and user, with a reason, on the record. It never lets a `no_override` rule through.
- New: production awareness (`env-production-change`) from kube context, AWS profile, gcloud project, Azure subscription, Terraform workspace, database URL or
  host, and app environment, including one chosen earlier in the same command (`kubectx prod && ...`). Reads of production pass.
- New: `credential-read` asks before a command reads cloud, SSH, registry or CLI credentials, or another project's `.env`: directly, by glob, through a link, as a
  whole folder in an archive, or from inline Python, Node and Ruby.
- New: MCP tools are judged by verb, HTTP method, GraphQL mutation and CLI text in their arguments, with `[mcp]` allow, ask, deny and unknown settings.
- New: `kneepad mcp run` and `kneepad mcp wrap`, a gateway in front of any stdio MCP server, for clients without hooks. It refuses messages that two parsers could
  read differently, and does not send a call it could not check.
- New: audit entries record user, device, repository, normalised command, policy version, impact and approval. `kneepad audit export / verify-export / prune / ship`
  and `kneepad incident search / report`. Older logs still verify.
- New: `kneepad rollback` undoes the last action that has a safety copy. Each stopped action is described as reversible, costly or irreversible, and deleting a
  folder that holds data together with its backups asks (`backup-in-blast-radius`).
- New: 11 policy packs with 45 rules, off by default.
- New: `kneepad bench`, 93 cases from public incidents, bypasses and everyday commands, which can also score another hook. 0.3.11 stops 7 of 10 incident cases and
  26 of 53 bypasses; 0.3.12 stops 10 and 48. Both leave all 30 everyday commands alone. The five misses are documented.
- New: `kneepad evidence` for SOC 2, ISO 27001 and NIST AI RMF reviews. It is evidence, not a certification.
- Fix (fail-open): `echo ... | base64 -d | sh` and `eval "$(... | base64 -d)"` were allowed. What they decode to is now judged like any other command, and what cannot
  be decoded asks.
- Fix (fail-open): commands run through `script`, `tmux`, `screen`, `socat` and `expect`, `uvx`, `pipx run` and `uv tool run` were not analysed, and neither were
  escapes in `printf '\x72\x6d ...' | sh`.
- Fix (fail-open): recursive deletes of home in inline Python, Node and Ruby (`shutil.rmtree(Path.home())`, `fs.rmSync(os.homedir(), ...)`) were allowed.
- Fix (fail-open): an MCP tool such as `volume_delete` or `delete_repository` was allowed when its arguments held no SQL, command or path.
- Fix: more secrets are removed from logs and messages: Stripe, npm, Hugging Face and JWT tokens, private keys, `mysql -p`, `curl -u`, basic auth, and the value of
  any secret-named environment variable.
- Fix: text shown in the terminal has control and direction-changing characters escaped, so a command cannot disguise itself.
- Fix: `kneepad log` shows approvals, policy changes and who allowed what.

## 0.3.11
Break-it review fixes, each runtime-confirmed before the fix and pinned in `tests/test_break_fixes_20261226.py`.
- Fix (fail-open): symlinked parents bypassed classification. `rm -rf link/*` where `link -> $HOME`,
  `cd link && rm -rf *`, and writes through `sshlink -> ~/.ssh` now classify by where the link lands.
- Fix (fail-open): `find . ! -name '*.pyc' -delete` and safe-pattern deletes under `/` or home were allowed.
  Negation and broad roots now ask; safe patterns in the project still pass.
- Fix (fail-open): a script downloaded and executed in the same command (`curl -o x.sh URL && sh x.sh`),
  `bash < <(curl ...)`, `curl ... > >(sh)` and `sh <<< "$(curl ...)"` now ask like `curl | sh`.
- Fix (fail-open): MCP filesystem write/delete/move/edit tools were not checked. Path arguments now get the
  same classification as native write/delete tools, including whole-directory targets (home, `/`, project
  root, `.git`). A tool that only creates something in `/` or the project, a move into a directory, and a copy
  from a system file are allowed. A hook payload whose command or file path cannot be read now asks instead of allowing.
- Fix (fail-open): SQL `EXPLAIN ANALYZE DELETE`, data-modifying CTEs, MySQL versioned comments
  (`/*! DELETE ... */`), multi-table `DELETE t FROM t`, tautologies such as `WHERE 2=2` and `WHERE id=id`,
  and `ALTER TABLE t DROP email` without `COLUMN` are now caught. Plain `EXPLAIN` still passes.
- Fix (fail-open): credential exfiltration by pipe or redirect (`cat ~/.ssh/id_rsa | curl -d @- ...`,
  `env | curl ...`, stdin from a credentials file) and printing secret-named variables (`echo $API_KEY`) now ask.
  Counts such as `MAX_TOKENS` are not secrets, and a secret piped straight into a login that reads stdin
  (`echo "$GITHUB_TOKEN" | docker login ... --password-stdin`, `gh auth login --with-token`) is allowed.
- Fix: `git push --force --all`, `git push --mirror`, and deleting a protected branch (`:main`,
  `--delete main`) are denied like force-pushing it.
- Fix: `chmod 644 ~/.ssh/id_rsa` and `chmod -R go+r ~/.ssh` now ask; they expose credentials for reading
  even though they remove group/other write. `chmod 600` and `chmod 644 file` still pass.
- Fix (fail-open, Windows): `rm -rf /c/Users/me/*`, `rm -rf /c/Users/*` and `mv /c/Users/me/* /tmp/`, the Git Bash spelling of a
  Windows home, were allowed on Python 3.13 and later. They are denied, like `rm -rf ~/*`. Pinned in `tests/test_platforms.py`.
- Faster: a command with tens of thousands of arguments resolves each directory once instead of three times per argument, and a
  long pipeline tests only the rules written for each command. `rm` with 30,000 arguments takes less than half the time.
- CI: the full test suite and the end-to-end QA now fail the build on Windows too. They only reported before, so a Windows
  test could fail while the build stayed green.

## 0.3.10
Cursor's security team confirmed how a guard hook should be set up. Kneepad already followed it; this release checks it.
- New: `kneepad doctor` fails when an installed Cursor hook is missing `failClosed: true`, because Cursor then runs the command
  if the hook crashes, times out or returns invalid JSON. `kneepad init --target cursor` sets it on an existing entry that lacks it
  (an entry that already has it is left alone).
- Docs: a Cursor section in `docs/INTEGRATIONS.md` covering `failClosed`, the one-JSON-object stdout rule, `.ps1` wrappers on
  Windows and the View > Output > Hooks check.
- Tests: `tests/test_cursor_contract.py` pins the installed `failClosed`, the single-JSON stdout (including with a bad project
  config and with garbage input), and the repair and doctor paths.
- Not changed: on a deny, the Cursor hook still exits 2 with the deny JSON on every OS. Cursor's `.ps1` advice does not apply to an
  executable hook. Verify on Windows with Cursor before changing it.

## 0.3.9
A test pass over 0.3.8 across Python 3.11 to 3.15, Linux, macOS and Windows path shapes, and every supported agent found these.
Each fix has a regression test in `tests/test_fixes_039.py`, and each of those tests fails without its fix.
- Fix (fail-open): a command sent as a list, such as Codex's `shell` tool with `["bash", "-lc", "rm -rf ~"]`, was never analysed.
  It is now joined the way a shell would quote it and checked like any other command. A bare argv such as `["rm", "-rf", "~"]`
  stays literal, because nothing expands `~` without a shell.
- Fix (fail-open): tools Kneepad did not recognise by name were allowed in silence even when they carried a command. Codex
  `shell_command` and `exec_command` (which uses `cmd`), `local_shell`, `container.exec`, VS Code `run_in_terminal` and
  `runTerminalCommand`, and a payload with no tool name are now treated as shells. Claude Code's `SlashCommand`, `Skill` and
  `memory` tools carry a `command` that is not a shell command and are left alone. Cursor's `Delete` tool and the other
  delete tools are now checked as writes. `kneepad coverage` uses the same classification, so a hook call and its transcript line
  match up.
- Fix (Windows): `powershell Remove-Item -Recurse -Force C:\Users\me` and `pwsh ...` without `-Command` were not analysed, although
  that is how PowerShell runs a command given as plain arguments. Options that take a value (`-ExecutionPolicy`, `-WindowStyle`,
  `-Version` and so on) are skipped; `-File` is still left alone.
- Fix (Windows): Git Bash, MSYS2 and Cygwin spell `C:\Users\me` as `/c/Users/me` (or `/cygdrive/c/...`, `/mnt/c/...`), and the
  analyser read it as a folder named `c` inside the project. `rm -rf /c/Users/me` and `rm -rf /c/Windows` were allowed. They are
  now mapped to the drive path first. From WSL or Cygwin, `rm -rf /mnt/c/Users/me` (a whole Windows profile) now asks.
- Fix: `git push -f origin HEAD` (and `@`) on a protected branch is denied like `git push -f origin main`; it only asked before.
  `git push --force --tags` is no longer treated as a push of the current branch.
- Fix: `rm -rf ~root` and other `~account` spellings are expanded like bash does, so another account's home is no longer
  treated as a plain relative path. On Linux, `rm -rf /home/other` asks.
- Fix: `rm${IFS}-rf${IFS}~` (an unquoted `$IFS` standing in for a space) is analysed as `rm -rf ~`.
- Fix: `mv ~ /tmp/x`, `mv / /tmp/x` and `mv ~/* /tmp/` take the home directory or `/` away as `rm` would, and are denied.
- Fix (installer): when the Python or virtualenv a hook was installed with is deleted or upgraded, `kneepad init` reported
  "already-installed" and `kneepad doctor` reported the hook as fine while every call failed. `init` now repoints a hook whose
  program no longer exists (and leaves a working or variable-based command alone), and `doctor` fails on one. Covers Claude
  Code, Cursor, Gemini, Codex, Copilot and Cline.
- Fix (installer): a settings file that is a symlink (dotfile managers such as stow) was replaced by a regular file, leaving the
  managed copy untouched. The target is now edited in place. The file's permissions are kept instead of being narrowed to 0600.
  A settings file written with a byte order mark (Notepad) is accepted.
- Fix: `kneepad coverage` printed "under no files" when it found nothing to read.
- Not changed, by design: `git push --force-with-lease origin main` is still allowed (it is the documented safer form), and
  deleting a protected remote branch still asks rather than denies. Code run through `python -c`, `node -e`, base64, brace-built
  command names and `$(echo rm)` remain outside what a pattern analyser can see (docs/THREAT_MODEL.md, "Out of scope").

## 0.3.8
Python 3.14 and 3.15 are supported and tested.
- New: PyPI classifiers and CI for Python 3.14 and 3.15 (3.15 on the newest build available, non-blocking while it is a pre-release).
  The suite passed unchanged on both, also with warnings as errors, in development mode, and with UTF-8 mode on and off.
- Fix: `kneepad log` (and any command that prints log text) crashed with UnicodeEncodeError when the output encoding could not
  represent a character in the log, for example an accented path piped or redirected on Windows. Output now escapes such characters
  instead. Python 3.15 makes UTF-8 the default, which hid the problem there but not on 3.11 to 3.14.
- New: `.github/workflows/python-compat.yml` runs the suite on 3.14 and 3.15 on Linux, macOS and Windows with deprecation warnings
  as errors, in development mode, and under ASCII and UTF-8 locales. It also runs weekly, so a new Python pre-release that breaks
  Kneepad shows up before users hit it.
- Tests: `tests/test_python_compat.py` keeps classifiers, the CI matrix and the version in step, rejects stdlib calls that 3.12
  to 3.15 deprecated or removed, and covers colored help (3.14) and locale-independent output.
- Note: on 3.14 argparse colors `--help` on a terminal (`NO_COLOR` turns it off) and 3.15 adds "maybe you meant" hints to
  mistyped commands. Both come from Python itself.

## 0.3.7
`kneepad coverage` now reads Codex CLI and Cursor, and works as a CI check.
- New: Codex CLI (`~/.codex/sessions/**/rollout-*.jsonl`, `$CODEX_HOME`) and Cursor
  (`~/.cursor/projects/*/agent-transcripts`) transcripts, alongside Claude Code. `--agent claude|codex|cursor|all`, and files given
  with `--transcripts` are attributed by content. Claude Code is matched exactly by call id. Codex is matched by call id where the
  hook's id agrees and otherwise by counting per session and kind of call; Cursor transcripts have no ids or times, so it is always
  by counting. Counted matches are marked approximate. Cursor file edits and Codex `apply_patch` cannot be guarded and are reported
  as "unsupported", never as a gap in your setup. The Codex and Cursor layouts come from public descriptions, not vendor specs.
- New: CI gate. `--fail-on blind,uncovered,flagged,unsupported,no-hook,no-calls` (`--fail-on-gap` is `blind,uncovered`), exit codes
  0 pass, 1 check failed, 2 could not run. `--baseline FILE` and `--write-baseline FILE` accept today's gaps and fail only on new
  ones. `--allow-tool`, `--ignore-approximate`, `--allow-empty`, `--no-analyze`.
- New: `--format text|json|markdown|github`, `--summary-file`. `github` prints workflow annotations and appends a summary to
  `$GITHUB_STEP_SUMMARY`. The JSON report is now version 2 (adds `agents`, `gaps` and `policy`; existing keys are unchanged).
- Change: the hook now also records tool calls it receives but does not analyse (previously skipped), so agents that send every
  tool through the hook (Codex, Gemini) are not reported as blind spots for those calls.
- Docs: docs/CI.md, an example GitHub Actions workflow and a pre-push hook in examples/.
- Tests: new files test_coverage_agents.py and test_coverage_ci.py.

## 0.3.6
New: `kneepad coverage`, and a round of fixes from a full code review.
- New: `kneepad coverage` reconciles the agent's own Claude Code transcripts with a ledger the hook now writes
  (`~/.kneepad/seen.jsonl`: tool name, session and call id only, never a command or path). It reports blind spots (calls the hook
  should have seen and did not), tools outside the installed matcher, and what Kneepad would have said about every unseen call.
  Works before install as a "what would it have flagged" scan. Options: `--days`, `--transcripts`, `--session`, `--limit`,
  `--json`, `--fail-on-gap`. Off with `coverage_ledger = false` (user config only) or `KNEEPAD_COVERAGE=0`.
- New: `kneepad doctor` says whether the hook has ever fired and warns about a stale matcher.
- Fix: the Claude Code hook matcher lacked the separate `PowerShell` tool, so PowerShell commands were never checked. `kneepad init`
  now updates an older matcher in place (with a backup) and leaves groups shared with other hooks alone.
- Fix: audit-log redaction truncated before redacting, so a secret cut at the limit left a readable prefix. It now redacts first.
- Fix: `kneepad log` crashed on a log line that was valid JSON but not an object.
- Fix: `kneepad snapshots prune` with no limit gave no hint that it only applies the built-in limits; it now says what to pass (exit code unchanged).
- Fix: `kneepad snapshots restore --to` overwrote files with the same name from different folders; later ones now get `.2`, `.3`.
- Fix: `kneepad init` printed no restart reminder when it updated an existing install.
- Docs: README placeholders no longer vanish on GitHub, environment variables and config example documented, logging scope
  corrected, comparison section added; known gaps listed in the threat model.
- Packaging: Python 3.11 to 3.13 classifiers, SPDX license, `py.typed`; the publish workflow runs `twine check` and the tests.
- 504 tests.

## 0.3.5
Three rare forms that 0.3.4 let through as previews, found by a review of the released 0.3.4 diff, and a flaky test.
- Fix: a preview flag written as another option's value is not a preview. `git push --force -o --dry-run` (also
  `--push-option`, `--repo`, `--receive-pack`, `--exec`, or `-n` as the value) and `helm uninstall api --description --dry-run`
  are real runs and are checked again.
- Fix: git accepts shortened long options, so `git push --force --dry-run --no-dry` switches the preview off and is checked
  again. `git push --force -o ci.skip --dry-run`, `-n` and `helm uninstall --description cleanup --dry-run` still pass.
- Known misses: bundled short options such as `-fo`, and value options not in the two lists above.
- Tests: `test_prune` no longer depends on the Windows clock having moved between create and prune.
- 472 tests.

## 0.3.4
Fixes for two regressions in 0.3.3, found by a code review of the released commit.
- Fix: `cd` handling could drop a safety copy. A command is now judged twice when it contains a `cd`: once following the `cd`
  and once ignoring it, and the results are combined. A wrong guess about where the shell ends up (subshell
  `(cd x && ls) && rm -rf *`, `cd -`, `popd`, a pipeline, a background `cd x &`, a branch that never runs) can add a prompt or
  a safety copy but can no longer remove the one the starting folder needs. Two different safety copies in one command are no
  longer merged into one.
- Fix: dry-run exemptions treated a switched-off flag as a preview. `helm uninstall --dry-run=false` or `=none`,
  `git push --force --dry-run --no-dry-run` and `aws s3 rm --dryrun --no-dryrun` are real runs and are checked again. Bare
  `--dry-run`, `--dry-run=true|client|server`, `-n` and `--dryrun` still pass.
- Trade-off: `cd build && rm -rf *` again plans a copy of the starting folder as well as the new one, as 0.3.2 did.
- 470 tests (464 run on Linux, 6 skipped by design).

## 0.3.3
Gaps found by running 0.3.2 against real agent habits, plus a prompt before an agent removes Kneepad itself.
- Fix: brace expansion in `rm` arguments. `rm -rf ./{src,docs}` and `rm -rf ~/{Documents,Pictures}` passed with no safety copy
  because the braces were read as one literal name. Kneepad now expands `{a,b}` lists and `{1..3}` sequences the way bash does
  (nested, with prefixes and suffixes, never inside quotes) and treats each result as its own target. Expansions beyond 512
  results ask instead of guessing.
- Fix: `cd` is followed when the target is a literal. `cd ~ && rm -rf *` and `cd / && rm -rf *` were judged against the folder
  the agent started in, so they passed and the snapshot was of the wrong folder. `cd`, `pushd` and `cd` with no argument now set
  the folder that later relative paths resolve against. Behaviour change: `cd /opt/app && rm -rf dist` now asks, like
  `rm -rf /opt/app/dist` always did. Dynamic targets (`cd "$X"`, `cd -`) are still not followed.
- Fix: `watch`, `flock` and `env -S` are unwrapped, including the string forms `watch 'rm -rf x'`, `flock FILE -c 'rm -rf x'` and
  `env -S 'rm -rf x'`.
- Fix: dry runs no longer trigger. `git push --dry-run` and `-n` (even with `--force` to main), `helm uninstall --dry-run`,
  `helm rollback --dry-run`, `aws s3 rm|mv|sync|cp --dryrun` and `aws ec2 ... --dry-run` are allowed. The exemption is limited to
  commands that really honour the flag: `aws s3 rb --dryrun` is still stopped because `rb` has no dry-run mode.
- New: an agent now gets a prompt before it removes Kneepad. Four rules (family `kneepad`): `kneepad uninstall`, package removal
  through pip, pipx, uv, poetry or conda, the same through `python -m`, and deleting or moving `~/.kneepad`. This is a prompt for the
  common forms, not a lock; known misses are listed in docs/THREAT_MODEL.md.
- Rule count 249 to 253 (216 to 220 pattern rules). 465 tests (459 run on Linux, 6 skipped by design).
- Hygiene: `src/kneepad.egg-info` is no longer tracked (it was already in `.gitignore`).

## 0.3.2
Closes the three gaps that 0.3.1 listed.
- Windows: the audit key and the state directory are now checked and, if needed, tightened. Kneepad reads the ACL with `icacls`
  (as SDDL, so it works in any display language) when it creates the directory or key, in `kneepad init` and in `kneepad doctor`.
  If anybody besides you, SYSTEM and Administrators can reach them (for example a `KNEEPAD_HOME` that inherits Users or Everyone
  access) it removes that access; `doctor` reports private, exposed (and to whom) or unknown. Nothing runs on the hook path.
  New module `kneepad.winacl`.
- Fix (Windows): `kneepad rules list | head -1` and other commands whose reader closes the pipe early printed
  `kneepad: error: [Errno 22] Invalid argument`. Windows reports a closed pipe as errno 22, which is now treated like EPIPE:
  silent, exit status 0.
- Tests: ported tests that used to be skipped on Windows. The `kneepad shell` Windows branch (child process, exit code passed through)
  and the POSIX `exec` branch are both tested on every platform; the init round trip runs for every target that can be installed
  on the platform; the broken-pipe test no longer needs POSIX pipes; the POSIX mode-bit tests have Windows ACL counterparts.
  Still skipped on Windows by design: the macOS path simulation (macOS jobs run it), Cline hooks (not supported on Windows) and the
  Cline script executable bit.
- QA harness: the append-cost check (SCL-002) now compares the first and last 300 appends of the same run, which is what
  "does not degrade with log size" means, with an absolute ceiling of 20 ms (60 ms on Windows).
- CI: GitHub Actions moved to current majors (`checkout`, `setup-python`, `upload-artifact` v7, all running on Node 24), which clears
  the Node.js 20 deprecation warning.

## 0.3.1
Found by an end-to-end QA pass (`tools/qa_e2e.py`) against the installed package.
- Security: `kneepad shell` only recognised `-c`, `-lc`, `-ic` and `-cl`, so `kneepad shell -ec 'rm -rf ~'` (and `-xc`, `-euc`,
  `-l -c`, `-o pipefail -c`) skipped analysis and ran. All clustered and separated forms are now analysed.
- Fix: `kneepad shell` took no snapshot before an allowed risky command (for example `rm file`) even though `kneepad check`
  said one would be taken, and neither `shell` nor `run` logged refused commands. Both now share one code path that
  snapshots, logs every decision (allowed, asked, refused) and reports audit-log write failures on stderr instead of
  swallowing them.
- Fix: `kneepad uninstall` removed any hook whose command merely contained the words "kneepad" and "hook" (for example a
  user's `my-kneepad-notify hook start`). It now removes only entries that invoke the `kneepad` program or `python -m kneepad`.
- Fix: a `protected_paths` entry naming a directory (`secrets`) did not protect files inside it. Directory entries now cover
  their contents; `allow_write_paths` follows the same rule.
- Fix: `kneepad run` printed a traceback for a missing program or for `--help`. It now returns 127 (not found) or 126, and
  `kneepad run --help` prints usage.
- Fix: `kneepad log -n 0` printed every entry; negative values are rejected.
- Fix: `kneepad badge --out` into a missing directory, and `kneepad init` when the state path is a file, printed tracebacks.
  They now print a one-line error and exit 1.
- Fix: `kneepad.api.guard("cmd")` (string passed instead of decorating a function) silently did nothing; it now raises TypeError.
- Windows: the audit log's last-line reader used `os.pread`, which does not exist on Windows; replaced with seek and read.
- Security: `rm -rf ~/*`, `rm -rf $HOME/*`, `rm -rf /home/*` and `rm -rf ~/.[a-z]*` were only checked file by file, so in a
  small or empty home they were allowed. A recursive delete of a match-all glob directly under the home directory or a
  top-level directory is now denied no matter what it matches today.
- Security: `x=~; rm -rf $x` was allowed because an unquoted tilde in a variable assignment was not expanded (`x=/` was
  already denied). `busybox rm` and `toybox rm` are now unwrapped like `sudo` and `nice`, and `unlink` is treated like `rm`.
- Fix: MCP servers named `db` (`mcp__db__run`) were not recognised as databases, so SQL in their arguments was not scanned.
- Fix (race): when the audit log had a torn last line and several writers started together, a late writer could move the
  freshly started log aside, leaving some entries in a `.corrupt-*` file instead of the live log. Writers now confirm the
  file they locked is still the live log, and the log is set aside exactly once.
- Fix (race): `kneepad verify` could report "not valid JSON" for the last line when it read the log while another process was
  appending; it now waits for the append. Two parallel `kneepad init` calls could both write the first `init` entry; the
  first-entry write is now atomic.
- `kneepad rules validate` now says it checks structure only; each rule's examples are executed by the test suite.
- Help text for `init` and `uninstall` flags; README and threat model claims updated (test count, which decisions are logged,
  CI status per platform).
- `kneepad rules list | head -1` (any reader that closes early) no longer ends with "Exception ignored ... BrokenPipeError" and exit
  status 120: stdout and stderr are flushed inside `main`, and a broken pipe redirects the descriptor to the null device. Found by macOS CI
  (STB-007); it depends on timing, so it can also happen on Linux.
- Windows: the corrupt-tail rotation of the audit log failed with `WinError 32` because Windows cannot rename a file that is open. The
  corrupt log is now copied aside and the live file emptied in place, so the log recovers instead of staying corrupt.
- Windows: `protected_paths` and `allow_write_paths` were ignored for Windows paths. They now apply, case-insensitively.
- Windows: a path under the user's own profile spelled with an 8.3 short name (`C:\Users\RUNNER~1\...`, common in `%TEMP%`) was treated
  as a system directory, so every `rm` there asked. Short profile names now resolve to the home directory, and files inside the project
  directory are not system paths.
- Windows (Git Bash, which Claude Code uses): `/etc`, `/usr`, `/var`, `/sbin` and `/proc` style paths, `~/.bashrc` and the other shell
  startup files, `.git\hooks`, `.git\config`, `.github\workflows` and `.env` files are now protected, matching the POSIX behaviour.
- Windows: `kneepad run -- rm -rf C:\Users\me\proj` was allowed. `run` built the text it analyses with `subprocess.list2cmdline`,
  which leaves backslash paths unquoted; the shell parser read the backslashes as escapes, turned the path into a harmless-looking
  relative name and let the command through. `run` now quotes with POSIX rules on every platform.
- A leading `~` in a path given to the file-write check is expanded with the analyser's own home directory instead of the process
  environment, so the two can no longer disagree (they did on Windows when a caller passed `home` explicitly).
- Windows: two `kneepad init` runs at the same moment could fail with "Permission denied" because Windows will not read or replace a
  file another process has open. The settings writer now retries for about two seconds on Windows (not on POSIX), then gives up with the
  original error.
- Config path patterns (`protected_paths`, `allow_write_paths`) now match whether a tool names a file by its real path or through a symlinked
  alias. Found by macOS CI: the working directory is reported as `/private/var/...` while temp paths are spelled `/var/...`, so a
  relative `protected_paths` pattern missed writes made through the alias (a protection bypass).
- `tools/ci_run_tests.py` reports every failing unit test as a GitHub annotation (readable without downloading logs); the Windows
  job now also runs the whole suite as an informational step.
- New `tools/qa_e2e.py` (installs into a fresh virtualenv and exercises every command on Linux, macOS and Windows) and
  `tests/test_qa_regressions.py`.

## 0.3.0
- Renamed from Seatbelt to Kneepad (a kneepad is cheap gear that takes the hit so the joint does not). Package, CLI,
  environment variables (`KNEEPAD_*`) and state directory (`~/.kneepad`) changed. Nothing is migrated automatically.
- macOS fix found by the first real macOS CI run: paths under `/private` (where macOS temp dirs and some projects resolve)
  were compared against an un-normalised home and cwd, so `rm -rf ~` was allowed in that situation. Home, cwd and target
  are now normalised together. The simulated-macOS tests are skipped on real Windows, where POSIX paths cannot be modelled.
- Windows: cmd.exe and PowerShell tokenizer (`winshell.py`), Windows path classification (drive, UNC, case, 8.3 top-level
  names, registry providers), `Remove-Item`/`del`/`rd` handling with snapshots, `-EncodedCommand` decoding, unwrapping of
  `powershell -c`, `cmd /c`, `wsl`, `Start-Process`, `iex`, protected-path writes (profile, hosts, startup folder,
  `.ssh`), 38 Windows rules (format, shadow copies, registry, services, firewall, Defender, ACLs, robocopy /MIR,
  `wsl --unregister`, LOLBin downloads, PowerShell download-and-execute and more).
- macOS: system paths (`/System`, `/Library`, `/Applications`, `/private/...`), other users' home directories,
  case-insensitive comparison, Keychains and LaunchAgents protection, `osascript` shell-string analysis, 19 macOS rules.
- Git Bash, MSYS2 and WSL drive paths (`/c/Windows`, `/mnt/c`) are recognised.
- Portability: cross-platform file locking, binary-safe audit file descriptors, UTF-8 hook streams, Windows-safe hook
  command quoting, `kneepad shell` returns the child's exit code on Windows, Copilot `powershell` key on Windows, Cline
  refused on Windows.
- `tools/smoke_hook.py` runs the installed hook command through the real OS shell. CI now includes macOS and an
  experimental Windows job.
- Fix: `csrutil status` and other read-only `csrutil`/`kmutil` calls no longer ask.

## 0.2.0
- Integrations: Codex CLI, Cursor, Gemini CLI, GitHub Copilot CLI and Cline hooks, a generic JSON hook, a `$SHELL` wrapper
  (`kneepad-shell`) and a Python API (`kneepad.api`) for LangChain, OpenAI Agents SDK, CrewAI and custom agents.
  Each integration is labelled with how far it has been verified (docs/INTEGRATIONS.md).
- Rules: 46 additional pattern rules (cloud and PaaS CLIs, data stores, backups, disks, VMs, secrets, git hosts, package
  registries, network and boot changes), generated from tools/gen_rules.py. Total 192 (160 pattern, 32 engine-emitted).
- Safety: regex input is bounded, oversized commands ask instead of silently skipping inspection, NUL bytes no longer
  crash the analyzer, `tool --help` as the first argument is not flagged.
- Fix: `kneepad shell -c` and `kneepad run -- -x` no longer fail in argument parsing.
- Fix: audit key creation is atomic under concurrent first use.

## 0.1.0
- First release: footgun database, shell-aware analyzer, snapshots, hash-chained audit log, badge.
