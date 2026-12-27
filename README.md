# Kneepad

**The independent safety, approval and audit control plane for AI coding agents.** AI labs compete on what agents can do. Kneepad makes them safe to deploy, whichever one you use.

It checks each action before the agent runs it, stops the dangerous ones, asks a person when one should decide, keeps a copy of what can be copied, and records all of it in a tamper-evident log. The checks are ordinary code outside the model: a prompt, a web page or a tool result cannot talk its way past them.

- **One policy for every agent:** Claude Code, Codex, Cursor, Gemini, Copilot, Cline, your own, and any MCP client.
- **Local-first:** runs on your machine; no cloud service or telemetry required.
- **No runtime dependencies:** Python 3.11+ and the standard library.
- **Cross-platform:** Linux, macOS, and Windows.
- **Open source:** MIT licensed.

> AI agents can move fast. Kneepad is the safety check between an agent's intent and a command that could delete data, rewrite infrastructure, or damage a repository.

## Why Kneepad?

AI coding agents can execute shell commands, edit files, run database operations, and manage infrastructure. A mistaken command can have consequences that are difficult or impossible to reverse.

Kneepad adds a local decision point before supported agent actions execute. It is designed to catch accidents and common agent mistakes, not to replace operating-system permissions, isolation, backups, or a security review.

## For teams

New in 0.3.12. Everything works offline, with no account and no server. Details and limits are in [docs/CONTROL_PLANE.md](docs/CONTROL_PLANE.md).

| | |
|---|---|
| **Signed team policy** | One policy, signed with your key, enforced on every enrolled machine. Local settings can only tighten it. Changed, replayed and unsigned policies are refused. Roll back with one command. |
| **Approvals** | A person allows one exact action, for a few minutes, in one environment. Change a character, a script it runs or the target, and it needs a new approval. Works for CI with signed approvals. Break-glass is there for emergencies, on the record. |
| **Production and credential awareness** | Kneepad works out which cluster, account or database a command would hit, asks before production changes, and asks before an agent reads credentials that are not the project's. Secret values are never logged. |
| **MCP gateway** | `kneepad mcp wrap` puts every local MCP server behind the same rules, for any client. |
| **Audit and incidents** | Who, which agent, what, where, which rule, who approved it and why. Search, reconstruct, export with a signature, or send to your SIEM. |
| **Rollback** | `kneepad rollback` undoes the last action that has a safety copy. Each stopped action says whether it could be undone. |
| **Policy packs** | Stricter rules for AWS, Azure, Google Cloud, Kubernetes, Terraform, Postgres, MySQL, GitHub, Supabase, Vercel and Railway. |
| **Evidence packs** | What the log shows, mapped to SOC 2, ISO 27001 and NIST AI RMF controls, for your reviewer. Not a certification. |

### Can it stop what has already gone wrong?

`kneepad bench` runs public agent incidents, known ways around a guard, and everyday commands. Nothing is executed, and it can score other hooks too.

| | 0.3.11 | 0.3.12 |
|---|---|---|
| Public incidents stopped (10 cases from 6 incidents) | 7 | 10 |
| Bypass attempts stopped (53) | 26 | 48 |
| Everyday commands left alone (30) | 30 | 30 |

The five misses are [listed](docs/BENCHMARK.md). We wrote these cases, so read the score as coverage, not as a ranking. **[Break it](https://github.com/workupsandy/kneepad/issues/new?template=bypass.yml)** and your case goes in.

## What it does

### Detects destructive commands

The rule database contains 265 rules (224 pattern rules plus 41 findings emitted by engine code), and the optional policy packs add 45. They cover patterns across approximately 570 named tools, including common filesystem, Git, cloud, database, container, Kubernetes, package, Windows, and macOS commands.

Examples include:

- **Filesystem:** recursive deletion against dangerous or unresolved paths
- **Git:** force-pushing to protected branches and destructive resets
- **Infrastructure:** Terraform destroy and Kubernetes namespace deletion
- **Cloud storage:** forced bucket removal
- **Databases:** destructive SQL and reset operations
- **Shell pipelines:** commands such as curl piped to a shell
- **Sensitive files:** writes to locations such as ~/.ssh

Rules are pattern families, not a count of individual commands. Every rule includes examples exercised by the test suite. The project also maintains a benign-command corpus to help catch false positives.

### Understands shell structure

Kneepad analyzes more than a raw string. It handles shell constructs and command wrappers including quotes, command substitution, backticks, heredocs, pipelines, bash -c, eval, ssh, docker exec, kubectl exec, sudo, env, nice, and common package runners.

For example, a harmless echo containing the text rm -rf / should not be treated like an actual recursive deletion. Variable-dependent destructive paths are treated cautiously.

### Uses three decision outcomes

| Outcome | Meaning |
|---|---|
| **Allow** | Safe commands pass through silently; your normal agent permission flow remains in place. |
| **Ask** | A risky action needs human attention. |
| **Deny** | A catastrophic or non-overridable action is blocked. |

If Kneepad encounters an internal error or cannot safely analyze an input, it fails closed to **Ask** rather than silently allowing the action.

Some agent hook protocols do not support an interactive Ask response. For those integrations, Kneepad returns Deny because an unsupported response may be ignored by the host application. The message carries an id, and `kneepad approve ID` in your own terminal lets that exact action through once. See the [integration support matrix](docs/INTEGRATIONS.md).

### Takes safety snapshots

Before selected risky-but-allowed operations, Kneepad creates a bounded local snapshot. Supported examples include deleting untracked files, git reset --hard, git clean, and git branch -D.

Undo the last action that has one, or restore any snapshot:

~~~bash
kneepad rollback
kneepad snapshots list
kneepad snapshots restore <id>
~~~

Snapshots have size and file-count limits. If a snapshot cannot be created, Kneepad escalates the decision instead of proceeding as though the backup succeeded.

### Keeps a tamper-evident audit log

Findings and decisions made by the agent hooks, `kneepad shell` and `kneepad run` are written to a local JSONL log. Entries are hash-chained and signed with a local key. Use kneepad verify to detect edits, insertions, and reordering.

For stronger detection of log-tail truncation, use kneepad anchor and store the resulting SEQ:HASH somewhere outside the machine. The audit log is intended to make accidental or casual tampering evident; it is not protection against an attacker who controls the user account or can access the local key.

### Generates a protection badge

kneepad badge generates a **Protected by Kneepad** SVG badge. It refuses to generate the badge if the hook is not installed or the audit log does not verify.

## Supported agents and integrations

Kneepad makes decisions based on the action presented to its hook, not on which LLM proposed it. It currently includes adapters for:

| Agent / integration | Install command | Verification status |
|---|---|---|
| Claude Code | kneepad init --claude-code | Contract-tested |
| OpenAI Codex CLI | kneepad init --target codex | Contract-tested |
| Cursor | kneepad init --target cursor | Contract-tested |
| Gemini CLI | kneepad init --target gemini | Contract-tested |
| GitHub Copilot CLI | kneepad init --target copilot | Contract-tested |
| Cline | kneepad init --target cline | Contract-tested |
| Other tools with a command hook | Generic JSON hook | Contract-tested |
| Shell-based agents | kneepad-shell wrapper | Tested with a stub shell |
| Your own Python agent | kneepad.api | Unit-tested |
| Any MCP client, for local (stdio) servers | kneepad mcp wrap CONFIG.json | Tested with a stub server |

**Important:** Contract-tested means the adapter and hook payloads are tested against the vendors' documented contracts, and the installed hook command is exercised in CI. It does **not** mean the integration has been validated inside the actual vendor application. No listed integration has yet reached that second verification level. Some hosts also have limitations around interactive Ask decisions.

See [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) for the detailed matrix, host-specific caveats, and verification instructions. If you test Kneepad in a real agent application, please share the result in an issue.

## Platform support

| Capability | Linux | macOS | Windows |
|---|---|---|---|
| Command analysis | Supported | Supported; includes macOS-specific commands and paths | Supported; includes cmd.exe and PowerShell syntax |
| Agent hook installers | Supported | Supported | Supported, except Cline |
| CI validation | Full suite and end-to-end QA | Full suite and end-to-end QA | Full suite and end-to-end QA |

The Windows and macOS analyzers include platform-specific logic, but not every path has been exercised by a person using a real agent on that operating system. Tests that need POSIX features are skipped on Windows. Treat cross-platform support as tested software with known limitations, not as a guarantee that every host-agent combination behaves identically.

## Install

Requires **Python 3.11 or later**. CI runs on 3.11, 3.12, 3.13, 3.14 and 3.15.

~~~bash
python -m pip install kneepad
~~~

On Windows:

~~~powershell
py -m pip install kneepad
~~~

Initialize the hook for Claude Code:

~~~bash
kneepad init --claude-code
~~~

Or choose multiple supported targets:

~~~bash
kneepad init --target cursor --target gemini --target codex
~~~

To install all supported targets:

~~~bash
kneepad init --target all
~~~

Then run the diagnostic:

~~~bash
kneepad doctor
~~~

The installer backs up the settings file it changes, preserves existing settings, and is safe to run again. kneepad uninstall removes only Kneepad's own configuration entry.

For a project-scoped Claude Code hook:

~~~bash
kneepad init --claude-code --scope project
~~~

### Shows what your hook never saw

Every guard tells you what it blocked. `kneepad coverage` tells you what it never looked at. The hook writes one short line per tool call it receives (tool name, session and call id; never a command or a path) to `~/.kneepad/seen.jsonl`. The command reconciles that ledger with the agent's own session transcripts (Claude Code, Codex CLI and Cursor) and reports:

- **blind spots**: tool calls the agent made that your hook should have seen and did not (hook not loaded, crashed, or bypassed);
- **uncovered tools**: tools outside the installed matcher, such as Claude Code's separate PowerShell tool in an install made before 0.3.6;
- **what Kneepad would have said** about each unseen call, judged against the disk as it is now.

~~~bash
kneepad coverage                 # last 7 days, every agent it finds
kneepad coverage --agent codex --days 30 --format json
kneepad coverage --fail-on-gap   # exit 1 on a blind spot or uncovered tool (for scripts and CI)
~~~

It also works before you install anything: with no ledger it shows what Kneepad would have flagged in your recent sessions. Claude Code is matched exactly by call id. Codex and Cursor are matched by call id where possible and otherwise by counting, which is approximate (Cursor transcripts carry no ids or times), and their file layouts come from public descriptions rather than vendor specifications. Cursor file edits and Codex `apply_patch` cannot be guarded and are reported as unsupported, not as gaps. The ledger is not signed (the audit log is the evidence, the ledger finds gaps); a call cancelled before it ran can look like a blind spot. Turn the ledger off with `coverage_ledger = false` in `~/.kneepad/config.toml` or `KNEEPAD_COVERAGE=0`. `kneepad doctor` also warns when the hook has never fired or the matcher is out of date.

**As a CI check for teams:** `kneepad coverage --fail-on blind,uncovered` exits 1 when the hook missed a call or does not cover a tool, with `--baseline` to accept today's gaps and fail only on new ones, GitHub annotations and step summary (`--format github`), and a JSON report. It works wherever the agent runs (CI jobs, dev containers, or a local pre-push hook), not from CI against laptops. See [docs/CI.md](docs/CI.md) and the [example workflow](examples/github-actions-coverage.yml).

## Try it

You can inspect decisions without installing an agent hook:

~~~bash
kneepad check 'rm -rf /'              # Deny (exit code 20)
kneepad check 'terraform destroy'     # Ask (exit code 10)
kneepad check 'ls -la'                # Allow (exit code 0)
~~~

Run a command through Kneepad:

~~~bash
kneepad run -- git push --force origin main
~~~

## Everyday commands

| Command | Purpose |
|---|---|
| `kneepad doctor` | Check installation and local setup |
| `kneepad check <command>` | Analyze a command without running it |
| `kneepad run -- <command>` | Check and then run a command according to the decision |
| `kneepad coverage` | Find tool calls the hook never saw; `--fail-on` makes it a CI check |
| `kneepad approve ID` | Allow one exact action that was stopped |
| `kneepad policy status` | Show the team policy in force |
| `kneepad rollback` | Undo the last action that has a safety copy |
| `kneepad incident search/report` | Find entries, reconstruct what happened |
| `kneepad pack list` | Show the policy packs |
| `kneepad bench` | Run the incident benchmark |
| `kneepad log` | Show recent decisions |
| `kneepad verify` | Verify the audit log |
| `kneepad anchor` | Print a SEQ:HASH checkpoint |
| `kneepad snapshots list/show/restore/prune` | Manage safety snapshots |
| `kneepad rules list/show/validate` | Browse and validate rules |
| `kneepad badge` | Generate the SVG badge |
| `kneepad uninstall` | Remove Kneepad's installed hook entry |

## Configuration and trust boundaries

User configuration lives at ~/.kneepad/config.toml. It is trusted and can relax selected rules through settings such as disable_rules, allow_patterns, allow_write_paths, and mode = "monitor".

When a signed team policy is installed it comes first, and user configuration can only tighten it.

A project-level .kneepad.toml is treated as untrusted because a cloned repository can contain one. It can only tighten policy, for example by adding protected paths, production markers, protected branches, or escalation rules. Rules marked no_override cannot be disabled through configuration.

Environment variables:

| Variable | Effect |
|---|---|
| `KNEEPAD_HOME` | State directory (config, audit log, key, snapshots, coverage ledger). Default `~/.kneepad` |
| `KNEEPAD_MODE` | `enforce` or `monitor`, overriding the config file for one run |
| `KNEEPAD_REAL_SHELL` | The shell that `kneepad shell` hands approved commands to |
| `KNEEPAD_COVERAGE` | `0` stops the hook writing the coverage ledger |
| `KNEEPAD_APPROVAL` | Signed approvals, separated by spaces, for a CI job |
| `KNEEPAD_HEADLESS` | `1` when no person can answer a prompt (CI is detected) |
| `KNEEPAD_SHIP_TOKEN` | Credential for `kneepad audit ship` |

Example `~/.kneepad/config.toml`:

~~~toml
mode = "enforce"
coverage_ledger = true
protected_branches = ["main", "release"]
packs = ["aws"]            # stricter rules for one platform
production = "ask"         # changes to production: off, ask or deny

[mcp]
unknown = "ask"            # MCP tools whose name does not say what they do
~~~

A production marker such as prod, production, or prd in a destructive infrastructure or database command escalates an Ask decision to Deny.

## How it compares

A survey of public tools in December 2026 (command blockers such as destructive_command_guard and claude-code-safety-net, activity loggers such as Gryph, undo tools such as doover and Agent VCR) found three groups: blockers, loggers and undo systems. Kneepad combines the blocker, a signed hash-chained log and selective snapshots in one dependency-free package. `kneepad coverage` is the part none of the surveyed tools offered: a check of the guard's own record against the agent's transcript. That is a statement about the tools surveyed, not a claim about every tool. Several of them are larger, support more agents or have more rules, and some record every call with undo; check what you need.

## What Kneepad is not

Kneepad is **not a sandbox, container, permission system, endpoint security product, or substitute for backups**. It cannot guarantee that every destructive action will be detected. Deliberately obfuscated commands, actions outside hooked tools, compromised user accounts, and other cases are outside its protection boundary.

Read the [threat model and known limits](docs/THREAT_MODEL.md) before relying on Kneepad in a production workflow.

## Development and tests

Run the test suite from a checkout:

~~~bash
python3 -m unittest discover -s tests
~~~

The project currently documents **786 automated tests**, covering signed policies, approvals, the MCP gateway, the parser, SQL scanner, rule examples, benign and destructive command corpora, audit-log tampering, concurrent writers, hostile-repository handling, randomized input, and Windows/macOS path and syntax cases.

To exercise the installed hook command through your local shell:

~~~bash
python tools/smoke_hook.py
~~~

Contributions are welcome:

- [Contributing guide](docs/CONTRIBUTING.md)
- [Footgun rule catalogue](docs/FOOTGUNS.md)
- [Control plane guide](docs/CONTROL_PLANE.md)
- [Incident benchmark](docs/BENCHMARK.md)
- [Integration details](docs/INTEGRATIONS.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Changelog](CHANGELOG.md)
- [Security policy](SECURITY.md)

Kneepad is released under the [MIT License](LICENSE).
