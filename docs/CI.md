# Using `kneepad coverage` as a CI check

A guard that never fires looks the same as a guard with nothing to catch. `kneepad coverage` compares what an agent did (its own
session transcript) with what the Kneepad hook recorded, so a team can fail a build when the hook was not watching.

This page is for teams. Read [What it can and cannot see](#what-it-can-and-cannot-see) before you rely on it.

## Where it can run

The check needs two things on the same machine: the agent's session files and Kneepad's ledger (`~/.kneepad/seen.jsonl`). So it works
wherever an agent runs:

| Where the agent runs | How to gate it |
|---|---|
| A CI job (a coding agent run by a workflow) | Install the hook in the job, run the agent, then run `kneepad coverage` as the last step. See [the example workflow](../examples/github-actions-coverage.yml). |
| A dev container or a shared remote workspace | Run it at the end of the session or from a scheduled job. |
| Developer laptops | CI cannot see a laptop. Use a local `pre-push` hook ([example](../examples/git-pre-push-coverage.sh)) or have each developer run it; share only the JSON report. |

## Quick start

~~~bash
pip install kneepad
kneepad init --claude-code            # or: kneepad init --target codex / --target cursor
# ... the agent runs ...
kneepad coverage --days 1 --fail-on blind,uncovered
~~~

Exit codes:

| Code | Meaning |
|---|---|
| 0 | Passed, or no `--fail-on` policy was given |
| 1 | A chosen check failed |
| 2 | Could not run: no transcripts found (unless `--allow-empty`), unknown check name, unreadable baseline |

## The checks

Choose with `--fail-on` (repeat it or separate with commas). `--fail-on-gap` is the same as `--fail-on blind,uncovered`.

| Check | Fails when |
|---|---|
| `blind` | The agent made a tool call the installed hook should have seen and the ledger has no record of it |
| `uncovered` | The agent used a tool that can run commands or change files and is outside the installed hook (for example the PowerShell tool with a Kneepad 0.3.5 matcher) |
| `flagged` | An unseen call is one Kneepad would have stopped or asked about. Stricter; includes calls from before tracking began |
| `unsupported` | The agent made edits it offers no hook for (Cursor file edits, Codex `apply_patch`). Opt-in: nothing you configure can fix these |
| `no-hook` | An agent made calls and no Kneepad hook is installed for it |
| `no-calls` | No tool calls were found at all (catches a gate pointed at the wrong folder) |

`--fail-on any` means `blind,uncovered,flagged,no-hook`.

## Adopting it on an existing setup: baselines

Turning a gate on usually reveals gaps that already exist. Accept them once, then fail only on new ones:

~~~bash
kneepad coverage --days 30 --write-baseline .kneepad-coverage-baseline.json   # accepts blind + uncovered gaps; exits 0
git add .kneepad-coverage-baseline.json
kneepad coverage --fail-on-gap --baseline .kneepad-coverage-baseline.json     # in CI
~~~

The baseline stores counts per `check:agent:tool`. Fixing a gap and then regressing it fails the build again once the count goes
above what was accepted. Review the baseline file in pull requests like any other policy file.

Other knobs: `--allow-tool NAME` ignores one tool everywhere; `--ignore-approximate` leaves out blind spots that were found by
counting (see below); `--allow-empty` makes "no sessions at all" a pass; `--agent claude|codex|cursor` limits the check.

## Output

| Option | Result |
|---|---|
| `--format text` (default) | Human report, with a `CI policy: PASS/FAIL` line when `--fail-on` is used |
| `--format json` (or `--json`) | Machine-readable report, schema below |
| `--format markdown` | A summary for comments or job pages. Command text is sanitised so it cannot break the layout |
| `--format github` | GitHub Actions `::error` and `::warning` annotations, the text report, and the Markdown summary appended to `$GITHUB_STEP_SUMMARY` |
| `--summary-file PATH` | Also append the Markdown summary to a file |

JSON report, version 2:

~~~text
version            2
source             what was read
agents.<name>      tool_calls, seen, blind, unhooked, unsupported, before_tracking, not_run, inert,
                   hook_installed, matching, matched_by_counting
summary            tool_calls, seen_by_kneepad, blind_spots, not_covered_by_hook, unsupported_by_agent,
                   before_tracking_began, not_run, read_only_tools, unguarded_that_kneepad_would_stop
blind_spots[]      time, agent, session, tool, status, what, kneepad_would, rules, sidechain, approximate
flagged[]          same fields: unseen calls Kneepad would have stopped or asked about
uncovered_tools, uncovered_tools_that_can_act
gaps[]             check, agent, tool, rule, approximate, count, key   (what --fail-on and baselines count)
policy             fail_on, baseline, ignore_approximate, passed, violations[]
~~~

Commands in the report are redacted with the same rules as the audit log, but treat the report as sensitive anyway: it contains
the first 160 characters of commands the agent ran.

## What it can and cannot see

| Agent | Transcript read | Matching | Notes |
|---|---|---|---|
| Claude Code | `~/.claude/projects/**/*.jsonl` (`$CLAUDE_CONFIG_DIR`) | **Exact**, by tool call id | |
| Codex CLI | `~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl` (`$CODEX_HOME`) | By call id where the hook's id equals the transcript's, otherwise **by counting** per session and kind of call | `apply_patch` edits are not analysed by Kneepad's Codex hook and are reported as unsupported |
| Cursor | `~/.cursor/projects/*/agent-transcripts/**/*.jsonl` | **By counting** per conversation and kind of call; the transcript has no ids and no timestamps, so the file's modification time stands in | Cursor offers hooks for shell and MCP only; file edits are unsupported |

Counting means: for each conversation, the number of shell calls in the transcript is compared with the number the hook recorded. A
shortfall is reported as blind spots, but which individual call was missed is a guess, and a cancelled call can look like a miss. Use
`--ignore-approximate` if you want the gate to fail only on exact evidence, and treat Codex and Cursor results as a signal to look,
not a verdict.

The Codex and Cursor file layouts were taken from public descriptions and third-party parsers, not from the vendors' specifications,
and are tested on fixtures built from them. Both vendors have changed these files before. If a parser stops finding calls, `no-calls`
is the check that tells you.

Other limits:

- The ledger is not signed. Anything that can write your home directory can edit it, and the audit log. This finds accidents and
  misconfiguration; it is not evidence against an attacker who controls the account.
- The check cannot see an agent that bypasses its own transcript, or a tool the agent does not write to it.
- Old commands are re-checked against the disk as it is now, so a path that has since been deleted looks harmless.
- Claude Code sub-agent calls are in the main transcript for the sessions inspected; if yours write elsewhere, pass `--transcripts`.
