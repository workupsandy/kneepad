# Control plane

Kneepad decides whether an agent's action goes ahead. The decision is made by ordinary code outside the model, so nothing written in a prompt, a web page or a tool result can argue with it. This page covers the parts a team uses to run it across people, machines and agents. All of it works offline, needs no account and adds no dependencies.

- [Team policy](#team-policy)
- [Approvals](#approvals)
- [Break-glass](#break-glass)
- [Production and credentials](#production-and-credentials)
- [MCP tools and the gateway](#mcp-tools-and-the-gateway)
- [Audit log](#audit-log)
- [Undoing an action](#undoing-an-action)
- [Policy packs](#policy-packs)
- [Evidence packs](#evidence-packs)
- [Limits](#limits)

## Team policy

A policy is a TOML file that an administrator signs with an Ed25519 key. Machines that trust the public key enforce it.

On the administrator's machine:

~~~bash
kneepad policy keygen team.key              # writes team.key (keep it private) and team.key.pub
kneepad policy template -o policy.toml      # edit: org, version, rules
kneepad policy sign policy.toml --key team.key -o policy.json
~~~

On each machine:

~~~bash
sudo kneepad policy enroll --system --org example --key team.key.pub --url https://example.com/kneepad/policy.json
sudo kneepad policy pull --system           # run it from cron or your device management to stay current
kneepad policy status
~~~

Without `--system` the policy covers one user. That is useful for a trial, but anyone who can write to that home directory can remove it. **For machines you manage, use `--system`**: the policy then lives in `/etc/kneepad/policy`, `/Library/Application Support/Kneepad/policy` or `%ProgramData%\Kneepad\policy`, where the user's agent has no write access.

What a policy does:

| | |
|---|---|
| Precedence | Policy first. User config, project config and `KNEEPAD_MODE` may only tighten it, unless it says `allow_local_relaxation = true`. |
| `[policy.mandatory]` | The least each rule may answer (`ask` or `deny`). Holds even with `allow_local_relaxation`. |
| Changed or damaged bundle | Refused. The last valid version stays in force. With no valid version left, built-in rules apply and every local relaxation is ignored. |
| Older bundle | Refused. A machine never goes back to a version number it has passed. |
| Unknown setting | The whole bundle is refused, so a rule its author thinks is enforced is never skipped in silence. |
| Expired | Still enforced, with a warning. |
| Several signers | `--threshold 2` with two or more `--key` needs that many different keys. |
| New keys | Put `[trust]` with `keys` and `threshold` in a policy signed by the current keys. |

**Rollback** signs an earlier version's contents as a new, higher version, so every machine takes it and the history stays in order:

~~~bash
kneepad policy rollback --to 4 --key team.key --reason "v5 blocked the release job" -o policy.json
~~~

## Approvals

Claude Code can ask you itself. Other agents cannot, and neither can a CI job, so Kneepad stops the action and prints an id:

~~~
Kneepad [high] terraform destroy (tf-destroy)
  ...
A person can allow exactly this, once, from their own terminal: kneepad approve c200d19ad88f
~~~

`kneepad approve c200d19ad88f --reason "planned teardown"` shows the action, asks you to confirm, and lets the agent run it. It needs a real terminal that does not belong to an agent, and Kneepad denies the command when an agent tries to run it, directly or through `script`, `tmux`, `expect` and the like.

An approval is bound to all of these, and stops applying if any of them changes:

- the exact text of the command, or the MCP tool and all of its arguments
- the contents of the scripts and SQL files the command reads
- the directory, git remote, machine and user (in CI: the repository and commit)
- what Kneepad recognised as production
- the policy version and the rules that matched

It lasts 15 minutes and one use unless you say otherwise (`--minutes`, `--uses`, both capped). Rules marked `no_override`, such as deleting a home directory or force-pushing a protected branch, cannot be approved.

**Somebody else approves.** List approvers and their public keys in the policy and set `require_signed = true`:

~~~toml
[policy.approvals]
require_signed = true
max_minutes = 30
[policy.approvals.approvers]
alice = "kneepad-ed25519-public:..."
~~~

~~~bash
kneepad approvals show c200d19ad88f --json > request.json                       # on the machine that was stopped
kneepad approve --request request.json --key alice.key --name alice             # on Alice's machine; prints a token
kneepad approvals add kpa1....                                                  # or KNEEPAD_APPROVAL=kpa1.... in a CI job
~~~

**Unattended runs.** Set `KNEEPAD_HEADLESS=1` (CI is detected) and Claude Code prints an approval id too.

**Notifications.** `webhook` in `[approvals]` posts each new request to an https address, as JSON or in Slack's format (`webhook_format = "slack"`). It is one way: the message says what to approve and how, but nobody can approve from Slack, and there is no email. Point the webhook at your own service for either.

## Break-glass

~~~bash
kneepad break-glass --reason "database is down" --minutes 15
kneepad break-glass --end
~~~

For that time, inside that project and for that user, everything Kneepad would ask about goes ahead. Rules that cannot be overridden still apply, safety copies are still made, and each action is logged with your reason. A policy can turn it off with `break_glass = false`; `require_signed = true` turns it off as well.

## Production and credentials

Kneepad works out what a command would act on, the way the tool itself would: the kube context, AWS profile, gcloud project, Azure subscription, Terraform workspace, database URL or host, `RAILS_ENV` and similar, from flags, variables and the tools' own files. When that looks like production, a command that changes something asks (`env-production-change`). Reading production is not affected. Set `production = "deny"` to refuse, or `"off"`.

Reading a credential file that is not this project's (`~/.aws/credentials`, a private key, another project's `.env`, a CLI's token file) asks (`credential-read`). The project's own `.env` does not.

Secret values are removed before anything is logged, shown or sent: known token formats, passwords in URLs and flags, private keys, and the value of any variable whose name marks it as a secret.

## MCP tools and the gateway

Kneepad reads the SQL, shell commands, paths, HTTP methods and GraphQL inside MCP arguments, and judges tools it has never heard of by name: `volume_delete` asks, `list_volumes` does not. You can be stricter:

~~~toml
[mcp]
deny = ["mcp__*__delete_repository"]
ask = ["mcp__browser__*"]
allow = ["mcp__cache__clear_cache"]   # the tool, not every argument: SQL and commands inside it are still judged
unknown = "ask"                       # tools whose name does not say whether they read or change something
~~~

If your agent has a Kneepad hook that sees MCP calls, that is all you need. For any other client, put the gateway in front of the server:

~~~bash
kneepad mcp wrap .mcp.json            # rewrites each local server's command; keeps a backup; "unwrap" undoes it
kneepad mcp run --name db -- npx -y some-db-server
~~~

The server never receives a blocked call, and the agent gets the reason. If Kneepad fails, the call is not made. A message that two JSON parsers could read differently (repeated keys, `"Method"` for `"method"`, a second message inside the first) is refused. One blocked call blocks its whole batch.

## Audit log

Each entry records the agent, model (when the agent reports it), session, user, device, repository, directory, the command as given and as understood, rules, policy version, impact, outcome, and who approved it and why.

| Command | |
|---|---|
| `kneepad incident search --since 7d --action deny` | Find entries. Also `--rule`, `--session`, `--repo`, `--user`, `--agent`, `--text`. |
| `kneepad incident report --around 42 -o report.md` | What was tried, decided, approved and copied, in order. |
| `kneepad audit export -o log.jsonl --sign-key KEY` | Entries plus a manifest. `--format csv` for spreadsheets. |
| `kneepad audit verify-export log.jsonl --key KEY.pub` | Check an export on any machine. |
| `kneepad audit ship --url https://...` | Send new entries to a collector, NDJSON or `--format splunk`. The token comes from `KNEEPAD_SHIP_TOKEN`. Run it from cron. |
| `kneepad audit prune --older-than-days 90 --archive old.jsonl` | Remove old entries and keep the rest verifiable. Refuses to go below `retention_days`. |

Only actions Kneepad had an opinion on are logged. `[audit] log_all = true` logs every call.

## Undoing an action

~~~bash
kneepad rollback              # the last action that has a safety copy
kneepad rollback --list
kneepad rollback --seq 42
~~~

What is there now is moved aside, not overwritten. Safety copies cover local files and git state. Kneepad says so up front: each stopped action is described as reversible, costly to undo, or irreversible, and deleting a folder that holds both data and its backups asks (`backup-in-blast-radius`).

## Policy packs

Stricter rules for one platform, off until you turn them on in your config, `.kneepad.toml` or a policy:

~~~toml
packs = ["aws", "terraform", "postgres"]
~~~

`aws`, `azure`, `gcp`, `github`, `kubernetes`, `mysql`, `postgres`, `railway`, `supabase`, `terraform`, `vercel`. See `kneepad pack list` and `kneepad pack show aws`, or the [rule catalogue](FOOTGUNS.md#policy-packs).

## Evidence packs

~~~bash
kneepad evidence --framework soc2 --framework iso27001 --framework nist-ai-rmf --since 90d -o evidence/
~~~

Writes the log for the period, the facts drawn from it, and one page per framework that lists which facts are relevant to which control and what they do not show. **It is evidence for a reviewer, not a certification.** Kneepad is not certified under any framework and does not say that a control is met.

## Limits

- Kneepad stops what goes through it. An agent that runs in another place, or a person at a terminal, is not covered.
- Refusing an agent that tries to approve itself is a set of checks, not a proof. An agent with a route to a terminal that Kneepad does not see could still use it. Where that matters, set `require_signed = true` and keep approvers' keys off the machine.
- Agents' own file-reading tools are not hooked, so `credential-read` covers shell commands and MCP file tools only.
- The gateway covers servers started over stdio. HTTP servers are listed by `wrap` and left alone.
- With both a hook and the gateway on the same server, each checks the call and each needs its own approval. Use one.
- A user-level policy, local approvals and the audit key are only as safe as the user account. `--system` policies and signed approvals are the parts that hold against someone who controls it, and only while they are not an administrator.
- A signed CI approval is bound to the repository and commit. Until it expires it also works on another runner for the same commit, because a fresh runner has no memory of earlier use. Keep `--minutes` short.
- Safety copies are not backups. Databases and cloud resources are never copied.
- The Ed25519 code is written in Python and tested against the RFC 8032 vectors. Signing does not run in constant time: sign on a machine you trust, not on a shared one.

The [threat model](THREAT_MODEL.md) has the rest.
