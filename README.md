# Security validation harness

Review third-party code for secrets, vulnerabilities and malicious behaviour without running it, and without giving it to an agent that can act. Works from Claude Code, Codex, Cursor, GitHub Copilot, OpenCode, Junie, Pi, and oh-my-pi. Results are advisory.

Maintained by [@mpast](https://github.com/mpast).

## How it stays safe

```text
your agent ──(gives you a command; never sees the code)──> you, in your terminal

untrusted code ──> inert snapshot ──┬─ raw text ──> offline checks: no network, nothing executed
                                    │
                                    └─ redacted ──┬─[you approve]──> model with no tools
                     package names and versions ──┼─[you approve]──> OSV
                                                  └─[you approve]──> Socket
                                                                       │
                                                             escaped report, for you
```

Prompt injection cannot be prevented by asking a model to ignore it. This harness removes what an injection could use: the model that reads hostile code has no tools, files, shell, keys, or network, and the agent that has those things never reads hostile code.

## Get started

### 1. Link the skills

```sh
sh scripts/link-agent.sh all
```

Links stay inside this checkout. Pi and oh-my-pi read `.agents/skills/` directly, so they need no link.

To use the skills from other directories, link them into your user folders instead:

```sh
sh scripts/link-agent.sh --global all    # or: claude, codex, opencode, pi, omp
```

| Agent | Folder |
| --- | --- |
| Claude Code | `~/.claude/skills/` |
| Codex | `~/.codex/skills/` |
| OpenCode | `~/.config/opencode/skills/` |
| Pi | `~/.agents/skills/` |
| oh-my-pi | `~/.omp/agent/skills/` |

Each skill is a link back to this checkout, so keep it in place; if you move it, delete the old links and run the command again. Existing skills with the same name are never replaced.

Open **this directory** in your agent, never the repository you are reviewing: agents load instructions, hooks, and settings from the directory they open.

Claude Code can also load the harness as a plugin from any trusted directory:

```sh
claude --plugin-dir /absolute/path/to/this/harness
```

### 2. Get the code without opening it

Download or clone it to a separate directory. Do not install, build, or open it in an editor or agent.

### 3. Check offline

```sh
scripts/secure-review scan "/absolute/path/to/code"     # everything below
scripts/secure-review secrets "/absolute/path/to/code"  # files, binaries, archives, git history
scripts/secure-review source "/absolute/path/to/code"   # dangerous code patterns, Semgrep
scripts/secure-review config "/absolute/path/to/code"   # CI, containers, IaC, install hooks, auto-run files
```

These make no network calls.

Use `--show-findings` to list unconfirmed findings by report ID, severity, category and rule. This output uses fixed labels and can be shared with any agent. In your own interactive terminal, use `--show-finding-details` to include escaped file paths and line numbers. Use the private report to read the evidence.

### 4. Review, approving each external call

Run this yourself, in your own terminal:

```sh
scripts/secure-review review "/absolute/path/to/code" --model anthropic --osv --socket your-org
```

For each service you see the destination, size, SHA-256, items, and a file with the exact body. Type the shown code to approve; anything else skips it and deletes that file. Keys are requested afterwards at a hidden prompt and are never saved.

| Option | What leaves your machine |
| --- | --- |
| `--model anthropic` | Redacted source, to Anthropic. A safety refusal may be retried on another Claude model |
| `--model openai --model-id ID` | Redacted source, to OpenAI |
| `--model local --model-id ID` | Nothing; Ollama must prove the model is local first |
| `--osv` | Public package names and versions |
| `--socket ORG` | Public package names and versions |
| `--include-unknown-packages` | Also packages of unknown origin, which may reveal private names |

Check that you may send the code to the provider, especially under a client contract or NDA. `--max-requests` limits model requests (default 20); anything over the limit is listed as a gap.

### 5. Read the report yourself

```sh
less ~/.secure-review/runs/<run-id>/report.txt
```

`findings.json` next to it follows [the schema](config/findings.schema.json). Do not paste either into an agent that has tools. Lines starting with `|` derive from hostile input.

### 6. Add a threat model (optional)

Tell the verify pass how the code is deployed and who is trusted, so findings are easier to rank:

```sh
scripts/secure-review review "/absolute/path/to/code" --model anthropic --threat-model "/absolute/path/to/threat-model.md"
```

Write it yourself using [the template](.agents/skills/security-verify/references/threat-model.md) and keep it outside the code under review. It changes labels only; no finding is removed.

### 7. Check a fix

Review the code before and after the change, then compare the two run IDs:

```sh
scripts/secure-review compare <old-run-id> <new-run-id>
```

It lists findings still reported, not reported again, and new, and flags checks that were incomplete. Not reported again does not mean fixed: follow the [verification checklist](.agents/skills/security-verify/SKILL.md) to reproduce the bug, prove the fix and check for regressions.

### 8. Re-review only what changed

```sh
scripts/secure-review review "/absolute/path/to/code" --model anthropic --since <run-id>
```

The model gets changed files, files it has not fully reviewed, and their direct neighbours. Other findings are carried over without being re-checked. A changed access guard triggers a full review. Offline checks always read everything.

This is cheaper but narrower: an effect more than one file away can be missed, so the `model` check is marked `partial`. Run a full review before relying on the result.

### 9. Combine repeated runs

A model can miss on one run what it finds on another. Review the same code more than once, then merge:

```sh
scripts/secure-review merge <run-id> <run-id>
```

The new report keeps every finding and shows how many runs reported it. Runs that disagree on a verdict are marked `uncertain`. Only runs of identical files can be merged.

When the automated check cannot decide, the report lists the finding under `NEEDS VALIDATION` with the missing fact, such as who calls the code, and where to start looking.

## Test your own running app

```sh
scripts/secure-review probe "http://127.0.0.1:3000/documents/1" --own-app
```

After approval it sends three GET requests (owner, another user, anonymous) to check access control. It reaches loopback only. Never run third-party code to probe it.

## What it cannot promise

- A model can be talked out of one specific finding. Two planted bugs detect blanket suppression only.
- Offline rules are patterns. They miss data-flow, authorization and business-logic bugs, which need the model or a person.
- Secret detection can miss unusual formats, and redaction inherits that limit. Redaction can also withhold a string from the model, though never from the offline checks.
- Static review does not find every vulnerability, and no findings does not mean safe.
- An agent with an unrestricted shell can bypass any local tool. That is why it must never see the code or the report.
- The Semgrep sandbox needs macOS on Apple silicon with Homebrew Semgrep. Elsewhere that check is skipped and the portable rules still run.

See the [safety contract](.agents/skills/security-audit/references/contract.md), [tool notes](.agents/skills/security-audit/references/tools.md), [ASVS checklist](.agents/skills/security-source/references/asvs.md), and [supported ecosystems](.agents/skills/security-dependencies/references/ecosystems.md).

See the [bundled Semgrep rule notices](config/semgrep-notices.md) for upstream sources and licenses.

## Check the harness

```sh
sh tests/link-agent.sh
python3 -I -B tests/test_secure_review.py
python3 -I -B evals/run.py
```

The evals are small synthetic regression fixtures, not a benchmark. To score a model, use `evals/run.py --write DIR`, review both generated directories, then `evals/run.py --score`.
