# Tool integration notes

Checked on 2026-11-22. Never install or upgrade tools automatically.

## Semgrep

The harness runs `/opt/homebrew/opt/semgrep/bin/semgrep`, never the first `semgrep` on `PATH`, inside macOS `sandbox-exec` with no network, no home-directory access, and writes limited to a temporary directory. It scans raw content under generated file names with a SHA-256-pinned ruleset, an empty ignore file, and `--disable-nosem`, so a target cannot configure or silence it. Elsewhere the check is skipped and the portable source rules still run. `sandbox-exec` is deprecated by Apple; rerun the sandbox test after macOS or Semgrep upgrades.

Tested with Semgrep 1.185.0. [CLI reference](https://docs.semgrep.dev/cli-reference)

## Secrets

The built-in engine combines provider formats, credential assignments, connection strings, private keys, base64-wrapped and concatenated keys, and entropy. It searches text (including lockfiles and `.git` metadata), binary strings, zip and gzip members, and git objects, including deltas. It never runs git and never verifies a secret online.

Limits: 16 MB per file, 200 MB per target, 256 MB per pack, and 120 seconds of history. Other compression formats, SHA-256 repositories, alternates, and linked worktrees are gaps. History reports high and medium confidence only.

When updating the pinned Semgrep ruleset, review the diff, then update `DIGEST` in `scripts/secure_review/rules.py`.

## Socket

The harness uses `POST /v0/orgs/{org}/purl` with `poll=true` and `purlErrors=true`, not the CLI, so no manifests are uploaded and no project configuration is loaded. The token needs only `packages:list`. Each request costs 100 quota units. Missing, pending, and errored packages make coverage partial.

[API reference](https://docs.socket.dev/reference/batchpackagefetchbyorg)

## OSV

`POST /v1/querybatch` receives ecosystem, name, and version. It returns identifiers without severity, so findings are `unrated`. [API reference](https://google.github.io/osv.dev/post-v1-querybatch/)

## Models

All requests omit tools and require a JSON schema.

- Anthropic: defaults to `claude-opus-5-5`, with server-side refusal fallbacks to another Claude model.
- OpenAI: requires `--model-id` and sends `store: false`.
- Local: Ollama on `127.0.0.1:11434`. Cloud model names are refused. `/api/show` must prove the model is local before code is sent. Something else listening on that port is trusted.

Provider retention policies still apply.

## Agent discovery paths

Links are created only inside this harness: `.claude/skills`, `.codex/skills`, `.cursor/skills`, `.github/skills`, `.opencode/skills`, and `.junie/skills`, following [Codely's harness](https://github.com/CodelyTV/agent-harness). Claude Code can also load the repository as a plugin. Agents are launchers; none is the reviewer.
