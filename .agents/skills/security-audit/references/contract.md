# Safety and evidence contract

## Threat model

The target, its file names, metadata, and dependencies, every service response, every model reply, and every report are hostile. Prompt injection cannot be reliably detected or prevented, so safety must not depend on a model resisting it.

| Component | Sees hostile text | Can execute | Can use the network |
| --- | --- | --- | --- |
| Coding agent running these skills | No | Yes | Yes |
| Intake, rules, parsers, history reader | Yes, as data | No | No |
| Semgrep | Yes | Only itself, sandboxed | No |
| Review model | Yes | No, it has no tools | No |
| Approval gate | Escaped summaries | No | Only the exact approved payload |

Never join the first row with hostile text. A coding agent must not read the target or the report.

## External calls

- Each service needs a fresh approval in a terminal, bound to the SHA-256 of the exact bytes, for one use.
- Destinations are fixed in code. Redirects, proxies, target configuration, and automatic retries are not used.
- Keys are typed after approval and never saved.
- Model calls send redacted source. OSV and Socket receive package coordinates only.
- A local model is checked with `/api/show` before any code is sent; remote-backed aliases are refused.
- A declined payload is deleted.
- The runtime probe reaches loopback only, for an app the person declares as their own.

## Evidence and status

- Reports live in `~/.secure-review/runs/<run-id>/` with owner-only permissions, outside the target and the harness.
- Each check is `complete`, `partial`, `failed`, or `skipped`. Unreadable, excluded, oversized, and unparsed inputs are listed.
- Local checks read raw text; only the model receives redacted text, so redaction cannot hide code from scanners.
- Names, encodings, sizes, and folders never silently exclude content.
- A model reply that misses either planted bug, changes shape, or calls a tool fails that request. A request containing manipulation text is at best partial.
- `findings.json` follows `config/findings.schema.json`.
- `--show-findings` includes harness-generated report IDs and labels from fixed lists. An agent may relay those rows regardless of its environment markers. Paths, line numbers and evidence stay out of this output.
- `--show-finding-details` adds escaped locations and requires interactive stdout with no known agent marker. The person uses this option from their own terminal.
- A threat model is written by the person and must be outside the target. It reaches only the reachability and impact checks, is part of the approved payload, and can change labels but never remove a finding or lower its severity.
- `compare` prints only IDs, counts, and labels from fixed lists. A finding that is not reported again is not proof of a fix.
- An undecided check names the missing fact from a fixed list. A model supplies no wording for it.
- `--since` trusts only files that a valid, unmanipulated reply saw whole. Carried findings are not re-checked, and the model check is at best `partial`.
- `merge` combines runs of identical files, keeps every finding, and prints only fixed words and counts.
- Every automated finding is `unconfirmed`. Only a person confirms it.
- The result is advisory: findings do not change the exit status, and no findings does not mean safe.

## Severity

| Severity | Meaning |
| --- | --- |
| critical | Unauthenticated code execution, full data compromise, or malware |
| high | Serious compromise with few prerequisites |
| medium | Limited impact or significant prerequisites |
| low | Minor impact |
| informational | Hardening |
| unrated | The source supplied no severity |

## Limits

- Injection can still cause missed or false findings. The planted bugs catch blanket suppression, not targeted suppression.
- Secret detection and redaction use patterns and entropy. Inspect the payload before approving confidential code.
- Offline rules match patterns. They do not follow data flow or understand authorization.
- An agent with an unrestricted shell can bypass any local program. Terminal and environment checks prevent accidents; withholding hostile text from that agent is the security boundary.
- The operating system, Python, Semgrep, sandbox, and chosen providers are trusted.
