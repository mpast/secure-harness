---
name: security-secrets
description: "Trigger: find secrets, leaked credentials, API keys, or tokens. Search files, binaries, archives, and git history offline without exposing values."
license: UNLICENSED
metadata:
  author: "@mpast"
  version: "0.3"
---

## Activation Contract

Load when asked to find secrets or check whether credentials leaked.

## Hard Rules

Read [the safety contract](../security-audit/references/contract.md). Never search the target with your own tools, run git on it, open a flagged file or the report, ask for a secret's value, or test whether a secret is live.

## Decision Gates

| Result | Action |
| --- | --- |
| High or medium | Person opens the report, rotates the secret, then removes it |
| Only in git history | Still leaked: rotate first; rewriting history is secondary |
| Low | Probably a placeholder or opaque string; person decides |
| Partial coverage | Say so; never call it clean |

## Execution Steps

1. From outside the target, run `../../../scripts/secure-review secrets <absolute-path>`, resolved from this skill's directory.
2. Relay counts and statuses only.

## Output Contract

Return counts, coverage, and the rotate-first advice. Never a value, prefix, or file content.

## References

- [Safety and evidence contract](../security-audit/references/contract.md)
- [Detection notes](../security-audit/references/tools.md#secrets)
