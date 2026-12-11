---
name: security-semgrep
description: "Trigger: Semgrep security scan or SAST review. Run bundled rules offline inside the harness sandbox."
license: UNLICENSED
metadata:
  author: "@mpast"
  version: "0.3"
---

## Activation Contract

Load for static scanning of a repository.

## Hard Rules

Read [the safety contract](../security-audit/references/contract.md). Run Semgrep only through `scripts/secure-review scan`. Never invoke it directly on a target, use the target's rules, download rules, or weaken the sandbox.

Locate the CLI at `../../../scripts/secure-review`, relative to this skill's resolved directory, and never run it from inside the target.

## Decision Gates

- Sandbox or Semgrep unavailable: the check is skipped. Do not fall back to an unsandboxed run or install anything.
- Failed or partial: report it. It is not a clean result.

## Execution Steps

1. Run `scripts/secure-review scan <absolute-path>` from this harness.
2. Relay statuses and counts. Do not open the report or the flagged code.

## Output Contract

Return the status and state that only the small bundled ruleset ran.

## References

- [Safety and evidence contract](../security-audit/references/contract.md)
- [Tool notes](../security-audit/references/tools.md)
