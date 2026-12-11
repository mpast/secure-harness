---
name: security-dependencies
description: "Trigger: dependency vulnerability review or package audit. Use offline lockfile parsing and approved advisory lookups; never run package managers on the target."
license: UNLICENSED
metadata:
  author: "@mpast"
  version: "0.3"
---

## Activation Contract

Load for dependency review of a repository.

## Hard Rules

Read [the safety contract](../security-audit/references/contract.md). Never run a package manager, auditor, tool-manager shim (such as Corepack), or project wrapper in or on the target. Never install, restore, build, or generate lockfiles. Never read the target's manifests yourself.

Locate the CLI at `../../../scripts/secure-review`, relative to this skill's resolved directory, and never run it from inside the target.

## Decision Gates

| Need | Check |
| --- | --- |
| Known vulnerabilities | Person runs `review <path> --osv` |
| Behavioral and malware alerts | Load `../security-socket/SKILL.md` |
| Packages of unknown origin | Held back unless the person adds `--include-unknown-packages` after hearing that private names may be disclosed |
| Unsupported format | Report the gap |

## Execution Steps

1. Explain supported formats from the [ecosystem notes](references/ecosystems.md).
2. Give the person the command to run. Do not run it or approve it.

## Output Contract

Return the command and limitations. An advisory match does not establish exploitability.

## References

- [Safety and evidence contract](../security-audit/references/contract.md)
- [Ecosystem selection and safety](references/ecosystems.md)
