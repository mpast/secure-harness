---
name: security-config
description: "Trigger: configuration, CI/CD, Docker, Kubernetes, IaC, install-hook, or agent-config security review. Check offline for misconfiguration and auto-run code."
license: UNLICENSED
metadata:
  author: "@mpast"
  version: "0.3"
---

## Activation Contract

Load for configuration and supply-chain review, or before anyone opens a third-party repository in an editor or agent.

## Hard Rules

Read [the safety contract](../security-audit/references/contract.md). Never open the target or its configuration, or run Docker, Terraform, CI, editors, or package managers on it.

## Decision Gates

| Result | Action |
| --- | --- |
| Malicious-code or install-hook finding | Person must not open, install, or build before examining it |
| Other findings | Person reviews the report |
| Partial coverage | Report the gap |

## Execution Steps

1. Run `../../../scripts/secure-review config <absolute-path>`, resolved from this skill's directory.
2. Relay statuses and counts only.

## Output Contract

Return counts, coverage, and whether it is unsafe to open the repository in a tool.

## References

- [Safety and evidence contract](../security-audit/references/contract.md)
