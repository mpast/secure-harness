---
name: security-source
description: "Trigger: source code security review or OWASP ASVS assessment. Run portable offline rules and hand off tool-less AI review."
license: UNLICENSED
metadata:
  author: "@mpast"
  version: "0.3"
---

## Activation Contract

Load for source and application-logic review.

## Hard Rules

Read [the safety contract](../security-audit/references/contract.md). Never read the target or model replies. Do not claim ASVS compliance: findings map to chapters only.

## Decision Gates

| Need | Action |
| --- | --- |
| Known dangerous patterns | `secure-review source <path>`, offline |
| Authorization, business logic, data flow | Person runs `secure-review review <path> --model ...` |
| Semgrep unavailable | Portable rules still run; report Semgrep as skipped |

## Execution Steps

1. Run the offline command through `../../../scripts/secure-review`, resolved from this skill's directory.
2. For anything patterns cannot decide, give the person the review command.
3. Use the [ASVS checklist](references/asvs.md) to explain what still needs human review.

## Output Contract

Return statuses, counts, the review command, and the chapters that need a person.

## References

- [Safety and evidence contract](../security-audit/references/contract.md)
- [ASVS checklist](references/asvs.md)
