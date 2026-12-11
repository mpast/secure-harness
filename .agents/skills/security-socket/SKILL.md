---
name: security-socket
description: "Trigger: Socket dependency or supply-chain review. Hand off a person-approved, coordinates-only Socket lookup."
license: UNLICENSED
metadata:
  author: "@mpast"
  version: "0.3"
---

## Activation Contract

Load when Socket analysis is requested.

## Hard Rules

Read [the safety contract](../security-audit/references/contract.md). Never run the Socket CLI, upload manifests, call the Socket API yourself, read a token, or approve the call.

Locate the CLI at `../../../scripts/secure-review`, relative to this skill's resolved directory, and never run it from inside the target.

## Decision Gates

- Organization unknown: ask the person for its slug.
- Declined, pending, or failed lookup: report skipped, partial, or failed, never clean.

## Execution Steps

1. Give the person `scripts/secure-review review <absolute-path> --socket <org>` to run in their own terminal.
2. Explain that only listed package coordinates are sent, after approval, and that the token is typed at a hidden prompt and never saved.

## Output Contract

Return the command and its limitations.

## References

- [Safety and evidence contract](../security-audit/references/contract.md)
- [Tool notes](../security-audit/references/tools.md)
