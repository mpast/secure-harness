# Threat model template

Write this yourself, from what you know about how the code is deployed. Save it outside the target. Never copy the target's own threat model without checking every line: whoever wrote the code could declare their bugs out of scope.

Plain UTF-8, at most 4000 bytes, with no secrets. It is sent to the model provider you approve.

```markdown
# Threat model: <application>

## Deployment
How it runs, and what is exposed to whom.

## Attackers
Who we defend against, and what they start with.

## Trusted
Who and what is trusted, such as operators or local configuration files.

## Untrusted inputs
Requests, uploads, webhooks, queue messages.

## What matters
Data and actions that would cause real harm if compromised.

## Out of scope
Cases that are not security bugs here, each with the reason.
```

It informs only the reachability and impact checks. Findings are labelled differently, never removed, and keep their severity. Keep it narrow: a broad exclusion can get a real bug marked `disputed`.
