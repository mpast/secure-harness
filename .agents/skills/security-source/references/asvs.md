# OWASP ASVS 5.0.0 checklist

Findings reference chapters of [OWASP ASVS 5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0/5.0/en). The questions are this harness's own prompts, not requirement text, and answering them is not ASVS verification.

| Chapter | Question for the reviewer | Offline rules |
| --- | --- | --- |
| V1 Encoding and Sanitization | Can input become code, a query, a command, or a destination? | Yes |
| V2 Validation and Business Logic | Can steps be skipped, repeated, raced, or given impossible values? | No |
| V3 Web Frontend Security | Can input become markup, or another site act as the user? | Some |
| V4 API and Web Service | Does every method and content type enforce the same controls? | No |
| V5 File Handling | Can input choose a path, type, or size of file? | Some |
| V6 Authentication | Can identity be bypassed, guessed, or recovered by someone else? | No |
| V7 Session Management | Are sessions renewed, bound, expired, and revoked? | No |
| V8 Authorization | Can one user or tenant reach another's objects or functions? | Runtime probe only |
| V9 Self-contained Tokens | Are signature, algorithm, audience, and expiry enforced? | Some |
| V10 OAuth and OIDC | Are redirect, state, PKCE, issuer, and audience checked? | No |
| V11 Cryptography | Are primitives, randomness, and key handling sound? | Some |
| V12 Secure Communication | Is TLS used and verified on every hop? | Some |
| V13 Configuration | Are defaults, secrets, CI, containers, and infrastructure safe? | Yes |
| V14 Data Protection | Is sensitive data minimised, protected, and kept out of caches? | Some |
| V15 Secure Coding and Architecture | Can dependencies, install hooks, or concurrency cause compromise? | Some |
| V16 Security Logging and Error Handling | Are events logged without secrets, and do errors fail closed? | No |
| V17 WebRTC | Are media and signalling servers protected? | No |
