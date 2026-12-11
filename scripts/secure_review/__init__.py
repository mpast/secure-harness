"""Advisory security review of untrusted code, without executing or obeying it.

Invariants (enforced by tests/test_secure_review.py):
- target bytes are only ever data: never imported, executed, or used as configuration;
- only external.py can use the network, and only for a plan a human approved;
- only scanner.py can start a process, and only inside a deny-by-default sandbox;
- the model has no tools, and its reply is validated as untrusted data.
"""
