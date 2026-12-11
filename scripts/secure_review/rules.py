"""Trusted finding labels for the bundled Semgrep ruleset."""

# Each rule ID maps to its report severity, category and ASVS chapter.
RULES = {
    "dynamic-code": ("high", "injection", "V1"),
    "dynamic-code-js": ("high", "injection", "V1"),
    "shell-python": ("high", "injection", "V1"),
    "shell-js": ("high", "injection", "V1"),
    "shell-php": ("high", "injection", "V1"),
    "shell-ruby": ("high", "injection", "V1"),
    "shell-go": ("high", "injection", "V1"),
    "shell-java": ("medium", "injection", "V1"),
    "sql-python": ("high", "injection", "V1"),
    "sql-js": ("high", "injection", "V1"),
    "unsafe-deserialization": ("high", "deserialization", "V1"),
    "tls-disabled-python": ("medium", "cryptography", "V12"),
    "tls-disabled-js": ("medium", "cryptography", "V12"),
    "tls-disabled-go": ("medium", "cryptography", "V12"),
    "raw-html": ("medium", "xss", "V3"),
    "shell-js-import": ("high", "injection", "V1"),
    "jwt-unverified": ("high", "authentication", "V9"),
    "ssrf-python": ("high", "ssrf", "V1"),
    "path-from-input-js": ("high", "path-traversal", "V5"),
    "template-injection-python": ("high", "injection", "V1"),
    "go-hmac-nonconstant-compare": ("medium", "cryptography", "V11"),
    "kotlin-rsa-small-key": ("medium", "cryptography", "V11"),
    "kotlin-obsolete-tls": ("medium", "cryptography", "V12"),
}

# Update only after reviewing a ruleset change.
DIGEST = "5ababbd4f4710ae6a327427200de49ee858fb27340a22652ae3b344d8093f76e"
