"""Shared vocabulary: severity rubric, categories and OWASP ASVS 5.0.0 chapters."""

SEVERITY = {
    "critical": "unauthenticated code execution, full data compromise, or malware",
    "high": "serious compromise with few prerequisites",
    "medium": "limited impact or significant prerequisites",
    "low": "minor impact",
    "unrated": "the source supplied no severity",
    "informational": "hardening or context",
}
MODEL_SEVERITIES = tuple(name for name in SEVERITY if name != "unrated")
CONFIDENCE = ("high", "medium", "low")

ASVS = {
    "V1": "Encoding and Sanitization",
    "V2": "Validation and Business Logic",
    "V3": "Web Frontend Security",
    "V4": "API and Web Service",
    "V5": "File Handling",
    "V6": "Authentication",
    "V7": "Session Management",
    "V8": "Authorization",
    "V9": "Self-contained Tokens",
    "V10": "OAuth and OIDC",
    "V11": "Cryptography",
    "V12": "Secure Communication",
    "V13": "Configuration",
    "V14": "Data Protection",
    "V15": "Secure Coding and Architecture",
    "V16": "Security Logging and Error Handling",
    "V17": "WebRTC",
}

# category: (default ASVS chapter, fixed remediation). Remediation is never taken from a model.
CATEGORIES = {
    "injection": ("V1", "Separate data from code: parameterised APIs and strict input validation."),
    "authentication": ("V6", "Enforce authentication on the server with a maintained mechanism."),
    "authorization": ("V8", "Check the caller's permission on the specific object, on the server."),
    "cryptography": ("V11", "Use current vetted primitives, random nonces, managed keys and verified TLS."),
    "secrets": ("V13", "Rotate the secret first, then remove it. Deleting it does not remove it from history."),
    "ssrf": ("V1", "Allowlist destinations and block private address ranges and redirects."),
    "path-traversal": ("V5", "Resolve the path and require it to stay inside a fixed base directory."),
    "deserialization": ("V1", "Use a data-only format and validate it against a schema."),
    "xss": ("V3", "Use context-aware output encoding and avoid raw HTML sinks."),
    "configuration": ("V13", "Use secure defaults and least privilege."),
    "data-exposure": ("V14", "Minimise and protect sensitive data, and keep it out of logs."),
    "supply-chain": ("V15", "Pin and verify third-party code, and remove install-time execution."),
    "business-logic": ("V2", "Enforce the invariant on the server, atomically."),
    "malicious-code": ("V15", "Do not run, install or open this code in a tool until a person has examined it."),
    "other": ("V15", "Have a person review this code path."),
}


def finding(source, rule, path, line, category, severity, confidence, detail, asvs=None, related=None):
    chapter, remediation = CATEGORIES[category]
    return {
        "source": source, "rule": rule, "path": path, "line": line, "category": category, "severity": severity,
        "confidence": confidence, "detail": detail, "asvs": asvs or chapter, "remediation": remediation,
        "related": related or [], "verification": {"status": "not-verified"},
    }
