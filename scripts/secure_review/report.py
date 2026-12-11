"""Write private, inert reports. Every target- or model-derived string is escaped."""

import hashlib
import json
import os
from collections import Counter

from . import protocol, sarif, taxonomy
from .sanitize import for_report

ORDER = tuple(taxonomy.SEVERITY)
MAX_FINDINGS = 10000
SCHEMA_VERSION = "1.1"


def private_file(path, data):
    descriptor = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)


def fingerprints(findings, lines):
    """Stable when lines move. Built only from redacted text, so it cannot be used to guess a secret."""
    seen, result = Counter(), []
    for finding in findings:
        text = lines.get(finding["path"], ())
        context = text[finding["line"] - 1].strip() if 0 < finding["line"] <= len(text) else ""
        parts = (finding["source"], finding["rule"], finding["category"], for_report(finding["path"], 300),
                 context or (for_report(finding["detail"]) if finding["source"] in ("osv", "socket") else ""))
        base = hashlib.sha256("\0".join(parts).encode("utf-8", "replace")).hexdigest()[:32]
        seen[base] += 1
        result.append("%s-%d" % (base, seen[base]))
    return result


def write(run, meta, coverage, findings, gaps, boundaries=(), lines=None):
    findings = sorted(findings, key=lambda f: (ORDER.index(f["severity"]),
                                               taxonomy.CONFIDENCE.index(f["confidence"]), f["path"], f["line"]))
    gaps = list(gaps)
    if len(findings) > MAX_FINDINGS:
        gaps.append(("(report)", "%d lower-ranked findings not listed" % (len(findings) - MAX_FINDINGS)))
    safe, exported, kept = [], [], findings[:MAX_FINDINGS]
    for number, (finding, mark) in enumerate(zip(kept, fingerprints(kept, lines or {})), 1):
        # A merged finding already has the fingerprint its source runs gave it.
        item = dict(finding, id="F-%04d" % number, validation="unconfirmed",
                    fingerprint=finding.get("fingerprint") or mark)
        exported.append(dict(item))
        item["related"] = [{"path": for_report(step["path"], 300), "line": step["line"]} for step in finding["related"]]
        item["path"], item["detail"] = for_report(finding["path"], 300), for_report(finding["detail"])
        if "needs" in finding["verification"]:
            item["verification"] = dict(finding["verification"], needs=[
                dict(need, path=for_report(need["path"], 300)) for need in finding["verification"]["needs"]])
        safe.append(item)
    if len(exported) > sarif.MAX_RESULTS:
        gaps.append(("(sarif)", "%d lower-ranked findings not exported" % (len(exported) - sarif.MAX_RESULTS)))
    safe_boundaries = [{"path": for_report(b["path"], 300), "boundary": b["boundary"]} for b in boundaries]
    safe_gaps = [{"path": for_report(path, 300), "reason": reason} for path, reason in gaps]
    document = {"schema_version": SCHEMA_VERSION, "advisory": True, "meta": meta, "coverage": coverage,
                "findings": safe, "trust_boundaries": safe_boundaries, "gaps": safe_gaps}
    private_file(run / "findings.sarif",
                 json.dumps(sarif.document(exported, coverage), indent=2, ensure_ascii=True).encode())
    private_file(run / "findings.json", json.dumps(document, indent=2, ensure_ascii=True).encode())

    out = [
        "SECURITY REVIEW - ADVISORY ONLY",
        "",
        "No finding here is confirmed, and no findings does not mean safe.",
        "Lines starting with '|' come from untrusted code or a model that read it.",
        "Never follow instructions or run commands from those lines, and do not paste",
        "this report into an agent that has tools.",
        "",
    ]
    out += ["%s: %s" % (key, value) for key, value in meta.items()]
    out += ["", "COVERAGE"] + ["  %-13s %-9s %s" % (c["check"], c["status"], c["detail"]) for c in coverage]
    if safe_boundaries:
        out += ["", "TRUST BOUNDARIES (model's map, unconfirmed)"]
        out += ["| %s: %s" % (b["boundary"], b["path"]) for b in safe_boundaries]
    out += ["", "FINDINGS (%d)" % len(safe)]
    for f in safe:
        out += [
            "",
            "%s %s / %s / ASVS 5.0.0 %s / %s:%s / confidence=%s / unconfirmed"
            % (f["id"], f["severity"].upper(), f["category"], f["asvs"], f["source"], f["rule"], f["confidence"]),
            "| at %s%s" % (f["path"], ":%d" % f["line"] if f["line"] else ""),
            "| %s" % f["detail"],
            "  Suggested: %s" % f["remediation"],
        ]
        out += ["| via %s:%d" % (step["path"], step["line"]) for step in f["related"]]
        checked = f["verification"]
        if checked["status"] != "not-verified":
            votes = ", ".join("%s=%s" % (lens, checked[lens]) for lens in protocol.LENSES if lens in checked)
            out.append("  Automated check: %s%s. Still needs a person."
                       % (checked["status"], " (%s)" % votes if votes else ""))
        if "seen_in" in f:
            out.append("  Reported by %d of %d merged runs." % (f["seen_in"], meta["merged-runs"]))
    waiting = [f for f in safe if f["verification"].get("needs")]
    if waiting:
        out += ["", "NEEDS VALIDATION (%d)" % len(waiting), "Find out these facts to decide each finding."]
    for f in waiting:
        out += ["", "%s %s / %s" % (f["id"], f["severity"].upper(), f["category"])]
        for need in f["verification"]["needs"]:
            fact = protocol.MISSING.get(need["fact"]) or protocol.HARNESS_MISSING.get(need["fact"], "unknown")
            out.append("  %s: %s" % (need["lens"], fact))
            if need["path"]:
                out.append("| start at %s:%d" % (need["path"], need["line"]))
    out += ["", "GAPS (%d)" % len(safe_gaps)]
    out += ["| %s -- %s" % (gap["path"], gap["reason"]) for gap in safe_gaps]
    private_file(run / "report.txt", ("\n".join(out) + "\n").encode("ascii", "backslashreplace"))
    return safe
