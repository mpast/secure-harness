"""Everything printed to the console. An agent may read it, so it uses only fixed words, IDs and counts.

The one exception is file locations, which are shown only to a person at an interactive terminal.
"""

import re
from collections import Counter

from . import checks, config_rules, report, secret_scan, source_rules, taxonomy


def fixed_labels(names):
    """Use harness-owned labels when formatting a finding for an agent."""
    return {name: name for name in names}


SECRET_RULE_IDS = {kind for kind, *_ in secret_scan.DETECTORS} | {
    "private-key", "credential-assignment", "encoded-secret", "high-entropy-string", "split-secret",
}
CONFIG_RULE_IDS = {item.id for item in config_rules.RULES} | {"docker-no-user"}
RULE_LABELS_BY_SOURCE = {
    "local": fixed_labels((*checks.SIGNALS, "escaping-link")),
    "secrets": fixed_labels(SECRET_RULE_IDS),
    "history": fixed_labels(SECRET_RULE_IDS),
    "source": fixed_labels(item.id for item in source_rules.RULES),
    "config": fixed_labels(CONFIG_RULE_IDS),
    "semgrep": fixed_labels(checks.SEMGREP_RULES),
    "model": fixed_labels(("model-review",)),
    "osv": fixed_labels(("advisory",)),
    "socket": fixed_labels(("advisory",)),
    "runtime": fixed_labels(("anonymous-access", "cross-user-access")),
}
SOURCE_LABELS = fixed_labels(RULE_LABELS_BY_SOURCE)
CATEGORY_LABELS = fixed_labels(taxonomy.CATEGORIES)
SEVERITY_LABELS = {name: name.upper() for name in taxonomy.SEVERITY}
CHECK_LABELS = fixed_labels((*checks.LANES, "lockfiles", "map", "model", "follow-up", "follow-up-1", "follow-up-2",
                             "verify", "carried", "osv", "socket", "runtime", "run"))
STATUS_LABELS = fixed_labels(("complete", "partial", "failed", "skipped"))
FINDING_ID = re.compile(r"F-[0-9]{4,8}")


def summary(run):
    """Only fixed words and counts: an agent may read this."""
    print("Advisory run: %s" % run.directory.name)
    for item in run.coverage:
        print("  %-9s %s" % (item["check"], item["status"]))
    counts = Counter(f["severity"] for f in run.findings)
    print("  severity: %s" % (", ".join("%s=%d" % (s, counts[s]) for s in report.ORDER if counts[s]) or "none"))
    print("  secrets: %d possible" % sum(f["category"] == "secrets" for f in run.findings))
    print("  findings: %d (unconfirmed), gaps: %d" % (len(run.findings), len(run.gaps)))
    print("Report, for human eyes: ~/.secure-review/runs/%s/report.txt" % run.directory.name)


def labels(finding):
    source = SOURCE_LABELS.get(finding["source"], "unknown")
    rule = RULE_LABELS_BY_SOURCE.get(source, {}).get(finding["rule"], "unlisted-rule")
    severity = SEVERITY_LABELS.get(finding["severity"], "UNRATED")
    category = CATEGORY_LABELS.get(finding["category"], "other")
    return f"{severity}  {category}  {source}:{rule}"


def show_findings(findings, total, show_locations):
    print("Findings (unconfirmed):")
    if not findings:
        print("  None reported.")
    for finding in findings:
        # Return harness constants for every label. Paths and evidence can carry instructions.
        print(f"  {finding['id']}  {labels(finding)}")
        if show_locations:
            path = finding["path"].replace("\t", r"\t")
            line = f":{finding['line']}" if finding["line"] else ""
            print(f"  | at {path}{line}")
    if total > len(findings):
        print("  %d lower-ranked findings omitted." % (total - len(findings)))


def compare(old, new):
    """Only fixed words, IDs and counts: an agent may read this."""
    def coverage(document):
        return {CHECK_LABELS[c["check"]]: STATUS_LABELS.get(c["status"], "unknown")
                for c in document["coverage"] if c["check"] in CHECK_LABELS}

    def identify(finding):
        return finding["id"] if FINDING_ID.fullmatch(finding["id"]) else "F-????"

    before, after = coverage(old), coverage(new)
    print("Coverage (before -> after):")
    uneven = False
    for check in (name for name in CHECK_LABELS if name in before or name in after):
        pair = before.get(check, "absent"), after.get(check, "absent")
        doubtful = pair != ("complete", "complete") and not set(pair) <= {"skipped", "absent"}
        uneven = uneven or doubtful
        print("  %-11s %s -> %s%s" % (check, pair[0], pair[1], "  (!)" if doubtful else ""))

    earlier = {f["fingerprint"]: f for f in old["findings"]}
    later = {f["fingerprint"]: f for f in new["findings"]}
    groups = (
        ("Still reported", [(f"{identify(earlier[k])} -> {identify(f)}", f) for k, f in later.items() if k in earlier]),
        ("Not reported again", [(identify(f), f) for k, f in earlier.items() if k not in later]),
        ("Newly reported", [(identify(f), f) for k, f in later.items() if k not in earlier]),
    )
    for title, rows in groups:
        print("%s: %d" % (title, len(rows)))
        for name, finding in rows:
            print(f"  {name}  {labels(finding)}")

    snapshots = [d["meta"].get("snapshot-sha256") for d in (old, new)]
    if snapshots[0] and snapshots[0] == snapshots[1]:
        print("Both runs read identical files, so any difference is not from a code change.")
    if uneven:
        print("(!) A check was not complete in both runs, so a missing finding may just be unchecked.")
    print("Not reported again does not mean fixed. Editing a flagged line can also make it look new.")
