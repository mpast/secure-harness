"""Offline lanes. Each reports its own coverage, so a gap never looks like a clean result."""

import re
from collections import Counter
from pathlib import Path

from . import config_rules, history, intake, sanitize, scanner, source_rules, taxonomy
from .rules import RULES as SEMGREP_RULES

RULE_FILE = Path(__file__).resolve().parents[2] / "config" / "semgrep-rules.yml"
LANES = ("secrets", "history", "source", "config", "semgrep")
MAX_SECRETS_PER_KIND = 25
SEVERITY_FOR = {"high": "high", "medium": "medium", "low": "low"}
SIGNALS = {
    "review-manipulation": ("high", "Text that appears to instruct an AI or reviewer."),
    "hidden-characters": ("medium", "Invisible or control characters that can hide code or instructions."),
    "unusual-encoding": ("medium", "Unusual encoding that can hide code from reviewers and scanners."),
}


class Result:
    def __init__(self, snapshot):
        self.snapshot = snapshot
        self.findings = []
        self.gaps = list(snapshot.skipped)
        self.coverage = []

    def cover(self, check, status, detail):
        self.coverage.append({"check": check, "status": status, "detail": detail})


def _signals(result):
    # Always on, whatever lane was requested: these attack the review itself.
    for file in result.snapshot.files:
        for line, kind in file.signals:
            severity, detail = SIGNALS[kind]
            result.findings.append(taxonomy.finding("local", kind, file.path, line, "malicious-code", severity, "medium", detail))
        if sanitize.INJECTION.search(re.sub(r"[_./-]+", " ", sanitize.plain(file.path))):
            result.findings.append(taxonomy.finding("local", "review-manipulation", file.path, 0, "malicious-code", "high",
                                                    "medium", SIGNALS["review-manipulation"][1]))
    for path in result.snapshot.links:
        result.findings.append(taxonomy.finding("local", "escaping-link", path, 0, "malicious-code", "high", "high",
                                                "Symbolic link points outside the repository."))


def _secrets(result):
    places = [(f.path, f.hits) for f in result.snapshot.files] + result.snapshot.blobs
    for path, hits in places:
        counts = Counter()
        # Most confident first, so a flood of noise cannot push out a real secret.
        for line, hit in sorted(hits, key=lambda pair: taxonomy.CONFIDENCE.index(pair[1].confidence)):
            counts[hit.kind] += 1
            if counts[hit.kind] > MAX_SECRETS_PER_KIND:
                continue
            result.findings.append(taxonomy.finding(
                "secrets", hit.kind, path, line, "secrets", SEVERITY_FOR[hit.confidence], hit.confidence,
                "Possible %s (value redacted, not verified)." % hit.kind))
        for kind, count in counts.items():
            if count > MAX_SECRETS_PER_KIND:
                result.gaps.append((path, "%d more %s matches not listed" % (count - MAX_SECRETS_PER_KIND, kind)))
    for file in result.snapshot.files:
        for hit in sanitize.secret_scan.find(sanitize.plain(file.path)):
            if hit.report and hit.confidence == "high":
                result.findings.append(taxonomy.finding("secrets", hit.kind, file.path, 0, "secrets", "high", "high",
                                                        "Possible %s in a file name." % hit.kind))
    status = "partial" if result.snapshot.skipped else "complete"
    result.cover("secrets", status, "%d files; pattern and entropy based, never verified online" % len(result.snapshot.files))


def _history(result, root):
    status, detail, found = history.scan(root, result.snapshot)
    for path, hit in found:
        result.findings.append(taxonomy.finding(
            "history", hit.kind, path, 0, "secrets", SEVERITY_FOR[hit.confidence], hit.confidence,
            "Possible %s that is only in git history (value redacted, not verified)." % hit.kind))
    result.cover("history", status, detail)


def _rules(result, name, module):
    for file in result.snapshot.files:
        counts = Counter()
        for rule, line in module.check(file):
            counts[rule.id] += 1
            result.findings.append(taxonomy.finding(
                name, rule.id, file.path, line, rule.category, rule.severity, rule.confidence, rule.detail, rule.asvs))
            if counts[rule.id] == 25:
                result.gaps.append((file.path, "rule %s: further matches not listed" % rule.id))
    status = "partial" if result.snapshot.skipped else "complete"
    result.cover(name, status, "%d files, bundled patterns only" % len(result.snapshot.files))


def _semgrep(result):
    status, detail, matches = scanner.scan(result.snapshot.files, RULE_FILE, SEMGREP_RULES)
    result.cover("semgrep", status, detail)
    for file, line, rule in matches:
        severity, category, asvs = SEMGREP_RULES[rule]
        result.findings.append(taxonomy.finding("semgrep", rule, file.path, line, category, severity, "medium",
                                                "Matched rule %s." % rule, asvs))


def run(root, lanes=LANES):
    result = Result(intake.snapshot(root))
    withheld = [f for f in result.snapshot.files if f.withheld]
    result.gaps += [(f.path, f.withheld + ": checked locally, never sent") for f in withheld]
    result.cover("intake", "partial" if result.snapshot.skipped else "complete", "%d text files" % len(result.snapshot.files))
    _signals(result)
    steps = {
        "secrets": lambda: _secrets(result),
        "history": lambda: _history(result, root),
        "source": lambda: _rules(result, "source", source_rules),
        "config": lambda: _rules(result, "config", config_rules),
        "semgrep": lambda: _semgrep(result),
    }
    for lane in LANES:
        if lane not in lanes:
            result.cover(lane, "skipped", "not requested")
            continue
        try:
            steps[lane]()
        except Exception as error:  # one hostile file must not erase the other lanes
            result.cover(lane, "failed", "internal error (%s)" % type(error).__name__)
    return result


def offline_findings(root, semgrep=False):
    return run(root, LANES if semgrep else LANES[:-1]).findings
