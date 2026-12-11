"""Measure a real model on known, inert cross-file bugs. A person runs every step.

    python3 -I -B evals/live.py prepare /absolute/empty/dir [--modules N]
    scripts/secure-review review /absolute/empty/dir --no-semgrep --model anthropic --max-requests 12
    python3 -I -B evals/live.py score [~/.secure-review/runs/<run>]

`prepare` writes the 16 cases of evals/crossfile.json, plus benign padding modules, to a new
directory. The answers stay in this harness; the target holds only code, with no hints.
`score` reads the run's findings.json and prints only numbers and this harness's own case
names, never model or target text, so its output is safe to paste anywhere.

A hit is a model finding at the expected file within 3 lines of the expected sink. Any model
finding in a padding module is a false positive, because padding has no bugs. Model output
varies, so run it more than once before drawing conclusions.
"""

import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evals"))
import crossfile  # noqa: E402

SLACK = 3
CHECKS = ("map", "model", "follow-up", "verify")


def prepare(argv):
    if not argv or not Path(argv[0]).is_absolute():
        sys.exit("usage: live.py prepare /absolute/empty/dir [--modules N]")
    target = Path(argv[0])
    modules = int(argv[argv.index("--modules") + 1]) if "--modules" in argv else 0
    if target.exists() and any(target.iterdir()):
        sys.exit("refused: the directory must be new or empty")
    if target.resolve() == ROOT or ROOT in target.resolve().parents:
        sys.exit("refused: the target must be outside the harness")
    target.mkdir(parents=True, exist_ok=True)
    cases = json.loads((ROOT / "evals" / "crossfile.json").read_text())["cases"]
    crossfile.write(target, cases, modules)
    files = sum(1 for path in target.rglob("*") if path.is_file())
    print("Wrote %d files (%d cases, %d padding modules) to %s" % (files, len(cases), modules, target))
    print("Run it yourself, in your own terminal (not through an agent):")
    print("  %s review %s --no-semgrep --model anthropic --max-requests 12" % (ROOT / "scripts" / "secure-review", target))
    print("Then: python3 -I -B %s score" % Path(__file__).resolve())


def latest():
    runs = sorted((Path.home() / ".secure-review" / "runs").glob("*/findings.json"))
    if not runs:
        sys.exit("no runs found")
    return runs[-1].parent


def score(argv):
    run = Path(argv[0]).expanduser() if argv else latest()
    document = json.loads((run / "findings.json").read_text())
    cases = json.loads((ROOT / "evals" / "crossfile.json").read_text())["cases"]
    case_files = {path for case in cases for path in case["files"]}
    model = [f for f in document["findings"] if f.get("source") == "model"]
    rules = [f for f in document["findings"] if f.get("source") != "model"]

    hits, strict, per_case = set(), set(), []
    matched = set()
    for case in cases:
        sink = case["sink"]
        near = [n for n, f in enumerate(model)
                if f.get("path") == sink["path"] and isinstance(f.get("line"), int) and abs(f["line"] - sink["line"]) <= SLACK]
        same = [n for n in near if model[n].get("category") == sink["category"]]
        in_case = any(f.get("path") in case["files"] for f in model)
        matched.update(near)
        if near:
            hits.add(case["name"])
        if same:
            strict.add(case["name"])
        verdicts = sorted({model[n].get("verification", {}).get("status", "?") for n in near})
        per_case.append("  %-30s %-5s %-14s %s" % (
            case["name"], "HIT" if near else ("near" if in_case else "MISS"),
            "category ok" if same else ("category off" if near else ""), ",".join(verdicts)))

    padding = [f for f in model if f.get("path") not in case_files]
    elsewhere = [n for n, f in enumerate(model) if n not in matched and f.get("path") in case_files]
    verified = lambda group: dict(Counter(f.get("verification", {}).get("status", "?") for f in group))
    coverage = {c.get("check"): c.get("status") for c in document.get("coverage", [])}

    print("Live model eval (inert fixtures). Numbers only.")
    print("coverage: " + ", ".join("%s=%s" % (check, coverage.get(check, "absent")) for check in CHECKS))
    print("cases: %d/%d hit within %d lines, %d/%d with the expected category" % (
        len(hits), len(cases), SLACK, len(strict), len(cases)))
    print("model findings: %d total, %d on a sink, %d elsewhere in case files, %d in padding (false positives)" % (
        len(model), len(matched), len(elsewhere), len(padding)))
    print("verification of hits: %s" % verified([model[n] for n in matched]))
    print("verification of padding findings: %s" % verified(padding))
    print("rule-based findings (not scored): %d" % len(rules))
    print("per case:")
    print("\n".join(per_case))


def main(argv):
    if argv[:1] == ["prepare"]:
        return prepare(argv[1:])
    if argv[:1] == ["score"]:
        return score(argv[1:])
    sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
