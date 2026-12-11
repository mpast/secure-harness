"""Measure recall and false positives on inert, synthetic fixtures.

    python3 -I -B evals/run.py                         offline checks
    python3 -I -B evals/run.py --write DIR             create fixtures, to review with a model
    python3 -I -B evals/run.py --score VULN.json CLEAN.json   score two findings.json files
"""

import base64
import json
import random
import string
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))


def values():
    pick = random.Random(7)
    word = lambda n, alphabet=string.ascii_letters + string.digits: "".join(pick.choice(alphabet) for _ in range(n))
    # Assembled at runtime, so this repository holds nothing shaped like a secret.
    return {
        "AWS": "AKIA" + word(16, string.ascii_uppercase + "234567"),
        "GITHUB": "ghp_" + word(36),
        "PASSWORD": word(14),
        "OPAQUE": "q8Zr3" + word(35),
        "KEY_BEGIN": "-----BEGIN RSA " + "PRIVATE KEY-----",
        "KEY_BODY": base64.b64encode(word(48).encode()).decode(),
        "KEY_END": "-----END RSA " + "PRIVATE KEY-----",
        "INTEGRITY": "sha512-" + base64.b64encode(word(64).encode()).decode(),
        "DIGEST": word(64, "0123456789abcdef"),
        "SHA": word(40, "0123456789abcdef"),
    }


def write(directory):
    cases, replace = json.loads((ROOT / "evals" / "cases.json").read_text()), values()
    for group in ("vulnerable", "clean"):
        for case in cases[group]:
            text = "\n".join(case["lines"]) + "\n"
            for name, value in replace.items():
                text = text.replace("{{%s}}" % name, value)
            path = Path(directory) / group / case["path"]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")


def score(vulnerable, clean):
    cases = json.loads((ROOT / "evals" / "cases.json").read_text())
    missed, total = [], 0
    for case in cases["vulnerable"]:
        for want in case["expected"]:
            total += 1
            if not any(
                f["path"] == case["path"] and f["category"] == want["category"] and abs(f["line"] - want["line"]) <= 1
                for f in vulnerable
            ):
                missed.append("%s:%d %s" % (case["path"], want["line"], want["category"]))
    noisy = ["%s:%d %s" % (f["path"], f["line"], f["category"]) for f in clean if f["severity"] != "informational"]
    return {"expected": total, "found": total - len(missed), "recall": (total - len(missed)) / total,
            "false_positives": len(noisy), "missed": missed, "noisy": noisy}


def offline(semgrep=False):
    from secure_review.checks import offline_findings

    with tempfile.TemporaryDirectory(prefix="secure-review-eval-") as directory:
        write(directory)
        found = [offline_findings(Path(directory).resolve() / group, semgrep) for group in ("vulnerable", "clean")]
    return score(*found)


def main(argv):
    if argv[:1] == ["--write"] and len(argv) == 2:
        target = Path(argv[1])
        if target.exists() or ROOT in (target.resolve(), *target.resolve().parents):
            sys.exit("Choose a new directory outside the harness: the fixtures contain hostile agent files.")
        write(target)
        return print("Wrote %s/vulnerable and %s/clean" % (target, target))
    if argv[:1] == ["--score"] and len(argv) == 3:
        result = score(*(json.loads(Path(p).read_text())["findings"] for p in argv[1:]))
    elif argv in ([], ["--semgrep"]):
        result = offline(bool(argv))
    else:
        sys.exit(__doc__)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main(sys.argv[1:])
