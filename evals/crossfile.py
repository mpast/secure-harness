"""Do all the files needed to understand each cross-file bug reach the model in one request?

    python3 -I -B evals/crossfile.py [max-review-requests]

This measures the context the model is given, offline. It does not measure model judgement.
"""

import json
import random
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT / "scripts"))
SCALES = (0, 4, 20, 60)  # surrounding application modules


def padding(modules):
    """Plausible modules with their own routes, so the cases compete for the request budget."""
    pick, files = random.Random(11), {}
    words = ("order", "cart", "email", "stock", "label", "quote", "coupon", "review", "parcel", "region", "badge", "survey")
    for number in range(modules):
        name = "%s%02d" % (words[number % len(words)], number)
        service = ["from .%s_store import save_%s" % (name, name)]
        store = ["TABLE = '%s'" % name, "def save_%s(value):" % name, "    return value"]
        route = ["from ..services.%s_service import step_%s_0" % (name, name), "from flask import Blueprint",
                 "bp = Blueprint('%s', __name__)" % name, "@bp.route('/%s')" % name, "def view_%s():" % name,
                 "    return step_%s_0(1)" % name]
        for index in range(pick.randint(40, 110)):
            service += ["def step_%s_%d(value):" % (name, index), "    total = value + %d" % index,
                        "    return save_%s(total)" % name, ""]
            store += ["def column_%s_%d(row):" % (name, index), "    return row.get('c%d')" % index, ""]
        files["pad/routes/%s_routes.py" % name] = route
        files["pad/services/%s_service.py" % name] = service
        files["pad/services/%s_store.py" % name] = store
    return files


def write(directory, cases, modules):
    files = padding(modules)
    for case in cases:
        files.update(case["files"])
    for name, lines in files.items():
        path = Path(directory) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def measure(requests, cases, modules, provider="anthropic"):
    from secure_review import intake, reviewer

    with tempfile.TemporaryDirectory(prefix="secure-review-cross-") as directory:
        root = Path(directory).resolve()
        write(root, cases, modules)
        files = intake.snapshot(root).files
        batches, omitted = reviewer.build(files, provider, "model", requests)
        sent = []
        for batch in batches:
            whole = set()
            for part in batch.parts.values():
                file = part[0]
                lines = set(range(part[1], part[2] + 1)) if len(part) == 3 else set(part[1])
                if all(n in lines for n, text in enumerate(file.lines, 1) if text.strip()):
                    whole.add(file.path)
            sent.append(whole)
    missed = [case["name"] for case in cases if not any(set(case["needs"]) <= whole for whole in sent)]
    return {"kb": sum(len("\n".join(f.lines)) for f in files) // 1024, "requests": len(batches),
            "together": len(cases) - len(missed), "cases": len(cases), "not_sent": len(omitted), "missed": missed}


def main(argv):
    cases = json.loads((ROOT / "evals" / "crossfile.json").read_text())["cases"]
    requests = int(argv[0]) if argv else 24
    for modules in SCALES:
        print(json.dumps(measure(requests, cases, modules)))


if __name__ == "__main__":
    main(sys.argv[1:])
