"""Read saved runs, and merge several runs of the same code."""

import json
import re

from . import incremental, intake, report, taxonomy

RUN_ID = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}")
# Worst first: a merged check is only as good as its weakest run.
STATUS = ("failed", "partial", "skipped", "complete")
MAX_MERGE = 10


def _read(state, name, filename, missing):
    if not RUN_ID.fullmatch(name):
        raise intake.UnsafeTarget("give run IDs as printed after 'Advisory run:'")
    try:
        return json.loads((state / "runs" / name / filename).read_bytes())
    except (OSError, ValueError):
        raise intake.UnsafeTarget(missing)


def load(state, name):
    return _read(state, name, "findings.json", "no readable report for one of those run IDs")


def baseline(state, name):
    found = _read(state, name, "baseline.json", "that run has no model review to build on")
    if found.get("format") != incremental.FORMAT:
        raise intake.UnsafeTarget("that run's baseline has an unsupported format")
    return found


def check_mergeable(names, documents):
    if not 2 <= len(set(names)) == len(names) <= MAX_MERGE:
        raise intake.UnsafeTarget("merge takes 2 to %d different runs" % MAX_MERGE)
    snapshots = {d["meta"].get("snapshot-sha256") for d in documents}
    if len(snapshots) != 1 or None in snapshots:
        raise intake.UnsafeTarget("only runs that read identical files can be merged; use compare instead")


def merge(documents):
    """Return (findings, coverage, gaps, boundaries). Nothing reported by any run is dropped."""
    order = tuple(taxonomy.SEVERITY)
    found = {}
    for document in documents:
        for finding in document["findings"]:
            key = finding["fingerprint"]
            if key not in found:
                found[key] = dict(finding, seen_in=1)
                continue
            kept = found[key]
            statuses = {kept["verification"]["status"], finding["verification"]["status"]}
            seen = kept["seen_in"] + 1
            if order.index(finding["severity"]) < order.index(kept["severity"]):
                kept = found[key] = dict(finding)
            kept["seen_in"] = seen
            if len(statuses) > 1:
                # The runs disagree, so neither verdict stands.
                kept["verification"] = {"status": "uncertain"}
    coverage = {}
    for document in documents:
        for item in document["coverage"]:
            kept = coverage.get(item["check"])
            if kept is None or STATUS.index(item["status"]) < STATUS.index(kept["status"]):
                coverage[item["check"]] = dict(item)
    gaps = list(dict.fromkeys((g["path"], g["reason"]) for d in documents for g in d["gaps"]))
    boundaries = {(b["path"], b["boundary"]): b for d in documents for b in d["trust_boundaries"]}
    return list(found.values()), list(coverage.values()), gaps, list(boundaries.values())


def merge_baselines(state, names):
    files, findings = {}, []
    for name in names:
        try:
            found = baseline(state, name)
        except intake.UnsafeTarget:
            continue
        files.update(found["files"])
        findings += found["findings"]
    unique = {(f["path"], f["line"], f["category"]): f for f in findings}
    return {"format": incremental.FORMAT, "files": files, "findings": list(unique.values())} if files else None


def save_baseline(directory, value):
    report.private_file(directory / "baseline.json", json.dumps(value, ensure_ascii=True).encode("ascii"))
