"""Re-review only what changed since an earlier run.

The baseline lives in the private report directory. It records hashes of redacted text, so it
cannot be used to guess a secret, and lists only files a valid, unmanipulated reply saw whole.
"""

import hashlib

from .graph import GUARD, GUARD_PATH, READ

FORMAT = 1


def digest(file):
    return hashlib.sha256("\n".join(file.lines).encode("utf-8", "replace")).hexdigest()


def near(graph, key):
    return list(dict.fromkeys(graph.links.get(key, []) + graph.used_by.get(key, []) + graph.relatives.get(key, [])))


def select(graph, baseline):
    """Return (ids to review, ids that changed, whether an access guard forced a full review)."""
    old = baseline["files"]
    paths = {file.path: file.id for file in graph.files}
    changed = {file.id for file in graph.files if old.get(file.path, {}).get("sha") != digest(file)}
    removed = set(old) - set(paths)
    # A guard can protect files that never name it, so no neighbourhood is safe to assume.
    guard = any(GUARD_PATH.search(path) for path in removed) or any(
        GUARD_PATH.search(graph.by_id[key].path) or GUARD.search(graph.by_id[key].plain[:READ]) for key in changed)
    if guard:
        return set(graph.by_id), changed, True
    selected = set(changed)
    for key in changed:
        selected.update(near(graph, key))
    # Files that used to be linked to something now changed or gone.
    for path in removed | {graph.by_id[key].path for key in changed}:
        selected.update(paths[other] for other in old.get(path, {}).get("near", ()) if other in paths)
    moved = removed | {graph.by_id[key].path for key in changed}
    for finding in baseline["findings"]:
        if finding["path"] in paths and any(step["path"] in moved for step in finding["related"]):
            selected.add(paths[finding["path"]])
    return selected, changed, False


def seen_whole(graph, batches):
    shown = {}
    for batch in batches:
        if not batch.manipulated:
            for key, (_, numbers) in batch.parts.items():
                shown.setdefault(key, set()).update(numbers)
    return {key for key, numbers in shown.items()
            if all(n in numbers for n, line in enumerate(graph.by_id[key].lines, 1) if line.strip())}


def unchanged(graph, baseline):
    """Paths whose text is the same as when it was last reviewed."""
    return {file.path for file in graph.files
            if baseline["files"].get(file.path, {}).get("sha") == digest(file)}


def carried(graph, baseline, reviewed):
    """Earlier findings that still apply: nothing on their path changed, and no new review replaced them."""
    same = unchanged(graph, baseline)
    redone = {graph.by_id[key].path for key in reviewed}
    return [dict(finding) for finding in baseline["findings"]
            if finding["path"] in same and finding["path"] not in redone
            and all(step["path"] in same for step in finding["related"])]


def record(graph, reviewed, findings, earlier=None):
    same = unchanged(graph, earlier) if earlier else set()
    files = {file.path: {"sha": digest(file), "near": [graph.by_id[k].path for k in near(graph, file.id)]}
             for file in graph.files if file.id in reviewed or file.path in same}
    return {"format": FORMAT, "files": files, "findings": [f for f in findings if f["source"] == "model"]}
