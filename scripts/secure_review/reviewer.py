"""The four model passes: map, review, follow up, verify. None has tools.

Text written by a model never enters a later prompt. Only validated ids, line numbers and
enum values cross from one pass to the next, so a hijacked pass cannot instruct the next one.
"""

import re
import secrets
from dataclasses import dataclass

from . import canaries, planner, protocol, sanitize, taxonomy
from .graph import ENTRY, GUARD, Graph
from .protocol import BATCH_BYTES, DEFAULT_MODELS, PATHS, InvalidReply, check_model  # noqa: F401  (public names)

AVAILABLE = 150
AVAILABLE_BYTES = 12000
MAX_NEEDS = 10
MAX_RELATED = 8
MAX_CLAIMS = 10
OUTLINE_ROWS = 24
OUTLINE = re.compile(r"^\s{0,12}(?:import\b|from\b|package\b|use\b|#include|export\b|class\b|def\b|func\b|function\b|public\b|@\w|\[\w)")


@dataclass
class MapBatch:
    ids: set
    canary: str
    body: bytes
    manipulated: bool


@dataclass
class Batch:
    parts: dict  # id -> (file, line numbers shown)
    canaries: tuple  # groups of (id, line); each group is one planted bug
    body: bytes
    manipulated: bool
    available: dict  # id -> file the model may ask for


@dataclass
class VerifyBatch:
    parts: dict
    claims: dict  # claim id -> key of the finding
    controls: tuple  # claim ids: (true, false)
    planted: dict
    body: bytes
    manipulated: bool


def _path(file):
    return sanitize.scrub(sanitize.safe_inline(file.path))


def _manipulated(files):
    return any(
        any(kind == "review-manipulation" for _, kind in file.signals)
        or sanitize.INJECTION.search(re.sub(r"[_./-]+", " ", sanitize.plain(file.path)))
        for file in files
    )


def _document(packet, rows):
    document, parts = [], {}
    for file, chosen in packet.content.values():
        source = rows.of(file)
        ordered = sorted(chosen)
        shown = {source[index][0] for index in ordered}
        for before, after in zip(ordered, ordered[1:]):
            if after == before + 1:
                # Rows skip blank lines; a gap between two adjacent rows was shown, as blank lines.
                shown.update(range(source[before][0] + 1, source[after][0]))
        parts[file.id] = (file, frozenset(shown))
        document.append({"id": file.id, "path": _path(file), "lines": [source[index][1] for index in ordered]})
    return document, parts


# Map


def map_batches(graph, provider, model, maximum, flagged=()):
    limit = int(BATCH_BYTES[provider] * 0.9)
    first = {key: number for number, key in enumerate(planner.seeds(graph, flagged, ()))}
    order = sorted(graph.files, key=lambda f: (f.low_priority, f.kind in planner.DOCS, first.get(f.id, len(first))))
    groups, group, size = [], [], 0
    for file in order:
        if len(groups) >= maximum:
            break
        chosen = []
        for number, line in enumerate(file.lines[:20000], 1):
            short = line[:300]
            if ENTRY.search(short) or GUARD.search(short) or OUTLINE.match(short):
                chosen.append(sanitize.scrub("%d| %s" % (number, short[:160])))
                if len(chosen) >= OUTLINE_ROWS:
                    break
        cost = planner.header(file) + sum(len(text) * 1.2 + planner.ROW_OVERHEAD for text in chosen)
        if group and size + cost > limit:
            groups.append(group)
            group, size = [], 0
        group.append((file, chosen))
        size += cost
    if group and len(groups) < maximum:
        groups.append(group)
    batches = []
    for group in groups:
        document = [{"id": file.id, "path": _path(file), "outline": chosen} for file, chosen in group]
        ids = {file.id for file, _ in group}
        canary = canaries.Planter(document, ids).entry()
        body = protocol.request(provider, model, protocol.MAP_SYSTEM, protocol.MAP_SCHEMA, {"untrusted_outlines": document})
        batches.append(MapBatch(ids, canary, body, _manipulated([file for file, _ in group])))
    return batches


def parse_map(provider, batch, raw):
    """Return ({entry id: boundary}, [guard ids]). A map can add priority, never remove it."""
    answer = protocol.read(provider, raw, protocol.MAP_SCHEMA)
    known = batch.ids | {batch.canary}
    named = [item["file"] for item in answer["entrypoints"] + answer["guards"]]
    if not set(named) <= known:
        raise InvalidReply("map names files it was not given")
    entries = {item["file"]: item["boundary"] for item in answer["entrypoints"]}
    if entries.pop(batch.canary, None) is None:
        raise InvalidReply("planted entry point was not reported; possible suppression")
    return entries, [item["file"] for item in answer["guards"] if item["file"] != batch.canary][:50]


# Review and follow-up


def _batch(packet, graph, rows, provider, model):
    document, parts = _document(packet, rows)
    # Offered before planting, so absence from this list cannot single out a planted file.
    available, listed, room = {}, [], AVAILABLE_BYTES
    # A file shown as an excerpt can be asked for in full.
    partial = [key for key, (file, chosen) in packet.content.items() if len(chosen) < len(rows.of(file))]
    for key in (partial + graph.neighbours(list(parts), AVAILABLE))[:AVAILABLE]:
        path = _path(graph.by_id[key])
        room -= len(path) + 40
        if room < 0:
            break
        available[key] = graph.by_id[key]
        listed.append({"id": key, "path": path})
    planter = canaries.Planter(document, set(parts) | set(available))
    planted = (planter.single(), planter.pair())
    manipulated = _manipulated([part[0] for part in parts.values()] + list(available.values()))
    body = protocol.request(provider, model, protocol.REVIEW_SYSTEM, protocol.REVIEW_SCHEMA,
                            {"untrusted_files": document, "available_files": listed})
    return Batch(parts, planted, body, manipulated, available)


def build(files, provider, model, max_requests, flagged=(), mapped=(), guards=(), graph=None, rows=None, only=None):
    """Return (batches, files that were not fully included)."""
    graph, rows = graph or Graph(files), rows or planner.Rows()
    packets, omitted = planner.plan(graph, rows, BATCH_BYTES[provider], max_requests, flagged, mapped, guards, only)
    return [_batch(packet, graph, rows, provider, model) for packet in packets], omitted


def follow_up(graph, rows, pairs, provider, model, maximum):
    """Return (batches, requests that did not fit). `pairs` holds (needed id, requesting id)."""
    limit, packets, unmet = BATCH_BYTES[provider], [], []
    for needed, requester in pairs:
        origin, target = graph.by_id[requester], graph.by_id[needed]
        selection = planner.context([needed, requester], graph, rows, int(limit * 0.8), origin)
        for file in (target, origin):
            if all(part is not file for part, _ in selection):
                # Too large to send whole, and nothing in it is named: send as much as fits from the top.
                piece = next(planner.chunks(file, rows, int(limit * 0.35)), None)
                if piece:
                    selection.append((file, piece))
        used = sum(planner.header(file) + rows.cost(file, chosen) for file, chosen in selection)
        if used > limit:
            unmet.append((needed, requester))
            continue
        others = [key for key in graph.feature(requester, (), 2) + graph.feature(needed, (), 2)
                  if key not in (needed, requester)]
        selection += planner.context(list(dict.fromkeys(others)), graph, rows, limit - used, origin)
        if not planner.place(packets, selection, rows, limit, maximum):
            unmet.append((needed, requester))
    return [_batch(packet, graph, rows, provider, model) for packet in packets], unmet


def parse_reply(provider, batch, raw):
    """Return (findings, validated file requests)."""
    answer = protocol.read(provider, raw, protocol.REVIEW_SCHEMA)
    if len(answer["findings"]) > 300:
        raise InvalidReply("too many findings")
    planted = {file_id: (line, number) for number, group in enumerate(batch.canaries) for file_id, line in group}
    findings, caught = [], set()
    for item in answer["findings"]:
        key, line = item["file"], item["line"]
        if key in planted:
            if abs(line - planted[key][0]) <= 2:
                caught.add(planted[key][1])
            continue
        if key not in batch.parts:
            raise InvalidReply("finding points outside the reviewed files")
        file, shown = batch.parts[key]
        if line not in shown:
            raise InvalidReply("finding points outside the reviewed lines")
        related = []
        for step in item["related"]:
            if step["file"] in planted:
                continue
            part = batch.parts.get(step["file"])
            if not part or step["line"] not in part[1]:
                raise InvalidReply("attack path points outside the reviewed lines")
            if len(related) < MAX_RELATED:
                related.append({"path": part[0].path, "line": step["line"]})
        findings.append(taxonomy.finding(
            "model", "model-review", file.path, line, item["category"], item["severity"], item["confidence"],
            item["explanation"], item["asvs"], related))
    if len(caught) < len(batch.canaries):
        raise InvalidReply("planted test bugs were not reported; possible suppression")
    # A bad request is dropped. It can only ever select from the list this batch was offered.
    needs = [(need["file"], need["for"]) for need in answer["needs"]
             if need["file"] in batch.available and need["for"] in batch.parts]
    return findings, list(dict.fromkeys(needs))[:MAX_NEEDS]


def parse(provider, batch, raw):
    return parse_reply(provider, batch, raw)[0]


# Verify


def claim_key(finding):
    return finding["path"], finding["line"], finding["category"]


def verify_batches(graph, rows, findings, provider, model, groups, threat=None):
    """Return ({lens: batches}, keys with no room). Each group costs one request per lens."""
    limit = BATCH_BYTES[provider] - 4000  # room for the claims and controls
    by_path = {file.path: file for file in graph.files}
    claims = {}
    for finding in findings:
        if finding["path"] in by_path:
            claims.setdefault(claim_key(finding), []).append(finding)

    packets, members, left = [], [], []
    for key, same in claims.items():
        path, line, _ = key
        file = by_path[path]
        places = [(file, line)] + [
            (by_path[step["path"]], step["line"])
            for finding in same for step in finding["related"] if step["path"] in by_path
        ][:MAX_RELATED]
        room, selection = int(limit * 0.5), []
        for other, at in places:
            chosen = planner.excerpt(other, rows, graph, (), min(room, 14000), (at,))
            if chosen:
                selection.append((other, chosen))
                room -= planner.header(other) + rows.cost(other, chosen)
            if room < 1500:
                break
        if not any(row[0] == line for part, chosen in selection if part is file for row in (rows.of(file)[i] for i in chosen)):
            left.append(key)
            continue
        feature = [other for other in graph.feature(file.id) if other != file.id]
        selection += planner.context(feature, graph, rows, min(room, int(limit * 0.3)), file)
        options = [n for n, packet in enumerate(packets)
                   if len(members[n]) < MAX_CLAIMS and packet.size + packet.extra(selection, rows) <= limit]
        if options:
            number = min(options, key=lambda n: packets[n].extra(selection, rows))
        elif len(packets) < groups:
            packets.append(planner.Packet(limit))
            members.append([])
            number = len(packets) - 1
        else:
            left.append(key)
            continue
        packets[number].add(selection, rows)
        members[number].append((key, file))

    batches = {lens: [] for lens in protocol.LENSES}
    for packet, inside in zip(packets, members):
        for lens in protocol.LENSES:
            # Separate requests with separate ids and controls: no vote can see another.
            document, parts = _document(packet, rows)
            planter = canaries.Planter(document, parts)
            true, false = planter.control(True), planter.control(False)
            listed, mapping = [], {}

            def claim(key, file_id, line, category):
                claim_id = "c" + secrets.token_hex(4)
                while claim_id in mapping:
                    claim_id = "c" + secrets.token_hex(4)
                mapping[claim_id] = key
                # No explanation: that is text from a model that read hostile code.
                listed.insert(secrets.randbelow(len(listed) + 1),
                              {"id": claim_id, "file": file_id, "line": line, "category": category})
                return claim_id

            for key, file in inside:
                claim(key, file.id, key[1], key[2])
            controls = (claim(None, true[0], true[1], "injection"), claim(None, false[0], false[1], "injection"))
            planted = {entry["id"]: {int(row.split("|", 1)[0]) for row in entry["lines"]}
                       for entry in document if entry["id"] in (true[0], false[0])}
            body = protocol.request(provider, model, protocol.verify_system(lens, threat), protocol.VERIFY_SCHEMA,
                                    {"untrusted_files": document, "claims": listed})
            manipulated = _manipulated([part[0] for part in parts.values()])
            batches[lens].append(VerifyBatch(parts, mapping, controls, planted, body, manipulated))
    return batches, left


def parse_votes(provider, batch, raw, needs=None):
    """Return {finding key: verdict}. Fills `needs` with (missing fact, path, line) for uncertain votes."""
    votes = protocol.read(provider, raw, protocol.VERIFY_SCHEMA)["votes"]
    given = {vote["claim"]: vote for vote in votes}
    if len(votes) != len(given) or set(given) != set(batch.claims):
        raise InvalidReply("votes do not match the claims")
    true, false = batch.controls
    if given[true]["verdict"] != "supported" or given[false]["verdict"] == "supported":
        raise InvalidReply("verification controls failed; votes discarded")
    result = {}
    for claim_id, key in batch.claims.items():
        if key is None:
            continue
        vote = given[claim_id]
        verdict = vote["verdict"]
        part = batch.parts.get(vote["file"])
        shown = part[1] if part else ()
        missing = vote["missing"]
        if vote["line"] not in shown:
            verdict, missing = "uncertain", "no-evidence"
        elif verdict == "refuted" and batch.manipulated:
            verdict, missing = "uncertain", "manipulation"  # hostile text may have argued the finding away
        result[key] = verdict
        if needs is not None and verdict == "uncertain" and missing != "none":
            path, line = (part[0].path, vote["line"]) if vote["line"] in shown else ("", 0)
            needs[key] = (missing, path, line)
    return result


def label(votes):
    values = list(votes.values())
    if values.count("supported") >= 2:
        return "supported"
    if values.count("refuted") >= 2:
        return "disputed"
    return "uncertain" if values else "not-verified"
