"""Fit features into requests. Deterministic, offline, and bounded."""

import json
import re
from dataclasses import dataclass, field
from itertools import zip_longest

from . import sanitize

WRAP = 1500
ROW_OVERHEAD = 8
FILE_OVERHEAD = 90
MAX_ROWS = 50000  # per file; more than a whole run could send
CACHED_ROWS = 1000000
RECENT = 12  # how many open requests each feature is tried against
DOCS = (".md", ".rst", ".adoc", ".txt", ".svg", ".csv")


class Rows:
    """Numbered, wrapped rows for one file, computed only if the file is considered."""

    def __init__(self):
        self._cache, self._lines, self._whole, self._costs = {}, {}, {}, {}
        self._held = 0
        self.truncated = set()

    def of(self, file):
        if file.id not in self._cache:
            rows = []
            for number, line in enumerate(file.lines, 1):
                if not line.strip():
                    continue  # numbering already shows the gap, and blank lines could be a flood
                if len(rows) >= MAX_ROWS:
                    self.truncated.add(file.id)
                    break
                for start in range(0, len(line), WRAP):
                    if len(rows) >= MAX_ROWS:
                        self.truncated.add(file.id)
                        break
                    text = sanitize.scrub("%d%s| %s" % (number, "+" if start else "", line[start:start + WRAP]))
                    rows.append((number, text, len(json.dumps(text)) + ROW_OVERHEAD))
            if self._held + len(rows) > CACHED_ROWS:
                # Rebuilding gives identical rows, so saved indices stay valid.
                self._cache, self._lines, self._held = {}, {}, 0
            self._cache[file.id] = rows
            self._held += len(rows)
        return self._cache[file.id]

    def by_line(self, file):
        rows = self.of(file)
        if file.id not in self._lines:
            lines = {}
            for index, (number, _, _) in enumerate(rows):
                lines.setdefault(number, []).append(index)
            self._lines[file.id] = lines
        return self._lines[file.id]

    def cost(self, file, chosen):
        key = (file.id, chosen)
        if key not in self._costs:
            rows = self.of(file)
            if len(self._costs) > 50000:
                self._costs = {}
            self._costs[key] = sum(rows[index][2] for index in chosen)
        return self._costs[key]

    def whole(self, file):
        if file.id not in self._whole:
            self._whole[file.id] = frozenset(range(len(self.of(file))))
        return self._whole[file.id]


def header(file):
    return len(json.dumps(file.path[:300])) + FILE_OVERHEAD


@dataclass
class Packet:
    limit: int
    size: int = 0
    content: dict = field(default_factory=dict)  # id -> (file, row indices)

    def extra(self, selection, rows):
        total = 0
        for file, chosen in selection:
            have = self.content.get(file.id)
            if have is None:
                total += header(file) + rows.cost(file, chosen)
            elif not chosen <= have[1]:
                total += rows.cost(file, chosen - have[1])
        return total

    def add(self, selection, rows):
        self.size += self.extra(selection, rows)
        for file, chosen in selection:
            have = self.content.get(file.id)
            self.content[file.id] = (file, chosen | have[1] if have else chosen)


def chunks(file, rows, limit, only=None):
    chosen, size = [], 0
    for index, (_, _, cost) in enumerate(rows.of(file)):
        if only is not None and index not in only:
            continue
        if chosen and size + cost > limit:
            yield frozenset(chosen)
            chosen, size = [], 0
        chosen.append(index)
        size += cost
    if chosen:
        yield frozenset(chosen)


def excerpt(file, rows, graph, words, room, around=()):
    """The parts of a large file that are named by the code being reviewed."""
    wanted = list(around)
    for name, line in graph.defined.get(file.id, {}).items():
        if name in words:
            wanted.append(line)
    by_line = rows.by_line(file)
    chosen, size = set(), 0
    for center in wanted[:40] + [1]:
        before, after = (40, 40) if center in around else (3, 40) if center != 1 else (0, 20)
        # Outwards from the line that matters, so padding above it cannot use up the room.
        for number in sorted(range(max(1, center - before), center + after + 1), key=lambda n: abs(n - center)):
            for index in by_line.get(number, ()):
                if index not in chosen:
                    cost = rows.of(file)[index][2]
                    if size + cost > room:
                        return frozenset(chosen)
                    chosen.add(index)
                    size += cost
    return frozenset(chosen)


def context(file_ids, graph, rows, room, anchor):
    """As many whole files as fit, in the order given, then excerpts of those that did not."""
    selection, large = [], []
    for key in file_ids:
        file = graph.by_id[key]
        head = header(file)
        # Cheap check first: do not build rows for a file that cannot fit.
        if head + len(file.plain) <= room:
            whole = rows.whole(file)
            cost = head + rows.cost(file, whole)
            if cost <= room:
                selection.append((file, whole))
                room -= cost
                continue
        large.append(file)
    if large and room > 2000:
        words = set(re.findall(r"[A-Za-z_]\w{3,}", anchor.plain[:200000]))
        for file in large[:6]:
            share = min(room, 16000) - header(file)
            if share < 1000:
                break
            chosen = excerpt(file, rows, graph, words, share)
            if chosen:
                selection.append((file, chosen))
                room -= header(file) + rows.cost(file, chosen)
    return selection


def place(packets, selection, rows, limit, maximum):
    best = None
    for packet in packets[-RECENT:]:
        extra = packet.extra(selection, rows)
        if packet.size + extra <= limit and (best is None or extra < best[0]):
            best = (extra, packet)
    if best:
        packet = best[1]
    elif len(packets) < maximum:
        packet = Packet(limit)
        packets.append(packet)
    else:
        return False
    packet.add(selection, rows)
    return True


def seeds(graph, flagged, mapped):
    """Alternate the three signals: a target that floods one of them cannot starve the others."""
    flagged = set(flagged)
    first = lambda key: graph.by_id[key].low_priority
    lists = (
        sorted([f.id for f in graph.files if f.path in flagged], key=first),
        sorted([key for key in mapped if key in graph.by_id], key=first),
        sorted(graph.entries, key=first),
    )
    return list(dict.fromkeys(key for group in zip_longest(*lists) for key in group if key is not None))


def plan(graph, rows, limit, maximum, flagged=(), mapped=(), guards=(), only=None):
    """Return (packets, files not fully included)."""
    packets, covered = [], {}
    eligible = [f for f in graph.files if any(line.strip() for line in f.lines)]
    wanted = {f.id for f in eligible}
    if only is not None:
        eligible = [f for f in eligible if f.id in only]  # others can still be sent as context
    chosen_ids = {f.id for f in eligible}
    tight = False

    def send(key, depth):
        nonlocal tight
        file = graph.by_id[key]
        if tight and all(p.size + header(file) + len(file.plain) > limit for p in packets[-RECENT:]):
            return
        related = [other for other in graph.feature(key, guards, depth) if other != key and other in wanted]
        missing = rows.whole(file) - covered.get(key, set()) if depth == 1 else rows.whole(file)
        for piece in chunks(file, rows, int(limit * 0.55), missing):
            room = limit - header(file) - rows.cost(file, piece)
            selection = [(file, piece)] + context(related, graph, rows, room, file)
            if not place(packets, selection, rows, limit, maximum):
                tight = True
                selection = [(file, piece)]  # at least the file itself
                if not place(packets, selection, rows, limit, maximum):
                    return
            for part, chosen in selection:
                covered.setdefault(part.id, set()).update(chosen)

    first = [key for key in seeds(graph, flagged, mapped) if key in chosen_ids]
    for key in first:
        send(key, 4)
    # Everything else, with its direct context, so coverage does not depend on the heuristics.
    for file in sorted(eligible, key=lambda f: (f.low_priority, f.kind in DOCS)):
        have = covered.get(file.id)
        if have is None or len(have) < len(rows.of(file)):
            send(file.id, 1)
    omitted = [f for f in eligible
               if f.id not in covered or len(covered[f.id]) < len(rows.of(f)) or f.id in rows.truncated]
    return packets, omitted
