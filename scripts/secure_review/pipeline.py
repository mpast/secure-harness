"""Run the model passes in order, each behind its own approval, inside one request budget."""

from collections import Counter
from itertools import zip_longest

from . import external, incremental, planner, protocol, reviewer, sanitize, taxonomy
from .graph import Graph

ROUNDS = 2
CODE_SOURCES = ("model", "source", "semgrep")


def budget(total):
    """How many requests each pass may use. Verification also gets whatever is left over."""
    if total < 8:
        follow = 1 if total >= 5 else 0
        verify = 3 if total >= 6 else 0
        return {"map": 0, "review": max(1, total - follow - verify), "follow": follow, "verify": verify}
    mapping, follow = min(4, max(1, total // 10)), max(1, total // 10)
    verify = max(3, total // 5)
    return {"map": mapping, "review": total - mapping - follow - verify, "follow": follow, "verify": verify}


def merge(findings):
    """One entry per line and category. Nothing is lost: the strongest rating and every path is kept."""
    merged, order = {}, taxonomy.MODEL_SEVERITIES
    for finding in findings:
        key = reviewer.claim_key(finding)
        if key not in merged:
            merged[key] = dict(finding, related=list(finding["related"]))
            continue
        kept = merged[key]
        for step in finding["related"]:
            if step not in kept["related"] and len(kept["related"]) < 24:
                kept["related"].append(step)
        if finding["detail"] not in kept["detail"]:
            kept["detail"] = "%s / %s" % (kept["detail"][:1500], finding["detail"][:1500])
        kept["severity"] = min(kept["severity"], finding["severity"], key=order.index)
        kept["confidence"] = min(kept["confidence"], finding["confidence"], key=taxonomy.CONFIDENCE.index)
    return list(merged.values())


def verification(cast, open_facts):
    """What a finding records about its votes."""
    result = {"status": reviewer.label(cast)}
    for lens in protocol.LENSES:
        result[lens] = cast.get(lens, "none")
    if open_facts and result["status"] == "uncertain":
        result["needs"] = open_facts
    return result


class Pipeline:
    def __init__(self, run, gate, provider, model, total, threat=None, since=None):
        self.run, self.gate, self.provider, self.model = run, gate, provider, model
        self.threat = threat  # (text, SHA-256) written by the person, or None
        self.since = since  # (run id, baseline) of an earlier review, or None
        self.only = None
        self.files = run.result.snapshot.files
        self.total, self.left, self.share = total, total, budget(total)
        self.graph, self.rows = Graph(self.files), planner.Rows()
        self.flagged = list(dict.fromkeys(
            f["path"] for f in run.findings if f["severity"] in ("critical", "high")))
        self.mapped, self.guards, self.found, self.reviewed = {}, [], [], []
        self.status, self.reasons = [], set()

    def send(self, check, purpose, batches, files, names=0, note=None):
        """Return the replies, or None if it was not approved."""
        where = "your local Ollama server" if self.provider == "local" else self.provider
        summary = "Sends redacted source of %d files to %s, model %s." % (len(files), where, self.model)
        if names:
            summary += " Also the names of %d nearby files." % names
        shown = [summary, "Redaction is best effort. Inspect the exact body if the code is confidential.",
                 "Run budget: %d of %d requests left before this call." % (self.left, self.total)]
        if self.provider == "anthropic":
            shown.append("On a safety refusal Anthropic may retry on another Claude model (fallbacks=default).")
        if note:
            shown.append(note)
        shown += ["- " + sanitize.for_report(file.path, 160) for file in files]
        bodies = tuple(batch.body for batch in batches)
        plan = external.Plan(self.provider, protocol.PATHS[self.provider], bodies, purpose, tuple(shown),
                             estimate=protocol.estimate(self.provider, self.model, bodies)
                           + protocol.ceiling(self.provider, self.model, self.left))
        replies = self.run.call(self.gate, check, plan)
        if replies is not None:
            self.left -= len(batches)
        return replies

    def gap(self, files, reason):
        self.run.gaps += [(file.path, reason) for file in files]

    def map(self):
        if self.since:
            return self.run.cover("map", "skipped", "incremental review")
        maximum = min(self.share["map"], self.left - 1)
        size = sum(len(file.plain) for file in self.graph.files)
        if maximum < 1 or size < protocol.BATCH_BYTES[self.provider] // 2:
            detail = "budget too small" if maximum < 1 else "small enough to review whole"
            return self.run.cover("map", "skipped", detail)
        batches = reviewer.map_batches(self.graph, self.provider, self.model, maximum, self.flagged)
        if not batches:
            return self.run.cover("map", "skipped", "nothing to map")
        files = [self.graph.by_id[key] for key in dict.fromkeys(k for batch in batches for k in batch.ids)]
        replies = self.send("map", "map entry points and trust boundaries (outlines only)", batches, files)
        if replies is None:
            return
        good, doubtful = 0, False
        for batch, (body, error) in zip(batches, replies):
            try:
                if error:
                    raise reviewer.InvalidReply(error)
                entries, guards = reviewer.parse_map(self.provider, batch, body)
            except reviewer.InvalidReply:
                continue
            good += 1
            doubtful = doubtful or batch.manipulated
            self.mapped.update(entries)
            self.guards += guards
        self.run.boundaries = [{"path": self.graph.by_id[key].path, "boundary": value} for key, value in self.mapped.items()]
        complete = good == len(batches) and len(files) == len(self.graph.files) and not doubtful
        self.run.cover("map", "complete" if complete else "partial" if good else "failed",
                       "%d entry points, %d guards, %d of %d files outlined; offline signals always kept"
                       % (len(self.mapped), len(self.guards), len(files), len(self.graph.files)))

    def read(self, batches, replies):
        """Collect findings and requests for files from one review or follow-up pass."""
        good, doubtful, needs = 0, False, []
        for batch, (body, error) in zip(batches, replies):
            try:
                if error:
                    raise reviewer.InvalidReply(error)
                found, wanted = reviewer.parse_reply(self.provider, batch, body)
            except reviewer.InvalidReply as problem:
                self.reasons.add(str(problem))
                self.gap([part[0] for part in batch.parts.values()], "model review failed: %s" % problem)
                continue
            good += 1
            self.reviewed.append(batch)  # only a valid reply counts as having seen these files
            self.found += found
            needs += wanted
            if batch.manipulated:
                doubtful = True
                self.reasons.add("code tried to influence the reviewer, so absence of findings is unreliable")
                self.gap([part[0] for part in batch.parts.values()], "model saw manipulation text in this request")
        return good, doubtful, needs

    def review(self):
        maximum = self.share["review"] + (self.share["map"] if not self.mapped else 0)
        maximum = min(self.left, maximum)
        scope = []
        if self.since:
            name, baseline = self.since
            self.only, changed, guard = incremental.select(self.graph, baseline)
            scope = ["incremental since %s: %d files changed or not yet reviewed, %d selected%s"
                     % (name, len(changed), len(self.only), " (an access guard changed, so all)" if guard else "")]
            if not self.only:
                self.run.cover("model", "partial", scope[0])
                return None
        batches, omitted = reviewer.build(self.files, self.provider, self.model, maximum, self.flagged,
                                          list(self.mapped), self.guards, self.graph, self.rows, self.only)
        self.gap(omitted, "model request budget reached")
        if not batches:
            self.run.cover("model", "skipped", "nothing to review")
            return None
        files = list({key: part[0] for batch in batches for key, part in batch.parts.items()}.values())
        names = len({key for batch in batches for key in batch.available})
        replies = self.send("model", "AI review by feature, with no tools", batches, files, names)
        if replies is None:
            return None
        good, doubtful, needs = self.read(batches, replies)
        if not good:
            status = "failed"
        elif self.since or omitted or doubtful or good < len(batches) or self.run.result.snapshot.skipped:
            status = "partial"
        else:
            status = "complete"
        detail = "%d of %d requests valid, %d files not fully sent" % (good, len(batches), len(omitted))
        self.run.cover("model", status, "; ".join(scope + [detail] + sorted(self.reasons)))
        return needs

    def together(self, needed, requester):
        for batch in self.reviewed:
            part = batch.parts.get(needed)
            if part and requester in batch.parts:
                if all(number in part[1] for number, line in enumerate(part[0].lines, 1) if line.strip()):
                    return True
        return False

    def follow(self, needs):
        status, rounds, asked, sent, unmet_total, tried = "complete", 0, 0, 0, 0, set()
        while True:
            pairs = [p for p in dict.fromkeys(needs) if p not in tried and not self.together(*p)]
            if not pairs:
                break
            tried.update(pairs)
            asked += len(pairs)
            room = min(self.left, self.share["follow"] - sent)
            if rounds >= ROUNDS or room < 1:
                status = "partial"
                unmet_total += len(pairs)
                self.gap([self.graph.by_id[p[0]] for p in pairs], "model asked for this file; budget reached")
                break
            batches, unmet = reviewer.follow_up(self.graph, self.rows, pairs, self.provider, self.model, room)
            if unmet:
                status = "partial"
                unmet_total += len(unmet)
                self.gap([self.graph.by_id[p[0]] for p in unmet], "model asked for this file; did not fit")
            if not batches:
                break
            rounds += 1
            files = list({key: part[0] for batch in batches for key, part in batch.parts.items()}.values())
            replies = self.send("follow-up-%d" % rounds, "send files the model asked for", batches, files,
                                len({key for batch in batches for key in batch.available}))
            if replies is None:
                self.gap([self.graph.by_id[p[0]] for p in pairs], "model asked for this file; not approved")
                return
            sent += len(batches)
            good, doubtful, needs = self.read(batches, replies)
            short = [p for p in pairs if p not in unmet and not self.together(*p)]
            if short:
                status = "partial"
                unmet_total += len(short)
                self.gap([self.graph.by_id[p[0]] for p in short], "model asked for this file; not sent whole, or the reply failed")
            if doubtful or good < len(batches):
                status = "partial" if good else "failed"
        if not asked:
            return self.run.cover("follow-up", "skipped", "the model asked for no other files")
        self.run.cover("follow-up", status, "%d file requests, %d requests sent, %d unmet" % (asked, sent, unmet_total))

    def candidates(self):
        """Findings worth verifying, most severe first."""
        chosen = [f for f in self.run.findings if f["source"] in CODE_SOURCES
                  and (f["source"] == "model" or f["severity"] in ("critical", "high"))]
        ranking = tuple(taxonomy.SEVERITY)
        chosen.sort(key=lambda f: ranking.index(f["severity"]))
        # Alternate, starting with the model's, so a flood of rule matches cannot use up the budget.
        ours = [f for f in chosen if f["source"] != "model"]
        theirs = [f for f in chosen if f["source"] == "model"]
        return [f for pair in zip_longest(theirs, ours) for f in pair if f is not None]

    def verify(self):
        candidates = self.candidates()
        if not candidates:
            return self.run.cover("verify", "skipped", "no code findings to verify")
        groups = self.left // len(protocol.LENSES)
        if groups < 1:
            return self.run.cover("verify", "skipped", "budget reached")
        text, digest = self.threat or (None, None)
        batches, left = reviewer.verify_batches(self.graph, self.rows, candidates, self.provider, self.model, groups, text)
        flat = [(lens, batch) for lens, group in batches.items() for batch in group]
        if not flat:
            return self.run.cover("verify", "skipped", "findings did not fit a request")
        files = list({key: part[0] for _, batch in flat for key, part in batch.parts.items()}.values())
        note = digest and "Also sends your threat model (SHA-256 %s) in the reachability and impact requests." % digest
        replies = self.send("verify", "three independent checks; findings are labelled, never removed",
                            [batch for _, batch in flat], files, note=note)
        if replies is None:
            return
        votes, needs, good = self.count_votes(flat, replies)
        for finding in candidates:
            key = reviewer.claim_key(finding)
            finding["verification"] = verification(votes.get(key, {}), needs.get(key))
        tally = Counter(f["verification"]["status"] for f in candidates)
        status = "failed" if not good else "partial" if left or good < len(flat) else "complete"
        detail = ", ".join("%s=%d" % pair for pair in sorted(tally.items()))
        if digest and good:
            self.run.meta["threat-model-sha256"] = digest
            detail += "; reachability and impact judged with your threat model"
        self.run.cover("verify", status, detail)

    def count_votes(self, flat, replies):
        """Return (votes by finding, missing facts by finding, number of valid replies)."""
        votes, needs, good = {}, {}, 0
        for (lens, batch), (body, error) in zip(flat, replies):
            try:
                if error:
                    raise reviewer.InvalidReply(error)
                wanted = {}
                verdicts = reviewer.parse_votes(self.provider, batch, body, wanted)
            except reviewer.InvalidReply:
                continue
            good += 1
            for key, verdict in verdicts.items():
                votes.setdefault(key, {})[lens] = verdict
            for key, (fact, path, line) in wanted.items():
                needs.setdefault(key, []).append({"lens": lens, "fact": fact, "path": path, "line": line})
        return votes, needs, good

    def execute(self):
        self.map()
        needs = self.review()
        try:
            if needs is not None:
                self.follow(needs)
        finally:
            # Keep what was found, even if a later pass is interrupted.
            self.found = merge(self.found)
            self.run.findings += self.found
        try:
            if needs is not None:
                self.verify()
        finally:
            self.keep()

    def keep(self):
        """Add findings carried from the earlier run, and record what this run has now covered."""
        reviewed = incremental.seen_whole(self.graph, self.reviewed)
        earlier = self.since[1] if self.since else None
        if earlier:
            have = {reviewer.claim_key(f) for f in self.run.findings if f["source"] == "model"}
            old = [f for f in incremental.carried(self.graph, earlier, reviewed) if reviewer.claim_key(f) not in have]
            self.run.findings += old
            self.run.cover("carried", "complete", "%d findings carried from %s, not re-checked" % (len(old), self.since[0]))
        if reviewed or earlier:
            self.run.baseline = incremental.record(self.graph, reviewed, self.run.findings, earlier)
