"""Command line. Offline commands never use the network; review and probe need a person."""

import argparse
import datetime
import json
import os
import re
import secrets
import shutil
import sys
from collections import Counter
from pathlib import Path

from . import advisories, checks, config_rules, dependencies, external, intake, pipeline, probe, protocol, report
from . import runs, sanitize, secret_scan, source_rules, taxonomy, threat_model

HARNESS = Path(__file__).resolve().parents[2]
AGENT_MARKERS = (
    "SECURE_REVIEW_AGENT", "CLAUDECODE", "CODEX_SANDBOX", "CODEX_THREAD_ID", "CODEX_CI",
    "OPENCODE", "CURSOR_AGENT", "COPILOT_CLI", "COPILOT_AGENT_SESSION_ID", "JUNIE_SESSION_ID",
)
OFFLINE = {
    "scan": (checks.LANES, "all offline checks"),
    "secrets": (("secrets", "history"), "find secrets in files, binaries, archives and git history"),
    "source": (("source", "semgrep"), "source code checks"),
    "config": (("config",), "configuration, CI, infrastructure and auto-run files"),
}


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


class Run:
    """One report directory, plus the only route to the approval gate."""

    def __init__(self, state, result=None):
        self.result = result
        self.findings = result.findings if result else []
        self.gaps = result.gaps if result else []
        self.coverage = result.coverage if result else []
        self.meta = {"snapshot-sha256": result.snapshot.digest} if result else {}
        self.boundaries = []
        self.baseline = None  # what a model review covered, for a later --since
        for directory in (state, state / "runs"):
            if directory.is_symlink():
                raise intake.UnsafeTarget("the report directory must not be a symbolic link")
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            directory.chmod(0o700)
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        self.directory = state / "runs" / ("%s-%s" % (stamp, secrets.token_hex(4)))
        self.directory.mkdir(mode=0o700)

    def cover(self, check, status, detail):
        self.coverage.append({"check": check, "status": status, "detail": detail})

    def call(self, gate, check, plan):
        for body in plan.bodies:
            # Compared on decoded strings, so escaping cannot hide or invent a match.
            if body and sanitize.has_secret(decoded(body)):
                self.cover(check, "failed", "blocked: payload still looked like it held a secret")
                return None
        folder = self.directory / "outbound" / check
        folder.mkdir(mode=0o700, parents=True)
        for number, body in enumerate(plan.bodies, 1):
            report.private_file(folder / ("%03d.json" % number), body)
        approved = False
        try:
            approved = gate.approve(plan, str(folder))
        finally:
            if not approved:
                shutil.rmtree(str(folder))  # no reason to keep a copy of the code
        if not approved:
            self.cover(check, "skipped", "not approved; nothing sent")
            return None
        gate.terminal.write("Sending; this can take a few minutes.")
        return gate.send(plan)

    def finish(self, expected=()):
        done = {item["check"] for item in self.coverage}
        for check in expected:
            if check not in done:
                self.cover(check, "skipped", "not requested or not reached")
        self.meta["run"] = self.directory.name
        lines = {f.path: f.lines for f in self.result.snapshot.files} if self.result else {}
        if self.baseline:
            runs.save_baseline(self.directory, self.baseline)
        return report.write(self.directory, self.meta, self.coverage, self.findings, self.gaps, self.boundaries, lines)


def decoded(body):
    value = json.loads(body)
    # Message content is JSON inside JSON.
    for message in value.get("messages", []) if isinstance(value, dict) else []:
        try:
            message["content"] = json.loads(message["content"])
        except (ValueError, TypeError):
            pass
    return value


def lookup(run, gate, service, packages, parse_gaps, include_unknown, organisation=None):
    eligible = [p for p in packages if p.public or include_unknown]
    sending = eligible[:advisories.MAX_PACKAGES]
    held_back = len(packages) - len(sending)
    if not sending:
        return run.cover(service, "skipped", "no shareable packages; %d held back" % held_back)
    if service == "osv":
        path, bodies, parse = "/v1/querybatch", advisories.osv_bodies(sending), advisories.parse_osv
    else:
        path, bodies, parse = advisories.socket_path(organisation), advisories.socket_bodies(sending), advisories.parse_socket
    shown = ["Sends only these %d package coordinates; no source or manifests. %d held back." % (len(sending), held_back)]
    if include_unknown:
        shown.append("WARNING: includes packages of unknown origin; private package names may be disclosed.")
    shown += ["- %s %s@%s" % p[:3] for p in sending]
    replies = run.call(gate, service, external.Plan(service, path, bodies, "dependency advisory lookup", tuple(shown)))
    if replies is None:
        return
    answered, all_complete = 0, not held_back and not parse_gaps
    for group, (body, error) in zip(advisories.split(sending), replies):
        complete, found = (False, []) if error else parse(group, body)
        run.findings += found
        answered += bool(complete or found)
        all_complete = all_complete and complete
    status = "complete" if all_complete else "partial" if answered else "failed"
    run.cover(service, status, "%d sent, %d held back" % (len(sending), held_back))


def finding_options(command):
    output = command.add_mutually_exclusive_group()
    output.add_argument("--show-findings", action="store_true", help="list finding IDs and fixed labels, safe for agents")
    output.add_argument("--show-finding-details", action="store_true",
                        help="list findings with escaped locations (interactive human terminal only)")


def arguments(argv):
    parser = argparse.ArgumentParser(prog="secure-review", allow_abbrev=False,
                                     description="Advisory, static security review of untrusted code.")
    commands = parser.add_subparsers(dest="command")
    commands.required = True
    texts = [(name, text) for name, (_, text) in OFFLINE.items()] + [("review", "offline checks plus calls you approve")]
    for name, text in texts:
        command = commands.add_parser(name, help=text, allow_abbrev=False)
        command.add_argument("target", help="absolute path to the code")
        finding_options(command)
        if name in ("scan", "source", "review"):
            command.add_argument("--no-semgrep", action="store_true")
        if name == "review":
            command.add_argument("--model", choices=sorted(protocol.PATHS))
            command.add_argument("--model-id")
            command.add_argument("--max-requests", type=int, default=40,
                                 help="limit across map, review, follow-up and verify (default 40)")
            command.add_argument("--osv", action="store_true")
            command.add_argument("--socket", metavar="ORG")
            command.add_argument("--include-unknown-packages", action="store_true")
            command.add_argument("--threat-model", metavar="FILE",
                                 help="your own threat model, outside the target; informs the verify pass")
            command.add_argument("--since", metavar="RUN",
                                 help="send the model only what changed since this earlier review")
    command = commands.add_parser("merge", help="combine runs that read identical files", allow_abbrev=False)
    command.add_argument("runs", nargs="+", help="two or more run IDs")
    command = commands.add_parser("compare", help="compare two saved runs, using fixed labels", allow_abbrev=False)
    command.add_argument("old", help="run ID from before the change")
    command.add_argument("new", help="run ID from after the change")
    command = commands.add_parser("probe", help="approved authorization check of your own local app", allow_abbrev=False)
    command.add_argument("url")
    command.add_argument("--own-app", action="store_true", required=True, help="you own and trust the running application")
    command.add_argument("--header", choices=("Authorization", "Cookie"), default="Authorization")
    finding_options(command)
    options = parser.parse_args(argv)
    if options.command == "probe":
        try:
            options.plan = probe.plan(options.url, options.header)
        except probe.InvalidTarget as error:
            parser.error(str(error))
    if options.command == "review":
        if not (options.model or options.osv or options.socket):
            parser.error("choose --model, --osv or --socket, or use scan for an offline run")
        if options.threat_model and not options.model:
            parser.error("--threat-model needs --model")
        if options.since and not options.model:
            parser.error("--since needs --model")
        if options.socket and not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", options.socket):
            parser.error("invalid Socket organisation")
        if not 1 <= options.max_requests <= 100:
            parser.error("--max-requests must be between 1 and 100")
        if options.model:
            options.model_id = options.model_id or protocol.DEFAULT_MODELS.get(options.model)
            try:
                protocol.check_model(options.model, options.model_id)
            except ValueError as error:
                parser.error(str(error))
    return options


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


def merge(state, names):
    """Write a new run holding everything the given runs reported. Prints only fixed words and counts."""
    documents = [runs.load(state, name) for name in names]
    runs.check_mergeable(names, documents)
    findings, coverage, gaps, boundaries = runs.merge(documents)
    combined = Run(state)
    meta = {"snapshot-sha256": documents[0]["meta"]["snapshot-sha256"], "merged-runs": len(names),
            "run": combined.directory.name}
    baseline = runs.merge_baselines(state, names)
    if baseline:
        runs.save_baseline(combined.directory, baseline)
    report.write(combined.directory, meta, coverage, findings, gaps, boundaries)
    combined.findings, combined.coverage, combined.gaps = findings, coverage, gaps
    summary(combined)
    everywhere = sum(f["seen_in"] == len(names) for f in findings)
    print("In all %d runs: %d. In only some: %d." % (len(names), everywhere, len(findings) - everywhere))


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


def main(argv=None, environ=None, terminal=None):
    options = arguments(argv)
    environ = os.environ if environ is None else environ
    os.umask(0o077)
    is_agent = any(environ.get(name) for name in AGENT_MARKERS)
    run = gate = None
    if options.command in ("compare", "merge"):
        try:
            state = Path(environ["HOME"]) / ".secure-review"
            if options.command == "merge":
                merge(state, options.runs)
            else:
                compare(runs.load(state, options.old), runs.load(state, options.new))
        except intake.UnsafeTarget as error:
            print("Refused: %s" % error, file=sys.stderr)
            return 2
        except Exception as error:
            print("Failed: internal error (%s)." % type(error).__name__, file=sys.stderr)
            return 2
        return 0
    try:
        if options.show_finding_details and (is_agent or not sys.stdout.isatty()):
            raise external.Refused("finding details need a person at an interactive terminal; use --show-findings for fixed labels")
        state = Path(environ["HOME"]) / ".secure-review"
        if options.command in ("review", "probe"):
            if is_agent:
                raise external.Refused("%s must be started by a person in their own terminal, not by an agent" % options.command)
            gate = external.Gate(terminal or external.Terminal())
        if options.command == "probe":
            run = Run(state)
            replies = run.call(gate, "runtime", options.plan)
            if replies is not None:
                status, detail, found = probe.judge(replies, "runtime:%d%s" % (options.plan.port, options.plan.path))
                run.findings += found
                run.cover("runtime", status, detail)
        else:
            target = intake.check_target(options.target, HARNESS, state, Path(environ["HOME"]))
            started_in = environ.get("SECURE_REVIEW_CWD")
            if is_agent and started_in and os.path.exists(started_in) and intake.contains(target, Path(started_in).resolve()):
                raise external.Refused("an agent is running inside the target; open the harness in the agent instead")
            threat = None
            if getattr(options, "threat_model", None):
                threat = threat_model.load(options.threat_model, target, state)
            since = None
            if getattr(options, "since", None):
                since = options.since, runs.baseline(state, options.since)
            lanes = OFFLINE.get(options.command, OFFLINE["scan"])[0]
            if getattr(options, "no_semgrep", False):
                lanes = tuple(lane for lane in lanes if lane != "semgrep")
            run = Run(state, checks.run(target, lanes))
            expected = ()
            if options.command in ("scan", "review"):
                packages, parse_gaps = dependencies.collect(run.result.snapshot)
                run.gaps += parse_gaps
                run.cover("lockfiles", "partial" if parse_gaps else "complete", "%d packages parsed" % len(packages))
                expected = ("map", "model", "follow-up", "verify", "osv", "socket")
            if gate:
                if options.model:
                    pipeline.Pipeline(run, gate, options.model, options.model_id, options.max_requests,
                                      threat, since).execute()
                for service, wanted in (("osv", options.osv), ("socket", options.socket)):
                    if wanted:
                        lookup(run, gate, service, packages, parse_gaps, options.include_unknown_packages, options.socket)
            run.cover("runtime", "skipped", "third-party code is never executed")
        findings = run.finish(() if options.command == "probe" else expected)
    except (external.Refused, intake.UnsafeTarget) as error:
        print("Refused: %s" % error, file=sys.stderr)
        return 2
    except (KeyboardInterrupt, Exception) as error:
        interrupted = isinstance(error, KeyboardInterrupt)
        # A traceback could print target-controlled text into an agent's context.
        print("Cancelled." if interrupted else "Failed: internal error (%s)." % type(error).__name__, file=sys.stderr)
        if run and not (run.directory / "findings.json").exists():
            run.cover("run", "failed", "cancelled" if interrupted else "internal error")
            run.finish()
            print("A partial report was saved: %s" % run.directory.name, file=sys.stderr)
        return 130 if interrupted else 2
    finally:
        if gate:
            gate.forget()
    summary(run)
    if options.show_findings or options.show_finding_details:
        show_findings(findings, len(run.findings), options.show_finding_details)
    return 0
