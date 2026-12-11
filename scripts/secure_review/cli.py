"""Command line. Offline commands never use the network; review and probe need a person."""

import argparse
import datetime
import json
import os
import re
import secrets
import shutil
import sys
from pathlib import Path

from . import advisories, checks, dependencies, external, intake, pipeline, probe, protocol, report, runs, sanitize
from . import threat_model
from .console import compare, show_findings, summary

HARNESS = Path(__file__).resolve().parents[2]
AGENT_MARKERS = (
    "SECURE_REVIEW_AGENT", "CLAUDECODE", "CODEX_SANDBOX", "CODEX_THREAD_ID", "CODEX_CI",
    "OPENCODE", "CURSOR_AGENT", "COPILOT_CLI", "COPILOT_AGENT_SESSION_ID", "JUNIE_SESSION_ID",
    "PI_SESSION_ID", "OMPCODE",
)
OFFLINE = {
    "scan": (checks.LANES, "all offline checks"),
    "secrets": (("secrets", "history"), "find secrets in files, binaries, archives and git history"),
    "source": (("source", "semgrep"), "source code checks"),
    "config": (("config",), "configuration, CI, infrastructure and auto-run files"),
}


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


def merge(state, names):
    """Write a new run holding everything the given runs reported."""
    documents = runs.load_mergeable(state, names)
    combined = Run(state)
    combined.findings, combined.coverage, combined.gaps = runs.write_merged(state, names, documents, combined.directory)
    summary(combined)
    everywhere = sum(f["seen_in"] == len(names) for f in combined.findings)
    print("In all %d runs: %d. In only some: %d." % (len(names), everywhere, len(combined.findings) - everywhere))


def use_saved_runs(options, environ):
    """The commands that only read earlier reports. Return the exit status."""
    state = Path(environ["HOME"]) / ".secure-review"
    try:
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


def main(argv=None, environ=None, terminal=None):
    options = arguments(argv)
    environ = os.environ if environ is None else environ
    os.umask(0o077)
    is_agent = any(environ.get(name) for name in AGENT_MARKERS)
    if options.command in ("compare", "merge"):
        return use_saved_runs(options, environ)
    run = gate = None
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
