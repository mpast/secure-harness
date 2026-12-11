"""The only module that starts a process: Semgrep inside a deny-by-default sandbox."""

import hashlib
import json
import os
import shutil
import signal
import subprocess
import tempfile
from pathlib import Path

from .rules import DIGEST

SANDBOX = "/usr/bin/sandbox-exec"
# Never resolved through PATH.
SEMGREP = "/opt/homebrew/opt/semgrep/bin/semgrep"
CA_FILE = "/private/etc/ssl/cert.pem"
MAX_OUTPUT = 20 * 1024 * 1024
# file kind (from extension, shebang or content): extension Semgrep understands
EXTENSIONS = {
    ".py": ".py", ".pyw": ".py", ".js": ".js", ".jsx": ".jsx", ".mjs": ".js", ".cjs": ".js", ".ts": ".ts", ".mts": ".ts",
    ".cts": ".ts", ".tsx": ".tsx", ".go": ".go", ".rb": ".rb", ".php": ".php", ".phtml": ".php", ".java": ".java", ".kt": ".kt",
}
MAX_SCANNED = 1000000

# No network rules and no mach-lookup beyond system.sb: nothing can be sent, and
# LaunchServices cannot be used to start a process outside the sandbox.
PROFILE = """(version 1)
(deny default)
(import "system.sb")
(deny network*)
(allow process-fork)
(allow signal (target self))
(allow sysctl-read)
(allow file-read-metadata)
(allow file-read*
  (literal "/") (literal "/usr/bin/uname")
  (subpath "/System") (subpath "/usr/lib") (subpath "/usr/share")
  (subpath "/opt/homebrew/Cellar") (subpath "/opt/homebrew/opt") (subpath "/opt/homebrew/lib")
  (subpath "/private/etc/ssl")
  (subpath "/opt/homebrew/etc/openssl@3") (subpath "/opt/homebrew/etc/ca-certificates")
  (subpath (param "WORK")))
(allow process-exec
  (literal "/usr/bin/uname")
  (subpath "/opt/homebrew/Cellar/semgrep")
  (subpath "/opt/homebrew/opt/semgrep")
  (regex #"^/opt/homebrew/Cellar/python@3")
  (regex #"^/opt/homebrew/opt/python@3"))
(allow file-write* (subpath (param "WORK")))
(allow file-write-data (literal "/dev/null"))
"""


def available():
    return os.access(SANDBOX, os.X_OK) and os.access(SEMGREP, os.X_OK)


def sandboxed(work, command, timeout, cwd):
    environment = {
        "HOME": str(work / "home"),
        "TMPDIR": str(work / "home"),
        "PATH": str(work / "bin"),
        "SSL_CERT_FILE": str(work / "home" / "ca.pem"),
        "LANG": "en_US.UTF-8",
    }
    process = subprocess.Popen(
        [SANDBOX, "-D", "WORK=%s" % work, "-p", PROFILE] + command,
        cwd=str(cwd), env=environment, stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
    )
    try:
        return process.wait(timeout)
    finally:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except OSError:
            pass
        process.wait()


def scan(files, rules, rule_ids):
    """Return (status, detail, findings). Never raises for hostile input."""
    selected, oversized = {}, 0
    for file in files:
        if file.kind not in EXTENSIONS:
            continue
        if len(file.text) > MAX_SCANNED:
            oversized += 1
            continue
        selected[file.id + EXTENSIONS[file.kind]] = file
    if not selected:
        if oversized:
            return "partial", "%d files too large for Semgrep; bundled source rules still ran" % oversized, []
        return "skipped", "no supported source files", []
    if not available():
        return "skipped", "Semgrep or the macOS sandbox is unavailable; refusing to run unsandboxed", []
    ruleset = Path(rules).read_bytes()
    if hashlib.sha256(ruleset).hexdigest() != DIGEST:
        return "failed", "ruleset does not match its pinned SHA-256", []

    with tempfile.TemporaryDirectory(prefix="secure-review-") as directory:
        work = Path(directory).resolve()
        for name in ("src", "home", "bin"):
            (work / name).mkdir()
        # Semgrep needs these two at startup even with networking denied.
        os.symlink("/usr/bin/uname", str(work / "bin" / "uname"))
        shutil.copyfile(CA_FILE, str(work / "home" / "ca.pem"))
        (work / "rules.yml").write_bytes(ruleset)
        # Generated names and an empty ignore file: the target cannot configure the scan.
        (work / "src" / ".semgrepignore").write_bytes(b"")
        for name, file in selected.items():
            (work / "src" / name).write_bytes(file.text.replace("\0", " ").encode("utf-8", "replace"))
        output = work / "result.json"
        command = [
            SEMGREP, "scan", "--config", str(work / "rules.yml"), "--metrics=off",
            "--disable-version-check", "--disable-nosem", "--no-git-ignore",
            "--jobs", "2", "--json", "--output", str(output), ".",
        ]
        try:
            code = sandboxed(work, command, 240, work / "src")
            descriptor = os.open(str(output), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(descriptor, "rb") as handle:
                data = handle.read(MAX_OUTPUT + 1)
            if code not in (0, 1) or len(data) > MAX_OUTPUT:
                return "failed", "Semgrep did not complete", []
            result = json.loads(data)
            scanned = {os.path.basename(path) for path in result["paths"]["scanned"]}
            findings = []
            for item in result["results"]:
                file = selected.get(os.path.basename(item["path"]))
                rule = item["check_id"].rsplit(".", 1)[-1]
                line = item["start"]["line"]
                if file and rule in rule_ids and type(line) is int and 1 <= line <= file.text.count("\n") + 2:
                    findings.append((file, line, rule))
            missing = len(set(selected) - scanned) + oversized
            errors = len(result.get("errors", []))
        except Exception:  # hostile input can make the scanner fail in any way
            return "failed", "Semgrep failed or returned unreadable output", []
    if missing or errors:
        return "partial", "%d files not scanned, %d analysis errors" % (missing, errors), findings
    return "complete", "%d files, bundled rules only" % len(selected), findings
