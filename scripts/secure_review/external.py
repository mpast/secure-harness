"""The only module with network access. Nothing is sent without a person's approval."""

import getpass
import hashlib
import http.client
import json
import os
import re
import secrets
import ssl
import termios
import time
import warnings
from dataclasses import dataclass

MAX_RESPONSE = 10 * 1024 * 1024
DEADLINE = 600
SOCKET_PATH = re.compile(r"/v0/orgs/[a-z0-9][a-z0-9_-]{0,63}/purl\?alerts=true&purlErrors=true&poll=true&timeoutSec=120")
APP_PATH = re.compile(r"/(?!/)[A-Za-z0-9._~/?&=%:@,+-]{0,500}")
# service: (scheme, host, port, allowed path, key header, key prefix). Port None means chosen by the plan.
SERVICES = {
    "anthropic": ("https", "api.anthropic.com", 443, "/v1/messages", "x-api-key", ""),
    "openai": ("https", "api.openai.com", 443, "/v1/chat/completions", "authorization", "Bearer "),
    "osv": ("https", "api.osv.dev", 443, "/v1/querybatch", None, ""),
    "socket": ("https", "api.socket.dev", 443, SOCKET_PATH, "authorization", "Bearer "),
    "local": ("http", "127.0.0.1", 11434, "/api/chat", None, ""),
    "app": ("http", "127.0.0.1", None, APP_PATH, None, ""),
}
EXTRA_HEADERS = {
    "anthropic": (("anthropic-version", "2026-10-21"), ("anthropic-beta", "server-side-fallback-2026-07-01")),
}
# The runtime probe: who asks, in order.
PROBE = ("owner", "other user", "anonymous")


class Refused(Exception):
    pass


class CallFailed(Exception):
    pass


@dataclass(frozen=True)
class Plan:
    service: str
    path: str
    bodies: tuple
    purpose: str
    shown: tuple = ()
    port: int = 0
    header: str = "Authorization"
    estimate: str = ""

    def digest(self):
        value = hashlib.sha256()
        for part in (self.service, self.path, str(self.port), self.header,
                     repr(SERVICES.get(self.service)), repr(EXTRA_HEADERS.get(self.service))):
            value.update(part.encode() + b"\0")
        for body in self.bodies:
            value.update(hashlib.sha256(body).digest())
        return value.hexdigest()


def check(plan):
    if plan.service not in SERVICES:
        raise Refused("unknown service")
    _, _, port, allowed, _, _ = SERVICES[plan.service]
    if not (plan.path == allowed if isinstance(allowed, str) else allowed.fullmatch(plan.path)):
        raise Refused("path is not allowlisted")
    if port is None:
        if type(plan.port) is not int or not 1 <= plan.port <= 65535 or plan.header not in ("Authorization", "Cookie"):
            raise Refused("invalid probe destination")
    elif plan.port:
        raise Refused("this service has a fixed port")
    if not plan.bodies or not all(type(body) is bytes for body in plan.bodies):
        raise Refused("payload must be immutable bytes")


class Terminal:
    """Talks to the controlling terminal, so piped input cannot answer a prompt."""

    def __init__(self):
        try:
            descriptor = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY)
        except OSError:
            raise Refused("external calls need a person at an interactive terminal")
        self.reader = os.fdopen(os.dup(descriptor), "r", encoding="utf-8", errors="replace")
        self.writer = os.fdopen(descriptor, "w", encoding="utf-8")

    def write(self, text):
        self.writer.write(text + "\n")
        self.writer.flush()

    def ask(self, prompt):
        termios.tcflush(self.reader.fileno(), termios.TCIFLUSH)  # discard typed-ahead or pasted input
        self.writer.write(prompt)
        self.writer.flush()
        return self.reader.readline().rstrip("\r\n")

    def secret(self, prompt):
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)  # never fall back to echoed input
            try:
                return getpass.getpass(prompt)
            except (getpass.GetPassWarning, EOFError):
                return ""


class Gate:
    def __init__(self, terminal):
        self.terminal = terminal
        self._approved = {}
        self._keys = {}  # in memory, for later approved calls to the same service in this run

    def forget(self):
        self._keys.clear()
        self._approved.clear()

    def approve(self, plan, payload_location):
        check(plan)
        scheme, host, port, _, key_header, prefix = SERVICES[plan.service]
        count = len(plan.bodies) + (plan.service == "local")
        code = secrets.token_hex(3)
        say = self.terminal.write
        # The destination goes last, so a long attacker-controlled list cannot scroll it away.
        say("\n--- Items to be sent ---")
        for line in plan.shown:
            say("  " + line)
        say("\n=== APPROVAL REQUIRED: EXTERNAL CALL ===")
        say("Destination : %s://%s:%d%s" % (scheme, host, port or plan.port, plan.path))
        if plan.service == "local":
            say("Also        : http://%s:%d/api/show first, with only the model name, to prove it is local" % (host, port))
        say("Purpose     : %s" % plan.purpose)
        say("Amount      : %d request(s), %d bytes" % (count, sum(map(len, plan.bodies))))
        if plan.estimate:
            say("Estimate    : %s" % plan.estimate)
        say("SHA-256     : %s" % plan.digest())
        say("Exact body  : %s" % payload_location)
        for line in plan.shown[:1]:
            say("Summary     : %s" % line)
        if self.terminal.ask("Type 'send %s' to approve, anything else to skip: " % code) != "send " + code:
            say("Skipped. Nothing was sent.")
            return False
        if plan.service == "app":
            labels = ["%s header for the %s test identity" % (plan.header, who) for who in PROBE[:2]]
        else:
            labels = ["%s API key" % plan.service] if key_header else []
        keys = []
        if plan.service != "app" and self._keys.get(plan.service):
            say("Using the key you entered earlier in this run.")
            keys, labels = list(self._keys[plan.service]), []
        for label in labels:
            key = self.terminal.secret("%s (hidden, never saved, forgotten when this run ends): " % label).strip()
            allowed = r"[ -~]{3,4000}" if plan.service == "app" else r"[!-~]{8,500}"
            if not re.fullmatch(allowed, key):
                say("No valid value. Nothing was sent.")
                return False
            keys.append(prefix + key)
        self._approved[plan.digest()] = keys
        if plan.service != "app":
            self._keys[plan.service] = list(keys)
        return True

    def send(self, plan):
        """Return one (body, error) per request. An approval works once."""
        check(plan)
        digest = plan.digest()
        if digest not in self._approved:
            raise Refused("this exact payload was not approved")
        keys = self._approved.pop(digest)
        if plan.service == "app":
            credentials = [(plan.header, key) for key in keys] + [None]
            return [self._safely(observe, plan.port, plan.path, credential) for credential in credentials]
        if plan.service == "local":
            try:
                require_local(plan.bodies[0])
            except CallFailed as error:
                return [(None, str(error)) for _ in plan.bodies]
        key = keys[0] if keys else ""
        return [self._safely(post, plan.service, plan.path, body, key) for body in plan.bodies]

    def _safely(self, function, *args):
        try:
            return function(*args), ""
        except CallFailed as error:
            return None, str(error)


def require_local(body):
    """An Ollama alias can point at a cloud model, so ask before any code is sent."""
    name = json.loads(body)["model"]
    try:
        details = json.loads(post("local", "/api/show", json.dumps({"model": name}).encode(), ""), parse_int=str)
        remote = details.get("remote_host") or details.get("remote_model")
        known = "details" in details or "modelfile" in details
    except (ValueError, AttributeError, TypeError, RecursionError):
        raise CallFailed("could not verify that the model is local")
    if remote:
        raise CallFailed("this model runs on a remote host; no code was sent")
    if not known:
        raise CallFailed("could not verify that the model is local")


def tls_context():
    # Built by hand: create_default_context honours SSLKEYLOGFILE.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    for bundle in ("/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt"):
        if os.path.exists(bundle):
            context.load_verify_locations(bundle)
            return context
    raise CallFailed("no system certificate bundle")


def _read(response):
    chunks, size, started = [], 0, time.monotonic()
    while True:
        chunk = response.read1(65536)
        if not chunk:
            return b"".join(chunks)
        size += len(chunk)
        if size > MAX_RESPONSE or time.monotonic() - started > DEADLINE:
            raise CallFailed("response limit exceeded")
        chunks.append(chunk)


def post(service, path, body, key):
    scheme, host, port, _, key_header, _ = SERVICES[service]
    if scheme == "https":
        connection = http.client.HTTPSConnection(host, port, timeout=DEADLINE, context=tls_context())
    else:
        connection = http.client.HTTPConnection(host, port, timeout=DEADLINE)
    headers = {"content-type": "application/json", "accept-encoding": "identity", "user-agent": "security-review"}
    headers.update(EXTRA_HEADERS.get(service, ()))
    if key_header:
        headers[key_header] = key
    try:
        # http.client ignores proxy variables and never follows redirects.
        connection.request("POST", path, body=body, headers=headers)
        response = connection.getresponse()
        if response.status != 200:
            # An error body is untrusted and could echo a key, so it is never read.
            raise CallFailed("HTTP %d" % response.status)
        return _read(response)
    except (OSError, http.client.HTTPException) as error:
        raise CallFailed("connection failed (%s)" % type(error).__name__)
    finally:
        connection.close()


def observe(port, path, credential):
    """GET on loopback. Returns only a status and a body hash: the content is hostile and may be private."""
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    try:
        connection.request("GET", path, headers=dict([credential] if credential else []))
        response = connection.getresponse()
        return response.status, hashlib.sha256(_read(response)).hexdigest()
    except (OSError, http.client.HTTPException, ValueError) as error:
        raise CallFailed("connection failed (%s)" % type(error).__name__)
    finally:
        connection.close()
