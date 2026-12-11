"""Bounded runtime check for an application the person owns, on this machine only."""

from urllib.parse import urlsplit

from . import external, taxonomy


class InvalidTarget(ValueError):
    pass


def plan(url, header):
    try:
        parts = urlsplit(url)
        port = parts.port or 80
    except ValueError:
        raise InvalidTarget("invalid URL")
    if parts.scheme != "http" or parts.hostname not in ("127.0.0.1", "localhost") or parts.username or parts.fragment:
        raise InvalidTarget("only http://127.0.0.1 and http://localhost URLs can be probed")
    path = (parts.path or "/") + ("?" + parts.query if parts.query else "")
    result = external.Plan(
        "app", path, (b"",) * len(external.PROBE), "authorization check of your own application",
        ("Three GET requests to one route: owner, other user, anonymous. No redirects. Bodies are not saved.",
         "Use disposable test identities. A GET that changes data will change it."),
        port, header,
    )
    try:
        external.check(result)
    except external.Refused as error:
        raise InvalidTarget(str(error))
    return result


def judge(replies, route):
    """Return (status, detail, findings)."""
    if any(error for _, error in replies):
        return "failed", "request failed", []
    (owner, owner_body), (other, other_body), (nobody, nobody_body) = [body for body, _ in replies]
    detail = "status owner=%d other=%d anonymous=%d" % (owner, other, nobody)
    if not 200 <= owner < 300:
        return "partial", detail + "; the control request did not succeed", []
    findings = []
    if 200 <= nobody < 300:
        same = nobody_body == owner_body
        findings.append(taxonomy.finding("runtime", "anonymous-access", route, 0, "authentication", "high" if same else "medium",
                                         "high" if same else "low", "The route answers without credentials."))
    if 200 <= other < 300:
        same = other_body == owner_body
        findings.append(taxonomy.finding("runtime", "cross-user-access", route, 0, "authorization", "high" if same else "medium",
                                         "high" if same else "low", "Another identity gets a successful response for this object."))
    return "complete", detail, findings
