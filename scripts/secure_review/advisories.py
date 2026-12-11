"""Dependency lookups that send package coordinates and nothing else."""

import json
import re

from . import dependencies, taxonomy

BATCH = 500
MAX_PACKAGES = 5000
SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,99}")
SOCKET_SEVERITY = {"critical": "critical", "high": "high", "middle": "medium", "medium": "medium", "low": "low"}


def split(packages):
    packages = packages[:MAX_PACKAGES]
    return [packages[i:i + BATCH] for i in range(0, len(packages), BATCH)]


def osv_bodies(packages):
    return tuple(
        json.dumps({"queries": [
            {"package": {"ecosystem": p.ecosystem, "name": p.name}, "version": p.version} for p in group
        ]}).encode()
        for group in split(packages)
    )


def socket_bodies(packages):
    return tuple(
        json.dumps({"components": [{"purl": dependencies.purl(p)} for p in group]}).encode()
        for group in split(packages)
    )


def socket_path(organisation):
    return "/v0/orgs/%s/purl?alerts=true&purlErrors=true&poll=true&timeoutSec=120" % organisation


def _finding(source, package, name, severity):
    confidence = "high" if source == "osv" else "medium"
    path = "%s:%s@%s" % package[:3]
    return taxonomy.finding(source, "advisory", path, 0, "supply-chain", severity, confidence, name)


def parse_osv(group, raw):
    """Return (complete, findings)."""
    try:
        results = json.loads(raw, parse_int=str)["results"]
        if len(results) != len(group):
            return False, []
        complete, findings = True, []
        for package, result in zip(group, results):
            if result.get("next_page_token"):
                complete = False
            for item in result.get("vulns", []):
                if SAFE_ID.fullmatch(item["id"]):
                    findings.append(_finding("osv", package, item["id"], "unrated"))
                else:
                    complete = False
        return complete, findings
    except Exception:
        return False, []


def parse_socket(group, raw):
    try:
        expected = {dependencies.purl(p): p for p in group}
        seen, findings, complete = set(), [], True
        for line in raw.decode("utf-8").splitlines():
            if not line.strip():
                continue
            item = json.loads(line, parse_int=str)
            if item.get("_type"):
                complete = False
                continue
            package = expected.get(item.get("inputPurl"))
            if not package:
                complete = False
                continue
            seen.add(item["inputPurl"])
            for alert in item.get("alerts") or []:
                kind = alert["type"]
                if kind in ("pendingScan", "notFound") or not SAFE_ID.fullmatch(kind):
                    complete = False
                else:
                    severity = SOCKET_SEVERITY.get(alert.get("severity"), "unrated")
                    findings.append(_finding("socket", package, kind, severity))
        return complete and seen == set(expected), findings
    except Exception:
        return False, []
