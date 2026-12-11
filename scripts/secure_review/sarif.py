"""SARIF 2.1.0 with fixed wording only.

IDEs, code-scanning pages and agents render this file, so it carries no model or target
prose: just rules, encoded relative paths and line numbers.
"""

from urllib.parse import quote

from . import sanitize, taxonomy

LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "unrated": "warning", "informational": "note"}
SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "2.0", "unrated": "5.0", "informational": "0.0"}
IN_A_FILE = ("local", "secrets", "source", "config", "semgrep", "model")
MAX_RESULTS = 5000


def openable(path):
    """Only a plain relative path inside the target. Archive members and git objects are not files."""
    parts = path.replace("\\", "/").split("/")
    return bool(path) and "!" not in path and parts[0] != "" and ".." not in parts


def location(path, line):
    # Percent-encoding keeps a file name from becoming a scheme, a query, or markup.
    uri = quote(sanitize.safe_inline(path).encode("utf-8", "replace"), safe="/")
    physical = {"artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"}}
    if line:
        physical["region"] = {"startLine": line}
    return {"physicalLocation": physical}


def document(findings, coverage):
    findings = findings[:MAX_RESULTS]
    rules, results = {}, []
    for finding in findings:
        rule = "%s/%s/%s" % (finding["source"], finding["category"], finding["rule"])
        if finding["source"] in ("osv", "socket"):
            rule = "%s/advisory" % finding["source"]
        if rule not in rules:
            rules[rule] = {
                "id": rule,
                "shortDescription": {"text": "Possible %s issue (%s)" % (finding["category"], finding["source"])},
                "help": {"text": taxonomy.CATEGORIES[finding["category"]][1]},
                "properties": {"tags": ["security", finding["category"]], "security-severity": SCORE[finding["severity"]]},
            }
        elif float(SCORE[finding["severity"]]) > float(rules[rule]["properties"]["security-severity"]):
            rules[rule]["properties"]["security-severity"] = SCORE[finding["severity"]]
        result = {
            "ruleId": rule,
            "level": LEVEL[finding["severity"]],
            "message": {"text": "Possible %s issue, unconfirmed. See %s in report.txt." % (finding["category"], finding["id"])},
            "partialFingerprints": {"secureReview/v1": finding["fingerprint"]},
            "properties": {
                "severity": finding["severity"], "confidence": finding["confidence"], "asvs": finding["asvs"],
                "validation": "unconfirmed", "verification": finding["verification"]["status"],
            },
        }
        if finding["source"] in IN_A_FILE and openable(finding["path"]):
            result["locations"] = [location(finding["path"], finding["line"])]
        steps = [step for step in finding["related"] if openable(step["path"])]
        if steps:
            result["relatedLocations"] = [
                dict(location(step["path"], step["line"]), id=number, message={"text": "Step on the reported path"})
                for number, step in enumerate(steps, 1)
            ]
        results.append(result)
    notes = [{"level": "warning", "message": {"text": "Coverage: %s %s" % (item["check"], item["status"])}}
             for item in coverage if item["status"] != "complete"]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "secure-review", "version": "0.4.0", "rules": list(rules.values())}},
            "invocations": [{
                "executionSuccessful": all(item["status"] != "failed" for item in coverage),
                "toolExecutionNotifications": notes,
            }],
            "results": results,
            "properties": {"advisory": True},
        }],
    }
