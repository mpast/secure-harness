"""One secret engine for files, history, payloads, paths and reports.

Redaction favours recall: anything that might be a secret is replaced. Reporting grades the
same matches by confidence. A value is never printed, saved or verified against a service.
"""

import base64
import bisect
import math
import re
from collections import namedtuple

Hit = namedtuple("Hit", "start end kind confidence report")


def _detector(kind, hints, pattern, confidence="high"):
    # `hints` are cheap substrings that must be present before the pattern runs.
    # ASCII, so an accented or CJK character before a key still counts as a word boundary.
    return kind, tuple(hints.split("|")), re.compile(pattern, re.ASCII), confidence


# Every quantifier is bounded or starts at a literal: the input is hostile.
DETECTORS = (
    _detector("aws-access-key", "AKIA|ASIA", r"(?:AKIA|ASIA)[A-Z0-9]{16}"),
    _detector("github-token", "ghp_|gho_|ghu_|ghs_|ghr_", r"gh[pousr]_[A-Za-z0-9]{30,255}"),
    _detector("github-token", "github_pat_", r"github_pat_[A-Za-z0-9_]{30,255}"),
    _detector("gitlab-token", "glpat-|gldt-|glrt-|glptt-|glcbt-", r"gl(?:pat|dt|rt|ptt|cbt)-[A-Za-z0-9_-]{20,100}"),
    _detector("slack-token", "xox|xapp-", r"(?:xox[abeprs]-|xapp-\d-)[A-Za-z0-9-]{10,250}"),
    _detector("slack-webhook", "hooks.slack.com", r"hooks\.slack\.com/(?:services|workflows)/[A-Za-z0-9/]{20,200}"),
    _detector("discord-webhook", "/api/webhooks/", r"discord(?:app)?\.com/api/webhooks/\d{15,22}/[A-Za-z0-9_-]{40,100}"),
    _detector("teams-webhook", "webhook.office.com", r"webhook\.office\.com/webhookb2/[A-Za-z0-9@/-]{60,300}"),
    _detector("anthropic-key", "sk-ant-", r"sk-ant-[A-Za-z0-9_-]{16,300}"),
    _detector("openai-key", "sk-proj-|sk-svcacct-|sk-admin-", r"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{16,300}"),
    _detector("openai-key", "sk-", r"\bsk-[A-Za-z0-9]{40,100}"),
    _detector("openrouter-key", "sk-or-v1-", r"sk-or-v1-[a-f0-9]{40,100}"),
    _detector("huggingface-token", "hf_", r"\bhf_[A-Za-z0-9]{34,60}"),
    _detector("groq-key", "gsk_", r"\bgsk_[A-Za-z0-9]{40,80}"),
    _detector("replicate-token", "r8_", r"\br8_[A-Za-z0-9]{30,50}"),
    _detector("xai-key", "xai-", r"\bxai-[A-Za-z0-9]{60,100}"),
    _detector("stripe-key", "k_live_", r"[rs]k_live_[A-Za-z0-9]{16,200}"),
    _detector("stripe-test-key", "k_test_", r"[rs]k_test_[A-Za-z0-9]{16,200}", "medium"),
    _detector("webhook-signing-secret", "whsec_", r"whsec_[A-Za-z0-9+/=]{24,100}"),
    _detector("square-token", "sq0atp-|sq0csp-", r"sq0(?:atp|csp)-[A-Za-z0-9_-]{22,60}"),
    _detector("shopify-token", "shpat_|shpss_|shpca_|shppa_", r"shp(?:at|ss|ca|pa)_[a-fA-F0-9]{32}"),
    _detector("google-api-key", "AIza", r"AIza[A-Za-z0-9_-]{35}"),
    _detector("google-oauth-secret", "GOCSPX-", r"GOCSPX-[A-Za-z0-9_-]{28}"),
    _detector("google-access-token", "ya29.", r"ya29\.[A-Za-z0-9_-]{30,300}"),
    _detector("azure-storage-key", "AccountKey=", r"AccountKey=(?P<s>[A-Za-z0-9+/]{60,100}={0,2})"),
    _detector("azure-client-secret", "8Q~|7Q~", r"[A-Za-z0-9_.~-]{3}[78]Q~[A-Za-z0-9_.~-]{31,34}"),
    _detector("digitalocean-token", "dop_v1_|doo_v1_|dor_v1_", r"do[opr]_v1_[a-f0-9]{64}"),
    _detector("databricks-token", "dapi", r"\bdapi[a-f0-9]{32}"),
    _detector("vault-token", "hvs.|hvb.", r"\bhv[sb]\.[A-Za-z0-9_-]{24,200}"),
    _detector("terraform-token", ".atlasv1.", r"[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_-]{60,80}"),
    _detector("planetscale-token", "pscale_", r"pscale_(?:tkn|pw|oauth)_[A-Za-z0-9_.-]{32,64}"),
    _detector("supabase-token", "sbp_|sb_secret_", r"\b(?:sbp_[a-f0-9]{40}|sb_secret_[A-Za-z0-9_-]{20,60})"),
    _detector("npm-token", "npm_", r"npm_[A-Za-z0-9]{36}"),
    _detector("pypi-token", "pypi-AgE", r"pypi-AgE[A-Za-z0-9_-]{50,500}"),
    _detector("rubygems-token", "rubygems_", r"rubygems_[a-f0-9]{48}"),
    _detector("docker-token", "dckr_", r"dckr_(?:pat|oat)_[A-Za-z0-9_-]{27,80}"),
    _detector("socket-token", "sktsec_", r"sktsec_[A-Za-z0-9_-]{20,200}"),
    _detector("linear-key", "lin_api_", r"lin_api_[A-Za-z0-9]{40}"),
    _detector("notion-token", "ntn_", r"\bntn_[A-Za-z0-9]{40,60}"),
    _detector("postman-key", "PMAK-", r"PMAK-[a-f0-9]{24}-[a-f0-9]{34}"),
    _detector("newrelic-key", "NRAK-", r"NRAK-[A-Z0-9]{27}"),
    _detector("grafana-token", "glsa_|glc_", r"(?:glsa|glc)_[A-Za-z0-9_+/=]{32,200}"),
    _detector("sentry-token", "sntrys_|sntryu_", r"sntry[su]_[A-Za-z0-9_+/=]{40,300}"),
    _detector("sendgrid-key", "SG.", r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}"),
    _detector("mailgun-key", "key-", r"\bkey-[a-f0-9]{32}", "medium"),
    _detector("mailchimp-key", "-us", r"\b[a-f0-9]{32}-us\d{1,2}\b"),
    _detector("twilio-key", "SK", r"\bSK[a-f0-9]{32}\b", "medium"),
    _detector("telegram-token", ":AA", r"\b\d{8,10}:AA[A-Za-z0-9_-]{32,34}"),
    _detector("age-key", "AGE-SECRET-KEY-", r"AGE-SECRET-KEY-1[A-Z0-9]{58}"),
    _detector("jwt", "eyJ", r"eyJ[A-Za-z0-9_-]{10,3000}\.eyJ[A-Za-z0-9_-]{10,3000}\.[A-Za-z0-9_-]{10,1500}", "medium"),
    # No parentheses or semicolons, so a match cannot swallow a statement.
    _detector("url-password", "://", r"://[^\s/:@\"'<>(){};,]{0,100}:(?P<s>[^\s/\"'<>(){};,]{3,200})@"),
    _detector("jwk-private-key", "\"kty\"", r"\"(?:d|p|q|dp|dq|qi|k)\"\s{0,5}:\s{0,5}\"(?P<s>[A-Za-z0-9_-]{40,1400})\""),
    _detector("netrc-password", "login ", r"\blogin [^\s]{1,100}[ \t\r\n]{1,5}password[ \t]{1,5}(?P<s>[^\s]{4,200})"),
    _detector("connection-string", "assword=|wd=|ASSWORD=", r"\b(?:[Pp]ass[Ww]ord|PASSWORD|[Pp]wd|[Pp]asswd)=(?P<s>[^\s;&\"'<>$(){}%]{6,200})[;&]", "medium"),
    _detector("xml-credential", "</", r"<(?:[Pp]assword|[Pp]assphrase|[Ss]ecret|[Tt]oken|apiKey|api[_-]key|secretKey|clientSecret)>(?P<s>[^<\s$(){}]{6,300})</", "medium"),
    _detector("command-line-password", "curl", r"\bcurl [^\n|]{0,200}?(?:-u|--user) +[\"']?[^\s:\"'$]{1,80}:(?P<s>[^\s\"'$]{4,200})", "medium"),
    _detector("command-line-password", "mysql|mariadb|sshpass", r"\b(?:mysql(?:dump)?|mariadb|sshpass)\b[^\n|]{0,120}? -p(?P<s>[^\s\"'$-][^\s\"'$]{5,100})", "medium"),
    _detector("authorization-header", "earer ", r"\b[Bb]earer (?P<s>[A-Za-z0-9._~+/=-]{20,1500})", "medium"),
    _detector("authorization-header", "asic ", r"\b[Bb]asic (?P<s>(?=[A-Za-z+/=]{0,200}[0-9+/=])[A-Za-z0-9+/]{16,400}={0,2})", "medium"),
)

NAME = (
    r"(?:pass(?:word|wd|phrase)|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key"
    r"|auth[_-]?key|signing[_-]?key|encryption[_-]?key|master[_-]?key|credential|connection[_-]?string)"
)
KEYWORDS = ("pass", "pwd", "secret", "token", "key", "credential", "connection")
QUOTED = re.compile(
    r"(?i)(?P<name>" + NAME + r"[\w-]{0,40})[\"'`\]]{0,2}[ \t]{0,5}(?::=|=>|[:=,])[ \t]{0,5}[brfu@]?"
    r"(?:\"(?P<a>[^\"\n]{4,500})\"|'(?P<b>[^'\n]{4,500})'|`(?P<c>[^`\n]{4,500})`)"
)
BARE = re.compile(
    r"(?i)(?P<name>" + NAME + r"[\w.-]{0,40})[ \t]{0,5}[:=][ \t]{0,5}(?P<s>[^\s\"'`]{4,500})[ \t]{0,20}$", re.M
)
CONFIG_FILE = re.compile(
    r"(?i)(?:\.(?:env|ini|cfg|conf|config|properties|ya?ml|toml|tfvars|sh|bash|zsh|envrc|txt|md)$|(?:^|/)\.env|(?:^|/)dockerfile|(?:^|/)[^./]+$)"
)
KEY_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]{0,30}PRIVATE KEY(?: BLOCK)?-----")
KEY_INLINE = re.compile(r"(?:[A-Za-z0-9+/=]|\\+[nr]|[ \t]){0,20000}(?:-----END [A-Z0-9 ]{0,30}PRIVATE KEY(?: BLOCK)?-----)?")
# Only key-shaped lines continue a block, so a fake BEGIN marker cannot blank out code.
KEY_LINE = re.compile(
    r"[ \t\"'`+,#*/>|\\-]{0,40}(?:[A-Za-z0-9+/]{4,200}={0,2}|=[A-Za-z0-9+/]{4}|-----END [A-Z0-9 ]{0,30}PRIVATE KEY(?: BLOCK)?-----"
    r"|(?:Proc-Type|DEK-Info|Version): [A-Za-z0-9,. -]{1,80}|)(?:\\[nr])*[ \t\"'`+,;\\)]{0,10}"
)
KEY_BODY = re.compile(r"[A-Za-z0-9+/]{24}")
JOINED = re.compile(r"([\"'])([^\"'\n]{1,200})\1((?:[ \t]{0,5}[+.][ \t]{0,5}([\"'])[^\"'\n]{1,200}\4){1,20})")
PIECE = re.compile(r"([\"'])([^\"'\n]{1,200})\1")
# No upper bound: an encoded key can be long. The look-behind keeps this linear.
TOKEN = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]{24,}")
PLACEHOLDER = re.compile(
    r"(?i)example|change[_-]?me|replace[_-]?me|placeholder|your[_-]|dummy|redacted|not[_-]?a[_-]?real|todo|xxxx|\*\*\*\*"
    r"|^<.{0,80}>$|^\$\{?[A-Z0-9_:.-]+\}?$|^\{\{.{0,80}\}\}$|^%\(?\w+\)?s?$"
)
# The whole value must be a reference. A prefix such as `$` proves nothing.
REFERENCE = re.compile(
    r"(?:\$\{[A-Za-z_][\w.:-]{0,80}\}|\$\([^)]{1,100}\)|\$[A-Z_][A-Z0-9_]{0,60}|\{\{[\w .$-]{1,100}\}\}|%\(\w{1,60}\)s"
    r"|env[.:][A-Z][A-Z0-9_]{1,60}|process\.env\.[A-Z][A-Z0-9_]{1,60}"
    r"|os\.(?:environ|getenv)[\[(][\"'][A-Z][A-Z0-9_]{1,60}[\"'][\])]|[Tt]rue|[Ff]alse|null|None|none)\Z"
)
LABEL = re.compile(r"(?i)^(?:[a-z_ .-]+|https?://[^\s@]+|/[a-z/_.-]*|\d{1,6})$")
EXPRESSION = re.compile(r"^[A-Za-z_][\w.]*(?:\(.*|\[.*|\.[\w.]+)$")


def entropy(value):
    return -sum(n / len(value) * math.log2(n / len(value)) for n in (value.count(c) for c in set(value)))


def _opaque(text, start, value):
    if not 28 <= len(value) <= 200 or entropy(value) < 4.2 or value.count("/") > 2:
        return False
    if text[max(0, start - 8):start].endswith(("sha256-", "sha384-", "sha512-")) or value.startswith(("sha256-", "sha384-", "sha512-", "h1:")):
        return False
    digits = sum(c.isdigit() for c in value)
    return digits >= 3 and any(c.isupper() for c in value) and any(c.islower() for c in value)


PASSWORD_SYMBOL = re.compile(r"[!@#%^&*~?|<>]")


def _random_bare(value):
    """A bare value with no digit that still looks like a password rather than a name or call."""
    if re.search(r"[(){}\[\];,]", value) or len(value) < 8 or "!=" in value or "==" in value:
        return False
    body = re.sub(r"^(?:\$|env[.:]|process\.env\.)", "", value)
    if len(body) < 8 or body.startswith(("!", "&", "*", "@", "<", "|")):
        return False  # negation, references, decorators, generics, pipes
    if re.fullmatch(r"[\w.$]+(?:(?:\|\||&&|\?\?|\|)[\w.$]+)+", body):
        return False  # a fallback chain of names
    if PASSWORD_SYMBOL.search(body):
        return True
    letters = re.sub(r"[^A-Za-z]", "", body)
    if len(letters) < 12 or letters.islower() or letters.isupper():
        return False
    flips = sum(1 for a, b in zip(letters, letters[1:]) if a.isupper() != b.isupper())
    return flips / len(letters) >= 0.3  # camelCase words flip far less often


def _known(text):
    for kind, hints, pattern, confidence in DETECTORS:
        if not any(hint in text for hint in hints):
            continue
        for match in pattern.finditer(text):
            group = "s" if "s" in pattern.groupindex else 0
            sample = match.group(group)
            weak = PLACEHOLDER.search(sample)
            yield Hit(match.start(group), match.end(group), kind, "low" if weak else confidence, True)


def _keys(text):
    position = 0
    while True:
        match = KEY_BEGIN.search(text, position)
        if not match:
            return
        end = KEY_INLINE.match(text, match.end()).end()
        for _ in range(4000):
            if end >= len(text) or text[end] != "\n":
                break
            stop = text.find("\n", end + 1)
            stop = len(text) if stop < 0 else stop
            line = text[end + 1:stop]
            if not KEY_LINE.fullmatch(line):
                break
            end = stop
            if "-----END" in line:
                break
        has_body = KEY_BODY.search(text, match.end(), end)
        yield Hit(match.start(), end, "private-key", "high" if has_body else "low", True)
        position = max(end, match.end())


def _assigned(text, path):
    lowered = text.lower()
    if not any(word in lowered for word in KEYWORDS):
        return
    for match in QUOTED.finditer(text):
        group = "a" if match.group("a") is not None else "b" if match.group("b") is not None else "c"
        value = match.group(group)
        if REFERENCE.match(value):
            continue
        label = LABEL.match(value) and (" " not in value or len(value.split()) < 4)
        strong = len(value) >= 8 and not label and not PLACEHOLDER.search(value)
        confidence = "medium" if strong else "low"
        report = not label and not PLACEHOLDER.search(value)
        yield Hit(match.start(group), match.end(group), "credential-assignment", confidence, report)
    config = CONFIG_FILE.search(path)
    for match in BARE.finditer(text):
        value = match.group("s")
        if REFERENCE.match(value):
            continue
        if not config and (re.search(r"[(){}\[\];]", value) or EXPRESSION.match(value) or not re.search(r"\d", value)):
            if _random_bare(value):
                # Too uncertain to report, but it must not reach the model.
                yield Hit(match.start("s"), match.end("s"), "credential-assignment", "low", False)
            continue
        strong = len(value) >= 8 and not LABEL.match(value) and not EXPRESSION.match(value) and not PLACEHOLDER.search(value)
        yield Hit(match.start("s"), match.end("s"), "credential-assignment", "medium" if strong else "low", bool(strong))


def _disguised(text):
    for match in TOKEN.finditer(text):
        value = match.group(0)
        if len(value) % 4 in (0, 2, 3):
            try:
                decoded = base64.b64decode(value.replace("-", "+").replace("_", "/") + "=" * (-len(value) % 4)).decode("latin-1")
            except ValueError:
                decoded = ""
            if decoded and (next(_known(decoded), None) or KEY_BEGIN.search(decoded)):
                yield Hit(match.start(), match.end(), "encoded-secret", "high", True)
                continue
        if _opaque(text, match.start(), value):
            yield Hit(match.start(), match.end(), "high-entropy-string", "low", True)
    for match in JOINED.finditer(text):
        joined = "".join(piece.group(2) for piece in PIECE.finditer(match.group(0)))
        if next(_known(joined), None):
            yield Hit(match.start(), match.end(), "split-secret", "high", True)


def find(text, path=""):
    """Non-overlapping hits in text order. The most confident hit names each span."""
    hits = [*_known(text), *_keys(text), *_assigned(text, path), *_disguised(text)]
    rank = {"high": 0, "medium": 1, "low": 2}
    merged = []
    for hit in sorted(hits, key=lambda h: (h.start, rank[h.confidence])):
        if merged and hit.start < merged[-1].end:
            last = merged[-1]
            best = min(last, hit, key=lambda h: rank[h.confidence])
            merged[-1] = Hit(last.start, max(last.end, hit.end), best.kind, best.confidence, last.report or hit.report)
        else:
            merged.append(hit)
    return merged


def redact(text, path="", hits=None):
    """Replace secrets while keeping every line break."""
    parts, last = [], 0
    for hit in find(text, path) if hits is None else hits:
        breaks = text.count("\n", hit.start, hit.end)
        parts += [text[last:hit.start], "[REDACTED %s]" % hit.kind, "\n[REDACTED]" * breaks]
        last = hit.end
    return "".join(parts) + text[last:] if parts else text


def lines_of(text, offsets):
    starts = [0] + [m.end() for m in re.finditer("\n", text)]
    return [bisect.bisect_right(starts, offset) for offset in offsets]


def has_known(text):
    """Final check on an outgoing string: provider-shaped secrets and key bodies only."""
    if any(hit.confidence != "low" for hit in _known(text)):
        return True
    return any(hit.confidence == "high" for hit in _keys(text))
