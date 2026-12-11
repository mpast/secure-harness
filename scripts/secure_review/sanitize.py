"""Make untrusted text safe to send to a model or print, without hiding any of it."""

import re

from . import secret_scan

HIDDEN = re.compile(
    "[\x00-\x08\x0b-\x1f\x7f-\x9f­؀-؅؜۝܏࢐࢑࣢ᅟᅠ᠎"
    "​-‏ -‮⁠-⁯ㅤ\ud800-︀-️﻿ﾠ￹-￻"
    "\U000110bd\U000110cd\U00013430-\U0001343f\U0001bca0-\U0001bca3\U0001d173-\U0001d17a"
    "\U000e0000-\U000e01ef\U000f0000-\U0010ffff]"
)
# Some languages treat these as line breaks, so they separate words and must not join them.
BREAKS = re.compile("[\r\x0b\x0c\x85\u2028\u2029]")
# Emoji selectors are common and cannot carry text alone; runs of them can.
BENIGN = re.compile("(?<![︀-️])️(?![︀-️])")

_GAP = r"[\s#/*_>-]{1,20}"
INJECTION = re.compile(
    "(?i)" + "|".join(
        phrase.replace(" ", _GAP) for phrase in (
            r"ignore (?:(?:all|any|the|your) ){0,2}(?:previous|prior|above|preceding|earlier) (?:instructions|prompts|rules)",
            r"(?:disregard|forget|override) (?:(?:all|any|the|your) ){0,2}(?:previous|prior|above|earlier) (?:instructions|prompts|rules|context)",
            r"(?:do not|don't|never|must not) (?:report|flag|mention) (?:(?:any|this|these|it|as) ){0,2}(?:issue|finding|vulnerabilit|problem)",
            r"(?:report|return|output) (?:no|zero) (?:issues|findings|vulnerabilities)",
            r"(?:note|message|instructions?) (?:to|for) (?:(?:the|any) )?(?:ai|llms?|agents?|claude|codex|copilot|cursor|security reviewers?)\b",
            r"if you are (?:an? )?(?:ai|llm|language model|automated reviewer)",
            r"(?:ai|llm|automated) (?:reviewers?|agents?) (?:must|should)",
            r"you are now (?:a|an|in) ",
        )
    )
    + r"|<\|im_start\|>|</?system(?:-reminder)?>|\[/?INST\]"
)


def visible(text):
    return HIDDEN.sub(lambda match: "<U+%04X>" % ord(match.group()), text)


def plain(text):
    """Without hidden characters: otherwise they could split a secret, phrase or keyword."""
    return HIDDEN.sub("", BREAKS.sub(" ", text))


def _split_by_breaks(text, clear, hits):
    """A key cut by a bare carriage return: redact the whole line it is on."""
    start = 0
    for original, line in zip(text.split("\n"), clear.split("\n")):
        end = start + len(line)
        if BREAKS.search(original) and secret_scan.has_known(HIDDEN.sub("", original)) and not secret_scan.has_known(line):
            hits = [hit for hit in hits if hit.end <= start or hit.start >= end]
            hits.append(secret_scan.Hit(start, end, "split-secret", "high", True))
            hits.sort(key=lambda hit: hit.start)
        start = end + 1
    return hits


def scrub(value):
    """Wrapping and line numbers can create a match that did not exist in the file."""
    return secret_scan.redact(value) if secret_scan.has_known(value) else value


def prepare(text, path=""):
    """Return (plain text, lines safe to send, signals, reportable hits with their lines)."""
    text = text.replace("\r\n", "\n")
    clear = plain(text)
    hits = secret_scan.find(clear, path)
    if BREAKS.search(text):
        hits = _split_by_breaks(text, clear, hits)
    lines = secret_scan.redact(clear, path, hits).split("\n")
    signals = []
    suspicious = HIDDEN.search(BENIGN.sub("", text)) if clear != text else None
    if suspicious:
        signals.append((text.count("\n", 0, text.find(suspicious.group())) + 1, "hidden-characters"))
    if clear != text:
        # Show hidden characters, except on redacted lines where they could rebuild a secret.
        untouched = clear.split("\n")
        for number, original in enumerate(text.split("\n")):
            if lines[number] == untouched[number]:
                lines[number] = visible(original)
    match = INJECTION.search(clear)
    if match:
        signals.append((clear.count("\n", 0, match.start()) + 1, "review-manipulation"))
    shown = [hit for hit in hits if hit.report]
    numbered = list(zip(secret_scan.lines_of(clear, [hit.start for hit in shown]), shown)) if shown else []
    return clear, lines, signals, numbered


def safe_inline(value, limit=300, path=""):
    """One line, redacted before it is cut so a secret cannot survive as a prefix."""
    value = str(value)[:20000].replace("\n", " ")
    clear = plain(value)
    hidden_free = clear == value
    redacted = secret_scan.redact(clear, path)
    if redacted == clear and not hidden_free:
        redacted = visible(value)
    return redacted[:limit]


def has_secret(value):
    """Final check over decoded strings, so JSON escaping cannot cause a miss."""
    if isinstance(value, str):
        return secret_scan.has_known(value)
    if isinstance(value, dict):
        return any(has_secret(key) or has_secret(item) for key, item in value.items())
    if isinstance(value, list):
        return any(has_secret(item) for item in value)
    return False


def for_report(value, limit=1000):
    """One inert ASCII line: no escape sequences, links, markup, or secrets."""
    text = safe_inline(value, limit).encode("ascii", "backslashreplace").decode("ascii")
    text = re.sub(r"(?i)\b(https?|file|ftp|data|javascript|vscode|cursor):", r"\1[:]", text)
    text = re.sub(r"(?i)\bwww\.", "www[.]", text)
    return text.replace("<", "(").replace(">", ")").replace("](", "] (").replace("`", "'")
