"""A very small matcher for the portable rules. It reads text and runs nothing."""

import re
from collections import namedtuple

Rule = namedtuple("Rule", "id where pattern category severity confidence detail asvs")
MAX_PER_RULE = 25


def rule(id, where, pattern, category, severity, detail, confidence="medium", asvs=None):
    return Rule(id, where, re.compile(pattern), category, severity, confidence, detail, asvs)


def match(file, rules):
    """Yield (rule, line). Lines are counted incrementally so a flood stays linear."""
    for item in rules:
        line, position = 1, 0
        for count, found in enumerate(item.pattern.finditer(file.plain)):
            if count >= MAX_PER_RULE:
                break
            line += file.plain.count("\n", position, found.start())
            position = found.start()
            yield item, line
