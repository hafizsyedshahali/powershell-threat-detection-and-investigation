"""Replace private identifiers with fixed pseudonyms and look for anything that was missed."""

from __future__ import annotations

import re
from collections.abc import Mapping

ALLOWED = re.compile(
    r"192\.0\.2\.\d+|198\.51\.100\.\d+|203\.0\.113\.\d+"  # RFC 5737 documentation addresses
    r"|S-1-5-21-1111111111-2222222222-3333333333(?:-\d+)?"
)
PATTERNS = {
    "email address": re.compile(r"[\w.%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}"),
    "IPv4 address": re.compile(r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w.])"),
    "account SID": re.compile(r"S-1-5-21-\d+-\d+-\d+(?:-\d+)?"),
    "home directory": re.compile(r"(?i)(?:/Users/|/home/|C:\\+Users\\+)(?!Public\b)[\w.-]+"),
    "credential assignment": re.compile(
        r"(?i)\b(?:password|passwd|secret|api[_-]?key|token)\s*[=:]\s*['\"]?[^\s'\"]{6,}"
    ),
    "private key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
}


def sanitize(text: str, mapping: Mapping[str, str]) -> str:
    """Replace every key, ignoring case. Longer keys go first, and output is never replaced again."""
    if not mapping:
        return text
    if any(not key for key in mapping):
        raise ValueError("a mapping key must not be empty")
    table = {key.lower(): value for key, value in mapping.items()}
    if len(table) != len(mapping):
        raise ValueError("mapping keys must differ by more than case")
    keys = sorted(table, key=lambda key: (-len(key), key))
    pattern = re.compile("|".join(map(re.escape, keys)), re.IGNORECASE)

    def swap(match: re.Match[str]) -> str:
        value = table[match[0].lower()]
        return value.upper() if match[0].isupper() else value

    return pattern.sub(swap, text)


def find_leaks(text: str) -> list[tuple[str, str]]:
    """Return (kind, text) for each identifier that still looks private."""
    return [
        (kind, match[0])
        for kind, pattern in PATTERNS.items()
        for match in pattern.finditer(text)
        if not ALLOWED.fullmatch(match[0])
    ]
