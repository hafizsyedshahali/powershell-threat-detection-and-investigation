"""Decode PowerShell -EncodedCommand arguments as inert text. Nothing here executes a command."""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass

# PowerShell accepts '-', '/' and three Unicode dashes in front of a parameter name.
DASHES = "-/\u2013\u2014\u2015"
WORD = re.compile(r'"[^"]*"|\S+')
SHELL = re.compile(r"(?i)(?:^|[\\/])(?:powershell|pwsh)(?:\.exe)?$")


@dataclass(frozen=True)
class Decoded:
    """status: absent, decoded, missing_value, invalid_base64 or invalid_utf16le."""

    status: str
    text: str | None = None


ABSENT = Decoded("absent")


def _is_encoded_command(name: str) -> bool:
    return name == "ec" or (name != "" and "encodedcommand".startswith(name))


def _takes_rest_of_line(name: str) -> bool:
    return name != "" and ("command".startswith(name) or "file".startswith(name))


def find_argument(command_line: str) -> str | None:
    """Return the encoded value, "" if the value is missing, or None if the parameter is absent.

    -Command and -File consume the rest of the line, so an "-enc" after them is only text.
    """
    words = [word.strip('"') for word in WORD.findall(command_line)]
    start = next((i + 1 for i, word in enumerate(words) if SHELL.search(word)), None)
    if start is None:
        if not words or words[0][:1] not in tuple(DASHES):
            return None
        start = 0
    for index in range(start, len(words)):
        word = words[index]
        if word[:1] not in tuple(DASHES):
            continue
        name = word[1:].lower()
        if _takes_rest_of_line(name):
            return None
        if _is_encoded_command(name):
            return words[index + 1].strip("'") if index + 1 < len(words) else ""
    return None


def decode_command(command_line: str | None) -> Decoded:
    value = find_argument(command_line or "")
    if value is None:
        return ABSENT
    if not value:
        return Decoded("missing_value")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return Decoded("invalid_base64")
    try:
        return Decoded("decoded", raw.decode("utf-16-le"))
    except UnicodeDecodeError:
        return Decoded("invalid_utf16le")
