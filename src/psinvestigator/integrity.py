"""Check files against a SHA-256 manifest: sha256sum text, or CSV with FileName, SHA256, SizeBytes."""

from __future__ import annotations

import csv
import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

from .errors import InvestigationError

LINE = re.compile(r"([0-9a-fA-F]{64}) [ *](.+)")


@dataclass(frozen=True)
class FileCheck:
    """status: ok, hash_mismatch, size_mismatch or missing."""

    name: str
    status: str


def sha256(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def read_manifest(path: Path) -> dict[str, tuple[str, int | None]]:
    entries: dict[str, tuple[str, int | None]] = {}
    try:
        text = path.read_text(encoding="utf-8-sig")
        if path.suffix.lower() == ".csv":
            for row in csv.DictReader(text.splitlines()):
                entries[row["FileName"]] = (row["SHA256"].lower(), int(row["SizeBytes"]))
        else:
            for line in filter(str.strip, text.splitlines()):
                match = LINE.fullmatch(line)
                if not match:
                    raise ValueError(f"unrecognized line {line!r}")
                entries[match[2]] = (match[1].lower(), None)
    except (OSError, KeyError, TypeError, ValueError) as exc:
        raise InvestigationError(f"cannot use manifest {path}: {exc!r}") from exc
    if not entries:
        raise InvestigationError(f"manifest {path} is empty")
    return entries


def verify(manifest: Path, root: Path) -> list[FileCheck]:
    results = []
    base = root.resolve()
    for name, (digest, size) in read_manifest(manifest).items():
        path = (base / name).resolve()
        if not path.is_relative_to(base):
            raise InvestigationError(f"manifest entry leaves the evidence directory: {name}")
        if not path.is_file():
            status = "missing"
        elif size is not None and path.stat().st_size != size:
            status = "size_mismatch"
        else:
            status = "ok" if sha256(path) == digest else "hash_mismatch"
        results.append(FileCheck(name, status))
    return results
