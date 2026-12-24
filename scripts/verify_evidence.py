#!/usr/bin/env python3
"""Verify the public evidence manifest and the provenance map (or --write the manifest)."""

import argparse
import csv
import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "evidence/provenance/PUBLIC-SHA256SUMS.txt"
PROVENANCE = ROOT / "evidence/provenance/provenance-map.csv"
COVERED = ("detections", "evidence", "original")
IGNORED = {".DS_Store", "__pycache__"}


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def current() -> dict[str, str]:
    return {
        path.relative_to(ROOT).as_posix(): digest(path)
        for top in COVERED
        for path in sorted((ROOT / top).rglob("*"))
        if path.is_file() and path != MANIFEST and not IGNORED & set(path.parts)
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate the public manifest")
    files = current()
    if parser.parse_args().write:
        text = "".join(f"{value}  {name}\n" for name, value in files.items())
        MANIFEST.write_text(text, encoding="utf-8", newline="\n")
    lines = MANIFEST.read_text(encoding="utf-8").splitlines()
    listed = {name: value for value, name in (line.split("  ", 1) for line in lines)}
    problems = [f"not in both manifest and tree: {n}" for n in sorted(set(listed) ^ set(files))]
    problems += [f"hash mismatch: {n}" for n in listed.keys() & files.keys() if listed[n] != files[n]]

    with PROVENANCE.open(encoding="utf-8", newline="") as handle:
        rows = [row for row in csv.DictReader(handle) if row["public_path"]]
    for row in rows:
        name = row["public_path"]
        if files.get(name) != row["public_sha256"]:
            problems.append(f"provenance hash mismatch: {name}")
        same = row["original_sha256"] == row["public_sha256"]
        if same != (row["status"] == "byte-identical"):
            problems.append(f"provenance status is wrong: {name}")
    for problem in problems:
        print(f"FAIL  {problem}", file=sys.stderr)
    print(f"{len(files)} public files hashed, {len(rows)} provenance entries, {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
