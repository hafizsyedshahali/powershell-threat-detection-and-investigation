#!/usr/bin/env python3
"""Check relative Markdown links, heading anchors, and that XML and SVG files parse."""

import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LINK = re.compile(r"\]\(([^)\s]+)\)")
SKIP = {".git", ".venv", "build", "original"}


def files(*suffixes: str) -> list[Path]:
    return [p for p in sorted(ROOT.rglob("*")) if p.suffix in suffixes and not SKIP & set(p.relative_to(ROOT).parts)]


def anchors(path: Path) -> set[str]:
    text = re.sub(r"```.*?```", "", path.read_text(encoding="utf-8"), flags=re.S)
    heads = re.findall(r"^#+ (.+)$", text, re.M)
    return {re.sub(r"[^\w\- ]", "", h.lower()).replace(" ", "-") for h in heads}


def main() -> int:
    problems = []
    documents = files(".md")
    for doc in documents:
        text = re.sub(r"```.*?```", "", doc.read_text(encoding="utf-8"), flags=re.S)
        for link in LINK.findall(text):
            if re.match(r"[a-z]+:", link):
                continue
            target, _, anchor = link.partition("#")
            path = (doc.parent / target).resolve() if target else doc
            if not path.exists():
                problems.append(f"{doc.relative_to(ROOT)}: broken link {link}")
            elif anchor and path.suffix == ".md" and anchor not in anchors(path):
                problems.append(f"{doc.relative_to(ROOT)}: missing heading {link}")
    markup = files(".xml", ".svg")
    for path in markup:
        try:
            ET.parse(path)
        except ET.ParseError as exc:
            problems.append(f"{path.relative_to(ROOT)}: {exc}")
    for problem in problems:
        print(f"FAIL  {problem}", file=sys.stderr)
    print(f"{len(documents)} documents, {len(markup)} XML/SVG files, {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
