"""Command line. Exit codes: 0 all passed, 1 a check or record failed, 2 unusable input."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .encoded import decode_command
from .errors import InvestigationError
from .integrity import verify
from .manifest import load_manifest
from .report import inert, investigate, write


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="psinvestigator", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    run = commands.add_parser("investigate", help="rebuild an investigation from exported evidence")
    run.add_argument("--evidence-dir", type=Path, required=True, help="directory with the evidence files")
    run.add_argument("--manifest", type=Path, required=True, help="JSON file with inputs and checks")
    run.add_argument("--output-dir", type=Path, required=True, help="where to write the reports")

    check = commands.add_parser("verify", help="check files against a SHA-256 manifest")
    check.add_argument("manifest", type=Path)
    check.add_argument("--root", type=Path, help="base directory (default: the manifest's directory)")

    decode = commands.add_parser("decode", help="show the encoded command in a command line as text")
    decode.add_argument("command_line", help='for example: "powershell.exe -enc VwBy..."')
    return parser


def _investigate(args: argparse.Namespace) -> int:
    evidence, output = args.evidence_dir.resolve(), args.output_dir.resolve()
    if output.is_relative_to(evidence):
        raise InvestigationError("the output directory must be outside the evidence directory")
    data = investigate(load_manifest(args.manifest), evidence)
    write(data, output)
    for item in data["checks"]:
        print(f"{'PASS' if item['passed'] else 'FAIL'}  {item['id']}  {item['title']}")
    for issue in data["issues"]:
        where = f"{issue['source']}:{issue['location']}"
        print(f"{issue['severity'].upper()}  {where}  {issue['kind']}: {issue['detail']}", file=sys.stderr)
    counts = data["summary"]
    print(
        f"{counts['alerts']} alerts, {counts['endpoint_records']} endpoint records, "
        f"reconciliation {counts['reconciliation']}, result: {data['result']}"
    )
    return 0 if data["result"] == "pass" else 1


def _verify(args: argparse.Namespace) -> int:
    results = verify(args.manifest, args.root or args.manifest.parent)
    for item in results:
        print(f"{item.status:14} {item.name}")
    good = sum(item.status == "ok" for item in results)
    print(f"{good} of {len(results)} files verified")
    return 0 if good == len(results) else 1


def _decode(args: argparse.Namespace) -> int:
    decoded = decode_command(args.command_line)
    print(decoded.status if decoded.text is None else inert(decoded.text))
    return 0 if decoded.status == "decoded" else 1


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    handler = {"investigate": _investigate, "verify": _verify, "decode": _decode}[args.command]
    try:
        return handler(args)
    except InvestigationError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
