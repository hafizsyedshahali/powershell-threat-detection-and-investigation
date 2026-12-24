"""Build the investigation and write it as JSON, CSV and Markdown. Same input, same bytes."""

from __future__ import annotations

import csv
import io
import json
import re
from collections import Counter
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path, PureWindowsPath
from typing import Any

from . import __version__
from .correlation import (
    Reconciled,
    assemble_scripts,
    link_processes,
    link_script_blocks,
    reconcile,
)
from .errors import InvestigationError
from .events import Alert, Event, Issue, deduplicate, load_alerts, load_windows, open_text
from .integrity import sha256
from .manifest import Manifest, evaluate

NO_ALERT = "No alert exported; delivery to the manager unverified"
COLUMNS = [
    "scenario",
    "event_time_utc",
    "event_id",
    "record_id",
    "process_guid",
    "script_block_id",
    "status",
    "rule_id",
    "level",
    "techniques",
    "alert_time_utc",
    "differences",
    "disposition",
]


def stamp(moment: datetime | None) -> str | None:
    if moment is None:
        return None
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def inert(text: str) -> str:
    """Show control and bidirectional characters as escapes, so text cannot disguise itself."""
    hidden = r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2028\u2029\u2066-\u2069\ufeff]"
    return re.sub(hidden, lambda m: f"\\u{ord(m[0]):04x}", text)


def cell(value: object) -> str:
    text = inert("" if value is None else str(value)).replace("\t", " ").replace("\n", " ")
    return re.sub(r"([\\|`*_<>\[\]])", r"\\\1", text)


def code_block(text: str) -> list[str]:
    fence = "`" * max(3, 1 + max((len(run) for run in re.findall(r"`+", text)), default=0))
    return [f"{fence}text", inert(text), fence]


def _where(event: Event) -> dict[str, Any]:
    return {"dataset": event.dataset, "agent_id": event.agent_id, "record_id": event.record_id}


def _name(path: str | None) -> str:
    return PureWindowsPath(path).name if path else "unknown"


def investigate(manifest: Manifest, root: Path) -> dict[str, Any]:
    base = root.resolve()
    alerts: list[Alert] = []
    local: list[Event] = []
    issues: list[Issue] = []
    inputs = []
    for dataset in manifest.datasets:
        for index, name in enumerate((dataset.alerts, *dataset.windows)):
            path = (base / name).resolve()
            if not path.is_relative_to(base):
                raise InvestigationError(f"input leaves the evidence directory: {name}")
            if index == 0:
                found, problems = load_alerts(open_text(path), dataset.name, name)
                alerts += found
            else:
                events, problems = load_windows(open_text(path), manifest.windows_zone, dataset.name, name)
                local += events
            issues += problems
            count = len(events) if index else len(found)
            inputs.append({"path": name, "sha256": sha256(path), "records": count})

    loaded = deduplicate(alerts)
    issues += loaded.issues
    alerts = loaded.alerts
    events = list(dict.fromkeys(a.event for a in alerts))
    pairs = [
        pair
        for dataset in manifest.datasets
        for pair in reconcile(
            [e for e in local if e.dataset == dataset.name],
            [a for a in alerts if a.event.dataset == dataset.name],
        )
    ]
    checks = evaluate(manifest.checks, alerts, local)
    ancestry = link_processes(events)
    # Alerts carry the process ID of a Script Block event; the endpoint export does not.
    links = link_script_blocks(events)
    alerted = {(e.channel, e.record_id) for e in events}
    links += [link for link in link_script_blocks(local) if (link.script.channel, link.script.record_id) not in alerted]
    scripts = assemble_scripts(local)
    mismatched = sum(pair.status == "mismatched" for pair in pairs)
    errors = sum(issue.severity == "error" for issue in issues)
    ok = all(check.passed for check in checks) and not errors and not mismatched

    return {
        "schema_version": 1,
        "tool": f"psinvestigator {__version__}",
        "investigation_id": manifest.investigation_id,
        "environment": manifest.environment,
        "disposition": manifest.disposition,
        "result": "pass" if ok else "fail",
        "inputs": inputs,
        "issues": [vars(issue) for issue in issues],
        "summary": {
            "endpoint_records": len(local),
            "alerts": len(alerts),
            "duplicate_alerts_removed": loaded.duplicates,
            "alerts_by_dataset": dict(Counter(a.event.dataset for a in alerts)),
            "alerts_by_event_id": dict(sorted(Counter(a.event.event_id for a in alerts).items())),
            "alerts_by_rule": dict(sorted(Counter(a.rule_id for a in alerts).items(), key=lambda i: int(i[0]))),
            "reconciliation": dict(sorted(Counter(pair.status for pair in pairs).items())),
            "techniques": sorted({t for a in alerts for t in a.techniques}),
            "decoded_commands": sum(e.decoded.status == "decoded" for e in events),
            "process_links": sum(link.status == "linked" for link in ancestry),
            "script_blocks": len(scripts),
            "incomplete_script_blocks": sum(not script.complete for script in scripts),
        },
        "checks": [vars(check) for check in checks],
        "timeline": [
            {
                **_where(a.event),
                "scenario": _scenario(manifest, a.event),
                "event_time_utc": stamp(a.event.event_time),
                "alert_time_utc": stamp(a.alert_time),
                "event_id": a.event.event_id,
                "rule_id": a.rule_id,
                "level": a.level,
                "description": a.description,
                "techniques": list(a.techniques),
            }
            for a in alerts
        ],
        "encoded_commands": [
            {**_where(e), "status": e.decoded.status, "decoded_text": e.decoded.text}
            for e in events
            if e.decoded.status != "absent"
        ],
        "process_ancestry": [
            {
                **_where(link.child),
                "status": link.status,
                "process": _name(link.child.image),
                "process_id": link.child.process_id,
                "process_guid": link.child.process_guid,
                "parent_process": _name(link.child.parent_image),
                "parent_process_id": link.child.parent_process_id,
                "parent_process_guid": link.child.parent_process_guid,
                "parent_record_id": link.parent.record_id if link.parent else None,
            }
            for link in ancestry
        ],
        "script_block_links": [
            {
                **_where(link.script),
                "script_block_id": link.script.script_block_id,
                "status": link.status,
                "process_record_id": link.process.record_id if link.process else None,
                "process_guid": link.process.process_guid if link.process else None,
            }
            for link in links
        ],
        "reconciliation": [_reconciled(manifest, pair) for pair in pairs],
    }


def _scenario(manifest: Manifest, event: Event) -> str | None:
    scenario = manifest.scenario_of(event)
    return scenario.id if scenario else None


def _reconciled(manifest: Manifest, pair: Reconciled) -> dict[str, Any]:
    event = pair.alert.event if pair.alert else pair.local
    if event is None:  # pragma: no cover - one side is always present
        raise ValueError("empty reconciliation entry")
    alert = pair.alert
    note = manifest.disposition if alert else f"{manifest.disposition}. {NO_ALERT}"
    values = (
        _scenario(manifest, event),
        stamp(event.event_time) if alert else stamp(event.event_time).replace(".000Z", "Z"),  # type: ignore[union-attr]
        event.event_id,
        event.record_id,
        event.process_guid,
        event.script_block_id,
        pair.status,
        alert.rule_id if alert else None,
        alert.level if alert else None,
        " ".join(alert.techniques) if alert else None,
        stamp(alert.alert_time) if alert else None,
        "; ".join(pair.differences),
        note,
    )
    return dict(zip(COLUMNS, values, strict=True))


def table(headers: Sequence[str], rows: Sequence[Sequence[object]]) -> list[str]:
    lines = [f"| {' | '.join(headers)} |", f"|{'---|' * len(headers)}"]
    return lines + [f"| {' | '.join(cell(value) for value in row)} |" for row in rows]


def to_markdown(data: dict[str, Any]) -> str:
    total = data["summary"]
    passed = sum(check["passed"] for check in data["checks"])
    out = [
        f"# Investigation report {cell(data['investigation_id'])}",
        "",
        f"Generated by {data['tool']} from the inputs listed at the end. Do not edit by hand.",
        "",
        *table(
            ("Item", "Value"),
            [
                ("Environment", data["environment"]),
                ("Disposition", data["disposition"]),
                ("Result", f"{data['result']}: {passed} of {len(data['checks'])} checks passed"),
                ("Endpoint records", total["endpoint_records"]),
                ("Wazuh alerts", total["alerts"]),
                ("Alerts that match their endpoint record", total["reconciliation"].get("matched", 0)),
                ("Endpoint records without an alert", total["reconciliation"].get("no_alert", 0)),
                ("Input problems", len(data["issues"])),
            ],
        ),
        "",
        "## Checks",
        "",
        *table(
            ("Check", "Expectation", "Result", "Observed"),
            [(c["id"], c["title"], "pass" if c["passed"] else "FAIL", c["detail"]) for c in data["checks"]],
        ),
        "",
        "## Alert timeline (UTC)",
        "",
        *table(
            ("Event time", "Scenario", "Event", "Record", "Rule", "Level", "Techniques", "Description"),
            [
                (
                    t["event_time_utc"],
                    t["scenario"],
                    t["event_id"],
                    t["record_id"],
                    t["rule_id"],
                    t["level"],
                    " ".join(t["techniques"]),
                    t["description"],
                )
                for t in data["timeline"]
            ],
        ),
        "",
        "## Reconciliation with the endpoint",
        "",
        "`matched` means that every field present on both sides is equal. `no_alert` says nothing about",
        "delivery: raw event archiving was disabled, so a delivered event without a matching rule looks the same.",
        "",
        *table(
            ("Scenario", "Event", "Record", "Status", "Rule", "Level", "Techniques", "Disposition"),
            [
                tuple(
                    r[k]
                    for k in [
                        "scenario",
                        "event_id",
                        "record_id",
                        "status",
                        "rule_id",
                        "level",
                        "techniques",
                        "disposition",
                    ]
                )
                for r in data["reconciliation"]
            ],
        ),
        "",
        "## Encoded commands",
        "",
        "Decoded as text only. Nothing was executed.",
        "",
    ]
    for item in data["encoded_commands"]:
        out += [f"Record {cell(item['record_id'])}: {item['status']}", ""]
        if item["decoded_text"] is not None:
            out += [*code_block(item["decoded_text"]), ""]
    out += [
        "## Process ancestry",
        "",
        "Parents are resolved by process GUID within one agent, never by process ID.",
        "",
        *table(
            ("Record", "Process", "PID", "Parent", "Parent PID", "Parent record", "Status"),
            [
                (
                    p["record_id"],
                    p["process"],
                    p["process_id"],
                    p["parent_process"],
                    p["parent_process_id"],
                    p["parent_record_id"],
                    p["status"],
                )
                for p in data["process_ancestry"]
            ],
        ),
        "",
        "## Script Blocks and their processes",
        "",
        "`corroborated`: process ID, time and command text agree. `content_only`: the export has no process",
        "ID, and exactly one process has the same command text.",
        "",
        *table(
            ("Script Block record", "Process record", "Basis"),
            [(s["record_id"], s["process_record_id"], s["status"]) for s in data["script_block_links"]],
        ),
        "",
        "## Input problems",
        "",
    ]
    if data["issues"]:
        rows = [(i["severity"], i["kind"], i["source"], i["location"], i["detail"]) for i in data["issues"]]
        out += table(("Severity", "Kind", "Source", "Record", "Detail"), rows)
    else:
        out.append("None.")
    out += [
        "",
        "## Inputs",
        "",
        *table(("File", "Records", "SHA-256"), [(i["path"], i["records"], i["sha256"]) for i in data["inputs"]]),
        "",
    ]
    return "\n".join(out)


def write(data: dict[str, Any], output: Path) -> None:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, COLUMNS, lineterminator="\n")
    writer.writeheader()
    writer.writerows(data["reconciliation"])
    files = {
        "investigation.json": json.dumps(data, indent=2, ensure_ascii=True) + "\n",
        "reconciliation.csv": buffer.getvalue(),
        "investigation-report.md": to_markdown(data),
    }
    try:
        output.mkdir(parents=True, exist_ok=True)
        for name, content in files.items():
            (output / name).write_text(content, encoding="utf-8", newline="\n")
    except OSError as exc:
        raise InvestigationError(f"cannot write to {output}: {exc}") from exc
