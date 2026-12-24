"""Parse and validate Wazuh alerts (JSON Lines) and Windows event exports (CSV)."""

from __future__ import annotations

import csv
import json
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .encoded import ABSENT, Decoded, decode_command
from .errors import InvestigationError

SYSMON = "Microsoft-Windows-Sysmon/Operational"
POWERSHELL = "Microsoft-Windows-PowerShell/Operational"
CHANNELS = {"1": SYSMON, "4104": POWERSHELL}
GUID = re.compile(r"\{?([0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})\}?")
OFFSET = re.compile(r"([+-])(\d{2}):(\d{2})")


@dataclass(frozen=True)
class Issue:
    """A problem with one input record. Errors fail the run, warnings do not."""

    severity: str
    kind: str
    source: str
    location: int
    detail: str


@dataclass(frozen=True)
class Event:
    """One Windows event, from either source, in a common form."""

    dataset: str
    source: str
    location: int
    agent_id: str | None
    channel: str
    event_id: str
    record_id: str
    event_time: datetime
    process_guid: str | None = None
    parent_process_guid: str | None = None
    process_id: int | None = None
    parent_process_id: int | None = None
    created: datetime | None = None
    image: str | None = None
    parent_image: str | None = None
    command_line: str | None = None
    parent_command_line: str | None = None
    hashes: str | None = None
    script_block_id: str | None = None
    script_block_text: str | None = None
    fragment: int | None = None
    fragments: int | None = None
    decoded: Decoded = ABSENT

    @property
    def key(self) -> tuple[str | None, str, str]:
        return (self.agent_id, self.channel, self.record_id)

    def content(self) -> tuple[object, ...]:
        """Everything that must agree if two records claim to be the same event."""
        return (
            self.event_id,
            self.event_time,
            self.process_guid,
            self.parent_process_guid,
            self.process_id,
            self.command_line,
            self.script_block_id,
            self.script_block_text,
            self.fragment,
        )

    @property
    def text(self) -> str:
        parts = (self.command_line, self.script_block_text, self.decoded.text)
        return "\n".join(part for part in parts if part)


@dataclass(frozen=True)
class Alert:
    """A Wazuh rule match on one event."""

    event: Event
    alert_time: datetime
    rule_id: str
    level: int
    description: str
    techniques: tuple[str, ...]


@dataclass
class Loaded:
    alerts: list[Alert] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)
    duplicates: int = 0


def parse_utc(value: str) -> datetime:
    """Parse a timestamp that states its offset, and convert it to UTC."""
    moment = datetime.fromisoformat(value)
    if moment.tzinfo is None:
        raise ValueError(f"timestamp has no UTC offset: {value!r}")
    return moment.astimezone(timezone.utc)


def parse_offset(value: str) -> timezone:
    match = OFFSET.fullmatch(value)
    if not match:
        raise ValueError(f"UTC offset must look like +05:00, not {value!r}")
    delta = timedelta(hours=int(match[2]), minutes=int(match[3]))
    return timezone(-delta if match[1] == "-" else delta)


def normalize_guid(value: str | None) -> str | None:
    if value is None or not value.strip("{}- "):
        return None
    match = GUID.fullmatch(value.strip())
    if not match:
        raise ValueError(f"malformed GUID: {value!r}")
    return match[1].lower()


def unescape(value: str | None) -> str | None:
    """Undo the extra backslash escaping that Wazuh applies to win.eventdata values."""
    return None if value is None else re.sub(r'\\([\\"])', r"\1", value).strip()


def _number(value: str | None) -> int | None:
    return None if value in (None, "") else int(str(value), 10)


def _require(mapping: Any, path: str) -> Any:
    current = mapping
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            raise ValueError(f"missing field {path}")
        current = current[part]
    return current


def _text(mapping: Any, path: str) -> str:
    value = _require(mapping, path)
    if not isinstance(value, str) or not value:
        raise ValueError(f"field {path} must be a non-empty string")
    return value


def alert_from_json(raw: Any, dataset: str, source: str, line: int) -> Alert:
    """Validate one decoded alert. Raises ValueError with the reason if it is unusable."""
    event_id = _text(raw, "data.win.system.eventID")
    channel = _text(raw, "data.win.system.channel")
    if CHANNELS.get(event_id) != channel:
        raise ValueError(f"unsupported event {event_id} in channel {channel}")
    data = _require(raw, "data.win.eventdata")
    if not isinstance(data, dict) or not all(isinstance(v, str) for v in data.values()):
        raise ValueError("data.win.eventdata must be an object of strings")
    level = _require(raw, "rule.level")
    if not isinstance(level, int) or isinstance(level, bool):
        raise ValueError("field rule.level must be an integer")
    mitre = raw["rule"].get("mitre", {})
    techniques = mitre.get("id", []) if isinstance(mitre, dict) else None
    if not isinstance(techniques, list) or not all(isinstance(t, str) for t in techniques):
        raise ValueError("field rule.mitre.id must be a list of strings")

    common: dict[str, Any] = {
        "dataset": dataset,
        "source": source,
        "location": line,
        "agent_id": _text(raw, "agent.id"),
        "channel": channel,
        "event_id": event_id,
        "record_id": _text(raw, "data.win.system.eventRecordID"),
        "event_time": parse_utc(_text(raw, "data.win.system.systemTime")),
    }
    if event_id == "1":
        for name in ("processGuid", "processId", "image", "commandLine", "utcTime"):
            _text(data, name)
        command = unescape(data["commandLine"])
        event = Event(
            **common,
            process_guid=normalize_guid(data["processGuid"]),
            parent_process_guid=normalize_guid(data.get("parentProcessGuid")),
            process_id=_number(data["processId"]),
            parent_process_id=_number(data.get("parentProcessId")),
            created=parse_utc(data["utcTime"] + "+00:00"),
            image=unescape(data["image"]),
            parent_image=unescape(data.get("parentImage")),
            command_line=command,
            parent_command_line=unescape(data.get("parentCommandLine")),
            hashes=data.get("hashes"),
            decoded=decode_command(command),
        )
    else:
        event = Event(
            **common,
            process_id=_number(_text(raw, "data.win.system.processID")),
            script_block_id=normalize_guid(_text(data, "scriptBlockId")),
            script_block_text=unescape(_text(data, "scriptBlockText")),
            fragment=_number(_text(data, "messageNumber")),
            fragments=_number(_text(data, "messageTotal")),
        )
    return Alert(
        event=event,
        alert_time=parse_utc(_text(raw, "timestamp")),
        rule_id=_text(raw, "rule.id"),
        level=level,
        description=_text(raw, "rule.description"),
        techniques=tuple(techniques),
    )


def load_alerts(lines: Iterable[str], dataset: str, source: str) -> tuple[list[Alert], list[Issue]]:
    alerts, issues = [], []
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            alerts.append(alert_from_json(json.loads(line), dataset, source, number))
        except json.JSONDecodeError as exc:
            issues.append(Issue("error", "malformed_json", source, number, exc.msg))
        except (ValueError, RecursionError) as exc:
            issues.append(Issue("error", "invalid_record", source, number, str(exc)))
    return alerts, issues


def deduplicate(alerts: Iterable[Alert]) -> Loaded:
    """Drop exact repeats. Report records that share an identity but not their content.

    A conflict can mean a cleared log, a re-enrolled agent or altered evidence. The first record is
    kept so that the output is stable, and the conflict fails the run.
    """
    result = Loaded()
    seen: dict[tuple[str | None, str, str], list[Alert]] = {}
    for alert in alerts:
        event = alert.event
        known = seen.setdefault(event.key, [])
        if known and known[0].event.content() != event.content():
            detail = f"record {event.record_id} differs from {known[0].event.source}:{known[0].event.location}"
            issue = Issue("error", "conflicting_identity", event.source, event.location, detail)
            result.issues.append(issue)
            continue
        if any((k.rule_id, k.level) == (alert.rule_id, alert.level) for k in known):
            result.duplicates += 1
            continue
        known.append(alert)
        result.alerts.append(alert)
    result.alerts.sort(key=lambda a: (a.event.event_time, a.event.channel, int(a.rule_id)))
    return result


SYSMON_FIELDS = [
    "RuleName",
    "UtcTime",
    "ProcessGuid",
    "ProcessId",
    "Image",
    "FileVersion",
    "Description",
    "Product",
    "Company",
    "OriginalFileName",
    "CommandLine",
    "CurrentDirectory",
    "User",
    "LogonGuid",
    "LogonId",
    "TerminalSessionId",
    "IntegrityLevel",
    "Hashes",
    "ParentProcessGuid",
    "ParentProcessId",
    "ParentImage",
    "ParentCommandLine",
    "ParentUser",
]
SCRIPT_BLOCK = re.compile(
    r"Creating Scriptblock text \((\d+) of (\d+)\):\n(.*)\n\nScriptBlock ID: ([0-9a-fA-F-]{36})\nPath: ?(.*)",
    re.S,
)


def parse_sysmon_message(message: str) -> dict[str, str]:
    """Read the rendered Event ID 1 message.

    Fields are accepted only in their fixed order, so a line break inside a command line cannot
    pass itself off as a later field unless it uses the very next field name.
    """
    fields: dict[str, str] = {}
    expected = iter(SYSMON_FIELDS)
    upcoming, current = next(expected, None), None
    for line in message.replace("\r\n", "\n").split("\n")[1:]:
        if upcoming and line.startswith(upcoming + ":"):
            current = upcoming
            fields[current] = line[len(upcoming) + 1 :].strip()
            upcoming = next(expected, None)
        elif current:
            fields[current] += "\n" + line
    missing = [name for name in SYSMON_FIELDS if name not in fields]
    if missing:
        raise ValueError(f"missing Sysmon field {missing[0]}")
    return fields


def event_from_row(row: dict[str, str], zone: timezone, dataset: str, source: str, line: int) -> Event:
    for name in ("TimeCreated", "Id", "RecordId", "Message"):
        if not row.get(name):
            raise ValueError(f"missing column {name}")
    local = datetime.strptime(row["TimeCreated"], "%m/%d/%Y %I:%M:%S %p").replace(tzinfo=zone)
    if row["Id"] not in CHANNELS:
        raise ValueError(f"unsupported event {row['Id']}")
    common: dict[str, Any] = {
        "dataset": dataset,
        "source": source,
        "location": line,
        "agent_id": None,
        "channel": CHANNELS[row["Id"]],
        "event_id": row["Id"],
        "record_id": row["RecordId"],
        "event_time": local.astimezone(timezone.utc),
    }
    if row["Id"] == "4104":
        match = SCRIPT_BLOCK.fullmatch(row["Message"].replace("\r\n", "\n"))
        if not match:
            raise ValueError("unrecognized Script Block message")
        return Event(
            **common,
            script_block_id=normalize_guid(match[4]),
            script_block_text=match[3].strip(),
            fragment=int(match[1]),
            fragments=int(match[2]),
        )
    data = parse_sysmon_message(row["Message"])
    return Event(
        **common,
        process_guid=normalize_guid(data["ProcessGuid"]),
        parent_process_guid=normalize_guid(data["ParentProcessGuid"]),
        process_id=int(data["ProcessId"]),
        parent_process_id=int(data["ParentProcessId"]),
        created=parse_utc(data["UtcTime"] + "+00:00"),
        image=data["Image"],
        parent_image=data["ParentImage"],
        command_line=data["CommandLine"],
        parent_command_line=data["ParentCommandLine"],
        hashes=data["Hashes"],
        decoded=decode_command(data["CommandLine"]),
    )


def load_windows(handle: Iterable[str], zone: timezone, dataset: str, source: str) -> tuple[list[Event], list[Issue]]:
    events: list[Event] = []
    issues: list[Issue] = []
    seen: dict[tuple[str, str], Event] = {}
    for number, row in enumerate(csv.DictReader(handle), 1):
        try:
            event = event_from_row(row, zone, dataset, source, number)
        except ValueError as exc:
            issues.append(Issue("error", "invalid_record", source, number, str(exc)))
            continue
        known = seen.setdefault((event.channel, event.record_id), event)
        if known is not event:
            same = known.content() == event.content()
            kind = "duplicate_record" if same else "conflicting_identity"
            detail = f"record {event.record_id} repeats row {known.location}"
            issues.append(Issue("warning" if same else "error", kind, source, number, detail))
            continue
        events.append(event)
    return events, issues


def open_text(path: Path) -> Iterator[str]:
    """Yield lines with their endings, and turn I/O problems into one clear error."""
    try:
        with path.open(encoding="utf-8-sig", newline="") as handle:
            yield from handle
    except (OSError, UnicodeDecodeError) as exc:
        raise InvestigationError(f"cannot read {path}: {exc}") from exc
