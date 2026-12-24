"""Link events to each other. Every link states what it is based on; weak evidence gives no link."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import timedelta

from .events import Alert, Event

PID_WINDOW = timedelta(hours=1)
CLOCK_TOLERANCE = timedelta(seconds=1)


@dataclass(frozen=True)
class Ancestry:
    """status: linked, parent_not_observed, parent_unknown or conflicting."""

    child: Event
    status: str
    parent: Event | None = None


@dataclass(frozen=True)
class ScriptLink:
    """status: corroborated, pid_and_time_only, content_only, ambiguous or unresolved."""

    script: Event
    status: str
    process: Event | None = None


@dataclass(frozen=True)
class Script:
    agent_id: str | None
    script_block_id: str
    text: str
    received: tuple[int, ...]
    total: int
    complete: bool


@dataclass(frozen=True)
class Reconciled:
    """status: matched, mismatched, no_alert or alert_only."""

    status: str
    local: Event | None
    alert: Alert | None
    differences: tuple[str, ...] = ()


def link_processes(events: Iterable[Event]) -> list[Ancestry]:
    """Resolve parents by process GUID within one agent. A PID is never used, because it is reused."""
    processes = [e for e in events if e.event_id == "1" and e.process_guid]
    index = {(e.agent_id, e.process_guid): e for e in processes}
    links = []
    for child in processes:
        if child.parent_process_guid is None:
            links.append(Ancestry(child, "parent_unknown"))
            continue
        parent = index.get((child.agent_id, child.parent_process_guid))
        if parent is None or parent is child:
            links.append(Ancestry(child, "parent_not_observed"))
            continue
        same_pid = child.parent_process_id in (None, parent.process_id)
        in_order = not (parent.created and child.created and parent.created > child.created)
        links.append(Ancestry(child, "linked" if same_pid and in_order else "conflicting", parent))
    return links


def _content_agrees(script: Event, process: Event) -> bool:
    text = script.script_block_text
    if not text:
        return False
    return text == process.decoded.text or text in (process.command_line or "")


def link_script_blocks(events: Iterable[Event], window: timedelta = PID_WINDOW) -> list[ScriptLink]:
    """Attribute Script Block events to processes.

    Event 4104 has no process GUID. With a PID, take the latest process with that PID created before
    the event. PID and time alone cannot rule out a reused PID, so that link is marked as weaker
    unless the command text agrees. Without a PID (the CSV export), only a unique text match counts.
    """
    pool = list(events)
    processes = [e for e in pool if e.event_id == "1" and e.created]
    links = []
    for script in (e for e in pool if e.event_id == "4104"):
        near = [
            p
            for p in processes
            if p.agent_id == script.agent_id
            and p.created is not None
            and -CLOCK_TOLERANCE <= script.event_time - p.created <= window
            and (script.process_id is None or p.process_id == script.process_id)
        ]
        agreeing = [p for p in near if _content_agrees(script, p)]
        if script.process_id is None:
            if len(agreeing) == 1:
                links.append(ScriptLink(script, "content_only", agreeing[0]))
            else:
                links.append(ScriptLink(script, "ambiguous" if agreeing else "unresolved"))
        elif near:
            latest = max(near, key=lambda p: (p.created, p.record_id))
            status = "corroborated" if latest in agreeing else "pid_and_time_only"
            links.append(ScriptLink(script, status, latest))
        else:
            links.append(ScriptLink(script, "unresolved"))
    return links


def assemble_scripts(events: Iterable[Event]) -> list[Script]:
    """Join the parts of split Script Blocks. Gaps are marked, never filled in."""
    groups: dict[tuple[str | None, str], list[Event]] = defaultdict(list)
    for event in events:
        if event.event_id == "4104" and event.script_block_id:
            groups[(event.agent_id, event.script_block_id)].append(event)
    scripts = []
    for (agent_id, block_id), members in groups.items():
        parts: dict[int, set[str]] = defaultdict(set)
        for event in members:
            parts[event.fragment or 0].add(event.script_block_text or "")
        totals = {event.fragments or 0 for event in members}
        received = tuple(sorted(parts))
        consistent = len(totals) == 1 and all(len(texts) == 1 for texts in parts.values())
        complete = consistent and received == tuple(range(1, max(totals) + 1))
        text = "".join(min(parts[number]) for number in received)
        scripts.append(Script(agent_id, block_id, text, received, max(totals), complete))
    return scripts


COMPARED = (
    ("process_guid", "process GUID"),
    ("parent_process_guid", "parent process GUID"),
    ("process_id", "process ID"),
    ("parent_process_id", "parent process ID"),
    ("created", "process creation time"),
    ("image", "image"),
    ("command_line", "command line"),
    ("parent_command_line", "parent command line"),
    ("hashes", "file hash"),
    ("script_block_id", "Script Block ID"),
    ("script_block_text", "Script Block text"),
)


def reconcile(local: Sequence[Event], alerts: Sequence[Alert]) -> list[Reconciled]:
    """Match endpoint records to alerts by channel and record ID, then compare their content.

    An endpoint record without an alert is "no_alert". That says nothing about delivery, because a
    delivered event that matches no alerting rule looks the same.
    """
    by_record: dict[tuple[str, str], list[Alert]] = defaultdict(list)
    for alert in alerts:
        by_record[(alert.event.channel, alert.event.record_id)].append(alert)
    results = []
    for event in local:
        matches = by_record.pop((event.channel, event.record_id), [])
        if not matches:
            results.append(Reconciled("no_alert", event, None))
        for alert in matches:
            differences = [
                label
                for name, label in COMPARED
                # The CSV export has no process ID for Script Block events.
                if not (name == "process_id" and event.process_id is None)
                and getattr(event, name) != getattr(alert.event, name)
            ]
            if abs(event.event_time - alert.event.event_time) > CLOCK_TOLERANCE:
                differences.append("event time")
            status = "mismatched" if differences else "matched"
            results.append(Reconciled(status, event, alert, tuple(differences)))
    results += [Reconciled("alert_only", None, a) for left in by_record.values() for a in left]
    return sorted(results, key=_order)


def _order(item: Reconciled) -> tuple[object, ...]:
    event = item.alert.event if item.alert else item.local
    if event is None:  # pragma: no cover - one side is always present
        raise ValueError("empty reconciliation entry")
    return (event.event_time.replace(microsecond=0), event.channel, int(event.record_id))
