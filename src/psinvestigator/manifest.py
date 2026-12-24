"""Load the validation manifest and evaluate its checks. Lab record IDs live there, not in the code."""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import timezone
from pathlib import Path
from typing import Any

from .errors import InvestigationError
from .events import CHANNELS, Alert, Event, parse_offset

CHECK_FIELDS = {
    "expect_alert": {"record_id", "event_id", "rule_id", "level", "technique"},
    "expect_no_alert": {"record_id", "event_id", "rule_ids"},
    "only_records": {"rule_ids", "record_ids"},
}


@dataclass(frozen=True)
class Dataset:
    name: str
    alerts: str
    windows: tuple[str, ...]


@dataclass(frozen=True)
class Scenario:
    id: str
    marker: str
    activity: str


@dataclass(frozen=True)
class Manifest:
    investigation_id: str
    environment: str
    disposition: str
    windows_zone: timezone
    datasets: tuple[Dataset, ...]
    scenarios: tuple[Scenario, ...] = ()
    checks: tuple[dict[str, Any], ...] = field(default=())

    def scenario_of(self, event: Event) -> Scenario | None:
        """Assign an event by its marker text. A marker must not continue with a letter or digit."""
        for scenario in self.scenarios:
            _, found, rest = event.text.partition(scenario.marker)
            if found and not rest[:1].isalnum():
                return scenario
        return None


@dataclass(frozen=True)
class CheckResult:
    id: str
    title: str
    passed: bool
    detail: str


def load_manifest(path: Path) -> Manifest:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InvestigationError(f"cannot read manifest {path}: {exc}") from exc
    try:
        if raw["schema_version"] != 1:
            raise ValueError("schema_version must be 1")
        manifest = Manifest(
            investigation_id=raw["investigation_id"],
            environment=raw["environment"],
            disposition=raw["disposition"],
            windows_zone=parse_offset(raw["windows_utc_offset"]),
            datasets=tuple(Dataset(d["name"], d["alerts"], tuple(d["windows"])) for d in raw["datasets"]),
            scenarios=tuple(Scenario(s["id"], s["marker"], s["activity"]) for s in raw["scenarios"]),
            checks=tuple(raw["checks"]),
        )
        names = {d.name for d in manifest.datasets}
        if len(names) != len(manifest.datasets):
            raise ValueError("dataset names must be unique")
        for check in manifest.checks:
            needed = CHECK_FIELDS.get(check["type"])
            if needed is None:
                raise ValueError(f"unknown check type {check['type']!r}")
            missing = ({"id", "title", "dataset"} | needed) - check.keys()
            if missing or check["dataset"] not in names:
                raise ValueError(f"check {check.get('id')!r} is incomplete or names an unknown dataset")
            if "event_id" in needed and check["event_id"] not in CHANNELS:
                raise ValueError(f"check {check['id']!r} has an unsupported event_id")
    except (KeyError, TypeError, AttributeError, ValueError) as exc:
        raise InvestigationError(f"invalid manifest {path}: {exc!r}") from exc
    return manifest


def evaluate(checks: Sequence[dict[str, Any]], alerts: Sequence[Alert], local: Sequence[Event]) -> list[CheckResult]:
    return [_evaluate(check, alerts, local) for check in checks]


def _evaluate(check: dict[str, Any], alerts: Sequence[Alert], local: Sequence[Event]) -> CheckResult:
    pool = [a for a in alerts if a.event.dataset == check["dataset"]]
    kind = check["type"]
    if kind == "only_records":
        found = sorted({a.event.record_id for a in pool if a.rule_id in check["rule_ids"]}, key=int)
        passed = found == sorted(check["record_ids"], key=int)
        detail = f"records with these rules: {', '.join(found) or 'none'}"
        return CheckResult(check["id"], check["title"], passed, detail)

    channel = CHANNELS[check["event_id"]]
    mine = [a for a in pool if (a.event.channel, a.event.record_id) == (channel, check["record_id"])]
    if kind == "expect_alert":
        passed = any(
            (a.rule_id, a.level) == (check["rule_id"], check["level"]) and check["technique"] in a.techniques
            for a in mine
        )
        seen = ", ".join(f"rule {a.rule_id} level {a.level}" for a in mine) or "no alert"
        return CheckResult(check["id"], check["title"], passed, f"record {check['record_id']}: {seen}")

    # A quiet rule proves nothing unless the event itself was recorded on the endpoint.
    recorded = any(
        (e.dataset, e.channel, e.record_id) == (check["dataset"], channel, check["record_id"]) for e in local
    )
    fired = sorted({a.rule_id for a in mine if a.rule_id in check["rule_ids"]})
    state = f"fired: {', '.join(fired)}" if fired else "rules did not fire"
    where = "recorded on the endpoint" if recorded else "NOT found in the endpoint export"
    return CheckResult(
        check["id"], check["title"], recorded and not fired, f"record {check['record_id']} {where}; {state}"
    )
