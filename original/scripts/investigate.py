import base64
import binascii
import json
import re
from pathlib import Path
from collections import Counter
from datetime import datetime

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "evidence"
REPORTS = ROOT / "reports"

INPUTS = {
    "initial": "initial-wazuh-alerts.json",
    "validation": "live-validation-alerts.json",
}


def decode_command(command):
    match = re.search(
        r"(?i)(?:^|\s)-EncodedCommand\s+"
        r"([A-Za-z0-9+/]+={0,2})(?=\s|$)",
        command or "",
    )

    if not match:
        return None

    try:
        return base64.b64decode(
            match.group(1), validate=True
        ).decode("utf-16-le")
    except (ValueError, UnicodeError, binascii.Error):
        return None


def normalize(alert, dataset):
    win = alert["data"]["win"]
    system = win["system"]
    data = win.get("eventdata", {})
    rule = alert["rule"]

    event_id = str(system["eventID"])
    command = data.get("commandLine", "")

    return {
        "dataset": dataset,
        "agent_id": str(alert["agent"]["id"]),
        "channel": system["channel"],
        "event_id": event_id,
        "record_id": str(system["eventRecordID"]),
        "event_time": system["systemTime"],
        "alert_time": alert["timestamp"],
        "rule_id": str(rule["id"]),
        "level": int(rule["level"]),
        "description": rule["description"],
        "mitre": rule.get("mitre", {}).get("id", []),
        "image": data.get("image"),
        "parent_image": data.get("parentImage"),
        "process_guid": data.get("processGuid"),
        "parent_process_guid": data.get("parentProcessGuid"),
        "process_id": (
            data.get("processId") if event_id == "1"
            else system.get("processID")
        ),
        "script_block_id": data.get("scriptBlockId"),
        "script_block_text": data.get("scriptBlockText"),
        "command_line": command,
        "decoded_command": decode_command(command),
    }


def event_key(event):
    return (
        event["agent_id"],
        event["channel"],
        event["record_id"],
    )


def correlate_processes(events):
    index = {
        (e["agent_id"], e["process_guid"].lower()): e
        for e in events
        if e["event_id"] == "1" and e["process_guid"]
    }

    relationships = []

    for child in events:
        guid = child["parent_process_guid"]

        if not guid:
            continue

        parent = index.get(
            (child["agent_id"], guid.lower())
        )

        if parent:
            relationships.append({
                "dataset": child["dataset"],
                "parent_record": parent["record_id"],
                "child_record": child["record_id"],
                "parent_image": parent["image"],
                "child_image": child["image"],
                "parent_pid": parent["process_id"],
                "child_pid": child["process_id"],
                "matched_guid": guid,
            })

    return relationships


def validate(events):
    live = [
        e for e in events
        if e["dataset"] == "validation"
    ]

    def has(record, rule, level, technique):
        return any(
            e["record_id"] == record
            and e["rule_id"] == rule
            and e["level"] == level
            and technique in e["mitre"]
            for e in live
        )

    custom = {
        (e["record_id"], e["rule_id"])
        for e in live
        if e["rule_id"] in {"100200", "100201"}
    }

    return {
        "T01_os_discovery": has(
            "2409", "100200", 4, "T1082"
        ),
        "T02_process_discovery": has(
            "2426", "100201", 4, "T1057"
        ),
        "T03_negative_control": (
            has("243390", "92027", 4, "T1059.001")
            and not any(
                record == "2444"
                for record, _ in custom
            )
        ),
        "T04_encoded_regression": has(
            "243467", "92057", 12, "T1059.001"
        ),
        "T05_child_process_regression": has(
            "243615", "92004", 4, "T1059.003"
        ),
        "custom_alert_scope": custom == {
            ("2409", "100200"),
            ("2426", "100201"),
        },
    }


def write_json(name, data):
    REPORTS.mkdir(exist_ok=True)
    (REPORTS / name).write_text(
        json.dumps(data, indent=2, ensure_ascii=False)
        + "\n",
        encoding="utf-8",
    )


def main():
    events = []
    seen = set()
    duplicates = 0
    errors = []

    for dataset, filename in INPUTS.items():
        with (EVIDENCE / filename).open(
            encoding="utf-8"
        ) as source:
            for number, line in enumerate(source, 1):
                try:
                    event = normalize(
                        json.loads(line), dataset
                    )

                    key = event_key(event)

                    if key in seen:
                        duplicates += 1
                        continue

                    seen.add(key)
                    events.append(event)

                except (ValueError, KeyError, TypeError) as exc:
                    errors.append({
                        "file": filename,
                        "line": number,
                        "error": str(exc),
                    })

    events.sort(
        key=lambda e: datetime.fromisoformat(
            e["event_time"].replace("Z", "+00:00")
        )
    )

    relationships = correlate_processes(events)
    checks = validate(events)

    summary = {
        "total_unique_alerts": len(events),
        "duplicates": duplicates,
        "parse_errors": errors,
        "datasets": dict(Counter(
            e["dataset"] for e in events
        )),
        "rule_distribution": dict(Counter(
            e["rule_id"] for e in events
        )),
        "event_distribution": dict(Counter(
            e["event_id"] for e in events
        )),
        "mitre_techniques": sorted({
            technique
            for e in events
            for technique in e["mitre"]
        }),
        "decoded_commands": [
            {
                "record_id": e["record_id"],
                "decoded": e["decoded_command"],
            }
            for e in events
            if e["decoded_command"] is not None
        ],
        "process_relationships": relationships,
        "validation_checks": checks,
        "checks_passed": sum(checks.values()),
        "checks_total": len(checks),
    }

    write_json("normalized-events.json", events)
    write_json("process-relationships.json", relationships)
    write_json("investigation-summary.json", summary)

    print(json.dumps(summary, indent=2))

    if errors or not all(checks.values()):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
