import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "reports"

summary = json.loads(
    (REPORTS / "investigation-summary.json")
    .read_text(encoding="utf-8")
)

events = json.loads(
    (REPORTS / "normalized-events.json")
    .read_text(encoding="utf-8")
)

lines = [
    "# PowerShell Threat Detection and Investigation",
    "",
    "## 1. Executive Summary",
    "",
    "Investigation ID: SOC-P03-001",
    "Environment: Controlled SOC home lab",
    "Date: 2026-12-24",
    "Classification: Authorized benign simulation",
    "",
    "## 2. Investigation Metrics",
    "",
    "| Metric | Result |",
    "|---|---:|",
    f"| Unique alerts | {summary['total_unique_alerts']} |",
    f"| Duplicates | {summary['duplicates']} |",
    f"| Parse errors | {len(summary['parse_errors'])} |",
    f"| Decoded commands | {len(summary['decoded_commands'])} |",
    f"| Process relationships | {len(summary['process_relationships'])} |",
    f"| MITRE techniques | {len(summary['mitre_techniques'])} |",
    "",
    "## 3. Detection Distribution",
    "",
    "| Rule ID | Alert count |",
    "|---|---:|",
]

for rule, count in sorted(
    summary["rule_distribution"].items()
):
    lines.append(f"| {rule} | {count} |")

lines.extend([
    "",
    "## 4. MITRE ATT&CK Mapping",
    "",
])

names = {
    "T1059.001": "PowerShell",
    "T1059.003": "Windows Command Shell",
    "T1082": "System Information Discovery",
    "T1057": "Process Discovery",
}

for technique in summary["mitre_techniques"]:
    lines.append(
        f"- {technique}: {names.get(technique, 'Unknown')}"
    )

lines.extend([
    "",
    "## 5. Chronological Timeline",
    "",
    "| Event time UTC | Dataset | Record | Rule | Level |",
    "|---|---|---:|---:|---:|",
])

for event in events:
    lines.append(
        f"| {event['event_time']} | "
        f"{event['dataset']} | "
        f"{event['record_id']} | "
        f"{event['rule_id']} | "
        f"{event['level']} |"
    )

lines.extend([
    "",
    "## 6. Decoded PowerShell Commands",
    "",
    "Decoded as data only. No commands were executed "
    "by the investigation engine.",
    "",
])

for item in summary["decoded_commands"]:
    lines.extend([
        f"Record: {item['record_id']}",
        "",
        "```text",
        item["decoded"],
        "```",
        "",
    ])

lines.extend([
    "## 7. Process Relationships",
    "",
    "| Parent record | Child record | Parent PID | Child PID |",
    "|---:|---:|---:|---:|",
])

for item in summary["process_relationships"]:
    lines.append(
        f"| {item['parent_record']} | "
        f"{item['child_record']} | "
        f"{item['parent_pid']} | "
        f"{item['child_pid']} |"
    )

lines.extend([
    "",
    "## 8. Automated Validation",
    "",
    "| Check | Result |",
    "|---|---|",
])

for check, result in summary["validation_checks"].items():
    status = "PASS" if result else "FAIL"
    lines.append(f"| {check} | {status} |")

lines.extend([
    "",
    "## 9. Analyst Assessment",
    "",
    "- Both custom discovery rules triggered as expected.",
    "- Selected existing encoded-command and CMD "
    "detections remained functional.",
    "- The benign negative control did not trigger "
    "either custom discovery rule.",
    "- Encoded commands alone do not establish malicious intent.",
    "- No actual compromise was established.",
    "",
    "## 10. Limitations",
    "",
    "- Controlled lab evidence only.",
    "- No production false-positive rate established.",
    "- Complete ruleset compatibility not established.",
    "- Non-alerting events were not reconciled "
    "against server-side archives.",
    "- Custom rules match selected command-text patterns, "
    "not complete PowerShell syntax.",
    "- Investigation validation uses fixed lab record IDs.",
    "- Unit tests validate Python logic, not the Wazuh engine.",
    "",
    "## 11. Disposition",
    "",
    "Authorized benign simulation. No containment required.",
    "",
])

output = REPORTS / "investigation-report.md"
output.write_text(
    "\n".join(lines),
    encoding="utf-8"
)

print(f"Report generated: {output}")
print(f"Report size: {output.stat().st_size} bytes")
