#!/usr/bin/env python3
"""Draw the SVG charts from reports/investigation.json. Same input, same bytes."""

import json
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "assets/charts"
BLUE, ORANGE = "#257de0", "#f47230"
INK, MUTED, GRID = "#191919", "#666666", "#e4e4e4"
ACTIVITY = {
    s["id"]: s["activity"]
    for s in json.loads((ROOT / "config/validation-manifest.json").read_text("utf-8"))["scenarios"]
}


def text(x, y, value, anchor="start", size=13, fill=INK, weight=400):
    return (
        f'<text x="{x}" y="{y}" text-anchor="{anchor}" font-size="{size}" '
        f'fill="{fill}" font-weight="{weight}">{escape(str(value))}</text>'
    )


def mark(x, y, level):
    if level is None:
        return f'<circle cx="{x}" cy="{y}" r="5" fill="#fff" stroke="{MUTED}" stroke-width="2"/>'
    return f'<circle cx="{x}" cy="{y}" r="6" fill="{ORANGE if level >= 12 else BLUE}"/>'


def save(name, width, height, title, body):
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}" '
        f'role="img" aria-label="{escape(title)}" font-family="system-ui, -apple-system, Segoe UI, sans-serif">\n'
        f'<rect width="{width}" height="{height}" fill="#fff"/>\n'
        + "\n".join([text(24, 32, title, size=17, weight=600), *body])
        + "\n</svg>\n"
    )
    (OUT / name).write_text(svg, encoding="utf-8", newline="\n")


def outcomes(data):
    columns = {"parent": 420, "script": 570, "child": 720}
    body = [
        text(columns["parent"], 66, "PowerShell process", size=12, fill=MUTED),
        text(columns["script"], 66, "Script Block", size=12, fill=MUTED),
        text(columns["child"], 66, "cmd.exe child", size=12, fill=MUTED),
    ]
    parents = {p["record_id"] for p in data["process_ancestry"] if p["process"] == "cmd.exe"}
    y = 96
    for scenario, activity in ACTIVITY.items():
        if scenario == "T01":
            y += 12
        body.append(f'<line x1="24" y1="{y + 14}" x2="856" y2="{y + 14}" stroke="{GRID}"/>')
        body += [text(24, y + 4, scenario, weight=600), text(64, y + 4, activity)]
        for row in (r for r in data["reconciliation"] if r["scenario"] == scenario):
            column = "script" if row["event_id"] == "4104" else "child" if row["record_id"] in parents else "parent"
            x, level = columns[column], row["level"]
            label = "no alert" if level is None else f"{row['rule_id']} (level {level})"
            body += [mark(x + 6, y, level), text(x + 20, y + 4, label, size=12, fill=MUTED if level is None else INK)]
        y += 30
    y += 8
    for x, level, label in (
        (30, 4, "Level 4 alert"),
        (150, 12, "Level 12 alert"),
        (280, None, "Recorded on the endpoint, no alert"),
    ):
        body += [mark(x, y, level), text(x + 14, y + 4, label, size=12, fill=MUTED)]
    save("scenario-outcomes.svg", 880, y + 24, "Alert outcome of all 20 endpoint records, by scenario", body)


def rules(data):
    names = {
        "92027": "PowerShell starts PowerShell",
        "92057": "Encoded command",
        "92004": "PowerShell starts cmd.exe",
        "100200": "CIM operating system discovery (custom)",
        "100201": "CIM process discovery (custom)",
    }
    counts = data["summary"]["alerts_by_rule"]
    body = []
    for i, (rule, count) in enumerate(sorted(counts.items(), key=lambda c: (-c[1], int(c[0])))):
        y, width = 60 + i * 34, count * 50
        body += [
            text(360, y + 13, f"{rule}  {names[rule]}", "end"),
            f'<path d="M372 {y}h{width - 4}a4 4 0 0 1 4 4v10a4 4 0 0 1 -4 4h-{width - 4}z" fill="{BLUE}"/>',
            text(372 + width + 8, y + 13, count, weight=600),
        ]
    save("alerts-by-rule.svg", 780, 240, f"{sum(counts.values())} selected Wazuh alerts, by rule", body)


if __name__ == "__main__":
    report = json.loads((ROOT / "reports/investigation.json").read_text(encoding="utf-8"))
    OUT.mkdir(parents=True, exist_ok=True)
    outcomes(report)
    rules(report)
