"""SYNTHETIC test data. None of these events was observed in the lab."""

import base64
import json

SYSMON = "Microsoft-Windows-Sysmon/Operational"
POWERSHELL = "Microsoft-Windows-PowerShell/Operational"


def guid(number: int) -> str:
    return f"{{aaaaaaaa-0000-0000-0000-{number:012x}}}"


def encode(text: str) -> str:
    return base64.b64encode(text.encode("utf-16-le")).decode("ascii")


def process(record=1, number=1, parent=99, pid=100, ppid=50, second=0, agent="001", rule="92027", **data):
    return {
        "timestamp": f"2030-01-01T05:00:{second + 1:02}.000+0500",
        "rule": {"id": rule, "level": 4, "description": "synthetic", "mitre": {"id": ["T1059.001"]}},
        "agent": {"id": agent},
        "data": {
            "win": {
                "system": {
                    "eventID": "1",
                    "channel": SYSMON,
                    "eventRecordID": str(record),
                    "systemTime": f"2030-01-01T00:00:{second:02}.0100000Z",
                },
                "eventdata": {
                    "utcTime": f"2030-01-01 00:00:{second:02}.000",
                    "processGuid": guid(number),
                    "processId": str(pid),
                    "image": "C:\\\\Windows\\\\powershell.exe",
                    "commandLine": "powershell.exe -NoProfile",
                    "parentProcessGuid": guid(parent),
                    "parentProcessId": str(ppid),
                    "parentImage": "C:\\\\Windows\\\\explorer.exe",
                    **data,
                },
            }
        },
    }


def script(record=1, text="Get-Date", pid=100, second=1, agent="001", part=1, total=1, number=7, rule="100200"):
    return {
        "timestamp": f"2030-01-01T05:00:{second + 1:02}.000+0500",
        "rule": {"id": rule, "level": 4, "description": "synthetic", "mitre": {"id": ["T1082"]}},
        "agent": {"id": agent},
        "data": {
            "win": {
                "system": {
                    "eventID": "4104",
                    "channel": POWERSHELL,
                    "eventRecordID": str(record),
                    "systemTime": f"2030-01-01T00:00:{second:02}.0000000Z",
                    "processID": str(pid),
                },
                "eventdata": {
                    "messageNumber": str(part),
                    "messageTotal": str(total),
                    "scriptBlockText": text,
                    "scriptBlockId": guid(number).strip("{}"),
                },
            }
        },
    }


def lines(*alerts) -> list[str]:
    return [json.dumps(alert) + "\n" for alert in alerts]
