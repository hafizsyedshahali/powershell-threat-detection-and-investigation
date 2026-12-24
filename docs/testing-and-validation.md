# Testing and validation

| Kind | What it shows |
|---|---|
| Live | What the lab manager did with real events |
| Offline engine | What Wazuh's rule code does with given fields |
| Synthetic tests | That the Python code handles valid and broken input |

## Baseline

The PowerShell export covers 24 December 2026, 01:29 to 19:42 local time (UTC+05:00).

| Baseline | Count |
|---|---:|
| PowerShell events | 351 |
| Script Block events (4104), all in one part | 256 |
| PowerShell process creations | 31, of which 27 started by the Wazuh agent |
| All Sysmon process creations | 2,507, **unverified**: noted during the lab, not in the export |

It contains earlier lab work, so it is not a clean or production baseline. The rows are [withheld](../evidence/README.md).

## Simulations

Every scenario started a new PowerShell process with a unique marker in its command. The commands only printed text or read local information.

| ID | Activity | Expected | Observed live |
|---|---|---|---|
| S01 | Plain child process | 92027 | 92027 |
| S02 | Encoded command | 92057 | 92057 |
| S03 | CIM operating system discovery, before the custom rules | none for the Script Block | none |
| S04 | PowerShell starts `cmd.exe` | 92004 | 92004 |
| T01 | CIM operating system discovery | 100200 | 100200, record 2409 |
| T02 | CIM process discovery | 100201 | 100201, record 2426 |
| T03 | `Get-Date` control | no custom alert | none, record 2444 is on the endpoint |
| T04 | Encoded command | 92057 | 92057, record 243467 |
| T05 | PowerShell starts `cmd.exe` | 92004 | 92004, record 243615 |

S03 and T01 are a real before-and-after comparison. Process discovery was **not** tested before deployment. Offline, the stock rules raise nothing for T02, but that is not a live result.

T04 and T05 show that two selected detections still work. They do not show compatibility with the whole ruleset, and the [offline audit](detection-engineering.md#finding-1-v1-hides-built-in-alerts) found that it is not complete.

## Reconciliation

All 20 endpoint records were compared with the 13 alerts on process GUIDs, process IDs, creation time, command lines, file hashes and Script Block content. All 13 are equal. The full table is in the [report](../reports/investigation-report.md#reconciliation-with-the-endpoint).

Seven Script Block events have no alert. They are not "dropped": the manager's raw archive was disabled, so nobody can tell whether they arrived.

## Python tests

| Suite | Tests | Notes |
|---|---:|---|
| Original | 21 | Unmodified, run on the originals and on the sanitized copy |
| Public | 69 | Includes one test that runs the original 21 |

The original checks used fixed record IDs and tested the Python logic only. The new suite adds malformed input, identity conflicts, agent isolation, process ID reuse, split Script Blocks, altered evidence and privacy checks.
