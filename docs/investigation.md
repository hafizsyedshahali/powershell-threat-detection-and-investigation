# Investigation

## Workflow

1. Verify the evidence hashes.
2. Parse both sources; report duplicates, conflicts and bad records.
3. Convert all times to UTC. The CSV export has local times, so the manifest states their offset.
4. Match each endpoint record to its alert and compare the fields.
5. Rebuild process ancestry and attribute the Script Blocks.
6. Decode encoded commands as text.
7. Evaluate the checks and write the report.

## Process ancestry

```mermaid
flowchart TD
    X["powershell.exe, PID 13036<br/>interactive session, outside the selected alerts"]
    X --> P["powershell.exe, PID 1860<br/>record 243542, rule 92027"]
    P --> C["cmd.exe /c echo ..., PID 11024<br/>record 243615, rule 92004"]
    P -. "same process, content match" .-> S["Script Block record 2456<br/>no alert"]
```

This is T05; S04 has the same shape. Parents are matched by process GUID and agent only, because Windows reuses process IDs. The interactive parent is not in the alert set, so the tool reports `parent_not_observed` instead of guessing.

Event 4104 carries no process GUID. The tool states how strong each link is:

| Basis | Meaning |
|---|---|
| `corroborated` | Process ID, time and command text agree |
| `pid_and_time_only` | A reused process ID cannot be ruled out |
| `content_only` | The export has no process ID, but exactly one process has this text |
| `ambiguous`, `unresolved` | No link |

## Encoded commands

| Record | Decoded text | Second source |
|---|---|---|
| 242042 | `Write-Output 'SOC-P03-20261224-194726-S02'` | Script Block 2370 |
| 243467 | `Write-Output 'SOC-P03-VAL-20261224-200042-T04'` | Script Block 2451 |

Decoding is strict Base64 and UTF-16LE. The result is never executed. The Script Block events recorded the same text independently.

## Disposition

**Authorized benign simulation. No containment required.** The markers, time windows, account and commands all fit the test plan. The level 12 alerts are true detections of an encoded command with harmless content.

For an unknown alert of this kind, the next questions would be: who ran it and is that normal for them, what started PowerShell, what does the decoded text do, and what happened next on the host and the network?
