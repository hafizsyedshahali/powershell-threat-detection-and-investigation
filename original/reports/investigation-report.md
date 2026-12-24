# PowerShell Threat Detection and Investigation

## 1. Executive Summary

Investigation ID: SOC-P03-001
Environment: Controlled SOC home lab
Date: 2026-12-24
Classification: Authorized benign simulation

## 2. Investigation Metrics

| Metric | Result |
|---|---:|
| Unique alerts | 13 |
| Duplicates | 0 |
| Parse errors | 0 |
| Decoded commands | 2 |
| Process relationships | 2 |
| MITRE techniques | 4 |

## 3. Detection Distribution

| Rule ID | Alert count |
|---|---:|
| 100200 | 1 |
| 100201 | 1 |
| 92004 | 2 |
| 92027 | 7 |
| 92057 | 2 |

## 4. MITRE ATT&CK Mapping

- T1057: Process Discovery
- T1059.001: PowerShell
- T1059.003: Windows Command Shell
- T1082: System Information Discovery

## 5. Chronological Timeline

| Event time UTC | Dataset | Record | Rule | Level |
|---|---|---:|---:|---:|
| 2026-12-24T14:47:26.8933791Z | initial | 241966 | 92027 | 4 |
| 2026-12-24T14:47:30.9268607Z | initial | 242042 | 92057 | 12 |
| 2026-12-24T14:47:34.6885929Z | initial | 242119 | 92027 | 4 |
| 2026-12-24T14:47:38.6043053Z | initial | 242205 | 92027 | 4 |
| 2026-12-24T14:47:39.3194925Z | initial | 242278 | 92004 | 4 |
| 2026-12-24T15:00:42.6873132Z | validation | 243218 | 92027 | 4 |
| 2026-12-24T15:00:43.1952888Z | validation | 2409 | 100200 | 4 |
| 2026-12-24T15:00:46.6386778Z | validation | 243307 | 92027 | 4 |
| 2026-12-24T15:00:47.1343883Z | validation | 2426 | 100201 | 4 |
| 2026-12-24T15:00:50.5082154Z | validation | 243390 | 92027 | 4 |
| 2026-12-24T15:00:54.3486919Z | validation | 243467 | 92057 | 12 |
| 2026-12-24T15:00:58.0628111Z | validation | 243542 | 92027 | 4 |
| 2026-12-24T15:00:58.7480353Z | validation | 243615 | 92004 | 4 |

## 6. Decoded PowerShell Commands

Decoded as data only. No commands were executed by the investigation engine.

Record: 242042

```text
Write-Output 'SOC-P03-20261224-194726-S02'
```

Record: 243467

```text
Write-Output 'SOC-P03-VAL-20261224-200042-T04'
```

## 7. Process Relationships

| Parent record | Child record | Parent PID | Child PID |
|---:|---:|---:|---:|
| 242205 | 242278 | 5860 | 8952 |
| 243542 | 243615 | 1860 | 11024 |

## 8. Automated Validation

| Check | Result |
|---|---|
| T01_os_discovery | PASS |
| T02_process_discovery | PASS |
| T03_negative_control | PASS |
| T04_encoded_regression | PASS |
| T05_child_process_regression | PASS |
| custom_alert_scope | PASS |

## 9. Analyst Assessment

- Both custom discovery rules triggered as expected.
- Selected existing encoded-command and CMD detections remained functional.
- The benign negative control did not trigger either custom discovery rule.
- Encoded commands alone do not establish malicious intent.
- No actual compromise was established.

## 10. Limitations

- Controlled lab evidence only.
- No production false-positive rate established.
- Complete ruleset compatibility not established.
- Non-alerting events were not reconciled against server-side archives.
- Custom rules match selected command-text patterns, not complete PowerShell syntax.
- Investigation validation uses fixed lab record IDs.
- Unit tests validate Python logic, not the Wazuh engine.

## 11. Disposition

Authorized benign simulation. No containment required.
